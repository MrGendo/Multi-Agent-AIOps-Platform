"""安全域 Reporter 节点: 生成最终研判报告 (FactSheet).

职责边界: Reporter 只组织报告, **不得推翻** Analyst 的 verdict/severity —
报告里的判定字段以 Analyst 产出为准 (单一事实来源, 防止报告层翻案).

响应分级是硬规则 (不依赖 LLM): severity → response_mode 的映射写死在代码里,
LLM 只负责把处置建议组织成 ResponseRecommendation 列表.
"""

from __future__ import annotations

from loguru import logger

from app.core.llm import get_chat_llm
from app.core.structured import ainvoke_structured
from app.runtime.agent_harness import get_agent_harness
from app.security.state import (
    verify_replay_model,
    RESPONSE_MODES,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    AttackChainStep,
    FactSheet,
    ResponseRecommendation,
    SecOpsState,
    VulnExplain,
)

# severity → response_mode 硬规则映射 (不依赖 LLM)
_SEVERITY_TO_MODE = {
    SEVERITY_LOW: "observe",
    SEVERITY_MEDIUM: "recommend",
    SEVERITY_HIGH: "human_approval",
    SEVERITY_CRITICAL: "human_approval",
}

# 映射表与 RESPONSE_MODES 对齐的模块级断言 (导入期即发现拼写错)
assert set(_SEVERITY_TO_MODE.values()) <= set(RESPONSE_MODES)

# 报告头部固定免责声明 (安全铁律: 研判只产建议, 高风险动作需人工审批)
REPORT_DISCLAIMER = "⚠ 本报告仅为处置建议，高风险动作需人工审批后执行"

_VALID_SEVERITIES = (SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL)


def resolve_response_mode(severity: str) -> str:
    """响应分级硬规则: severity → response_mode (非法 severity 走最严档).

    LOW → observe; MEDIUM → recommend; HIGH/CRITICAL → human_approval.
    """
    return _SEVERITY_TO_MODE.get((severity or "").strip().upper(), "human_approval")


def _normalize_severity(raw: str, fallback: str) -> str:
    severity = (raw or "").strip().upper()
    return severity if severity in _VALID_SEVERITIES else fallback


def _build_reporter_messages(state: SecOpsState) -> list[dict[str, str]]:
    """构造报告 prompt: verdict/severity 以 Analyst 产出为准 (只组织不推翻)."""
    iocs = state.get("iocs") or {}
    iocs_text = "\n".join(
        f"- {kind}: {', '.join(values) if isinstance(values, (list, tuple)) else values}"
        for kind, values in iocs.items()
        if values
    ) or "（未提取到 IOC）"

    intel_text = "\n".join(f"- {snip}" for snip in (state.get("intel_snippets") or [])) or "（无）"

    system = (
        "你是安全研判报告撰写员 (SecOps Reporter). 把 Analyst 的研判整理成一份可执行的"
        "研判报告 (FactSheet), 只输出 json.\n"
        "铁律:\n"
        "1. verdict 与 severity 必须原样使用下面给定的 Analyst 产出, 不得推翻、不得改写 — "
        "你只负责组织报告, 不负责重新研判.\n"
        "2. 每条结论必须能对应到证据: evidence_refs 引用真实存在的 IOC/情报/异常模式.\n"
        "3. attacker_entities 从 IOC 中的可疑来源 (恶意 IP/域名/账号) 选, "
        "victim_entities 从受影响资产选; 拿不准的实体不要编.\n"
        f"4. response_actions 按响应分级给建议: 当前 response_mode={resolve_response_mode(state.get('severity', ''))} "
        "(observe=仅观察建议, recommend=建议动作, human_approval=高风险动作需人工审批).\n"
        "5. 只给建议, 不要虚构已执行的处置.\n"
        "6. attack_chain 只有当告警证据能支撑一条至少 2 个环节的路径时才给, 每个环节必须能对应到证据"
        " (evidence 引真实 IOC/告警原文片段), 证据不足给空列表, 禁止编链.\n"
        "7. vuln_explains 只解释告警确实利用的漏洞/手法 (最多 2 条), principle 要通俗易懂 (可用类比, "
        "像给新同事讲), remediation 是通用修复 (如白名单/网络隔离/输入校验), "
        "与 response_actions (本次处置建议) 分工不同.\n"
    )

    user = (
        f"# 告警原文\n{(state.get('input') or '').strip() or '(空)'}\n\n"
        f"# Analyst 研判 (以此为准, 不得推翻)\n"
        f"- verdict: {state.get('verdict') or 'inconclusive'}\n"
        f"- severity: {state.get('severity') or SEVERITY_MEDIUM}\n"
        f"- confidence: {state.get('confidence', 0.0)}\n"
        f"- 评估: {state.get('assessment') or '(无)'}\n"
        f"- 判定依据: {state.get('verdict_reason') or '(无)'}\n\n"
        f"# 提取的 IOC\n{iocs_text}\n\n"
        f"# 外部情报片段\n{intel_text}\n\n"
        f"# MITRE 技术\n{', '.join(state.get('mitre_techniques') or []) or '（无）'}\n\n"
        f"# 异常评分\n{state.get('anomaly_score', 0.0)} — {state.get('anomaly_reason') or '无描述'}\n"
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def _classify_entities(iocs: dict) -> tuple[list[str], list[str]]:
    """从 IOC dict 里分攻击者/受害者实体.

    尝试用 classify_ips 的结果 (iocs['ip_classification'] 等); 若 Scout 未写入
    分类结果, 则退化为启发式: 来源侧 (src_/attacker) 视为攻击者, 其余可疑
    IP/域名归攻击者, 受影响资产信息不足时留空.
    """
    attackers: list[str] = []
    victims: list[str] = []
    seen: set[str] = set()

    def _add(bucket: list[str], value: str) -> None:
        v = (value or "").strip()
        if v and v not in seen:
            seen.add(v)
            bucket.append(v)

    classification = iocs.get("ip_classification") or iocs.get("classified_ips") or {}
    if isinstance(classification, dict):
        for ip, label in classification.items():
            label_str = str(label or "").lower()
            if any(k in label_str for k in ("malicious", "suspicious", "attacker", "src", "source", "external")):
                _add(attackers, ip)
            elif any(k in label_str for k in ("victim", "internal", "dst", "target", "benign")):
                _add(victims, ip)

    for key in ("attacker_ips", "src_ips", "suspicious_ips", "malicious_ips"):
        for item in iocs.get(key) or []:
            _add(attackers, item if isinstance(item, str) else str(item))
    for key in ("victim_ips", "dst_ips", "target_assets", "victim_assets"):
        for item in iocs.get(key) or []:
            _add(victims, item if isinstance(item, str) else str(item))

    for domain in iocs.get("domains") or []:
        _add(attackers, domain)
    for user in (iocs.get("attacker_accounts") or iocs.get("accounts") or []):
        _add(attackers, user)

    return attackers, victims


def _fallback_actions(response_mode: str) -> list[ResponseRecommendation]:
    """规则模板的处置建议占位 (LLM 失败时)."""
    if response_mode == "observe":
        actions = [
            ("持续观察该来源的后续告警，暂不处置", "低severity，仅观察即可"),
            ("如同类告警频率激增再升级处理", "避免过度反应"),
        ]
    elif response_mode == "recommend":
        actions = [
            ("核查告警涉及资产的近期登录与进程记录", "确认是否有实际失陷"),
            ("将可疑来源 IP 加入监控名单（仅监控，不封禁）", "中等级别，建议先核查再动作"),
            ("保留现场日志供后续溯源", "证据留存"),
        ]
    else:
        actions = [
            ("隔离受影响资产（需人工审批）", "高风险动作，防止横向移动"),
            ("封禁攻击来源 IP（需人工审批）", "阻断在野攻击"),
            ("重置可能泄露的凭据（需人工审批）", "防凭据滥用"),
            ("上报安全应急响应组", "HIGH/CRITICAL 需要人工介入"),
        ]
    return [
        ResponseRecommendation(action=a, rationale=r, requires_approval=response_mode == "human_approval")
        for a, r in actions
    ]


def _render_fallback_fact_sheet(state: SecOpsState, verdict: str, severity: str,
                                response_mode: str) -> str:
    """LLM 失败时的规则模板 Markdown 报告 (不拍平换行, 不中断)."""
    iocs = state.get("iocs") or {}
    ioc_lines = []
    for kind, values in iocs.items():
        if not values:
            continue
        if isinstance(values, (list, tuple)):
            for v in values:
                ioc_lines.append(f"| {kind} | {v} |")
        else:
            ioc_lines.append(f"| {kind} | {values} |")
    ioc_table = "\n".join(ioc_lines) if ioc_lines else "| (无) | (无) |"

    actions = _fallback_actions(response_mode)
    action_lines = "\n".join(
        f"- [{i}] {a.action}（{a.rationale}）" + (" — 需人工审批" if a.requires_approval else "")
        for i, a in enumerate(actions, 1)
    )

    return (
        f"# 安全告警研判报告（规则模板）\n\n"
        f"{REPORT_DISCLAIMER}\n\n"
        f"## 判定结论\n\n"
        f"- **Verdict**: {verdict}\n"
        f"- **Severity**: {severity}\n"
        f"- **响应模式**: {response_mode}\n"
        f"- **置信度**: {state.get('confidence', 0.0)}\n\n"
        f"## 告警概况\n\n"
        f"- **告警类型**: {state.get('alert_type') or 'unknown'}\n"
        f"- **异常评分**: {state.get('anomaly_score', 0.0)} — {state.get('anomaly_reason') or '无描述'}\n"
        f"- **研判摘要**: {state.get('assessment') or '（研判 LLM 失败，无评估文本）'}\n\n"
        f"## IOC 列表\n\n"
        f"| 类型 | 值 |\n|---|---|\n{ioc_table}\n\n"
        f"## MITRE ATT&CK\n\n"
        f"{', '.join(state.get('mitre_techniques') or []) or '（无）'}\n\n"
        f"## 处置建议（占位，需人工确认）\n\n"
        f"{action_lines}\n"
    )


# 攻击链路角色中文映射 (attacker/pivot/target 之外的值原样保留)
_ROLE_ZH = {"attacker": "攻击者", "pivot": "跳板", "target": "目标"}

# LLM 常见的角色漂移词 → 白名单角色 (2026-10-14 E2E 实测: role 返回
# 「外部攻击者 (经受控服务端中转)」这类自由文本, 前端配色/徽章按白名单映射会失配)
_VALID_ROLES = ("attacker", "pivot", "target")
_ROLE_KEYWORDS = (
    ("attacker", ("attacker", "攻击者", "攻击源", "攻击方", "外部攻击")),
    ("target", ("target", "目标", "受害", "被攻陷", "失陷")),
    ("pivot", ("pivot", "跳板", "中转", "中间人", "代理")),
)


def _normalize_chain_role(raw: str) -> str:
    """角色归一到 attacker/pivot/target 白名单; 匹配不上归 pivot (中立方)."""
    role = (raw or "").strip().lower()
    if role in _VALID_ROLES:
        return role
    for canonical, keywords in _ROLE_KEYWORDS:
        if any(k.lower() in role for k in keywords):
            return canonical
    return "pivot"


def _render_attack_chain(steps: list[AttackChainStep]) -> str:
    """渲染「攻击链路推演」Markdown 段; 空列表返回空串 (整段不出, 反幻觉)."""
    if not steps:
        return ""
    lines = ["## 攻击链路推演\n"]
    for i, step in enumerate(steps, 1):
        role_zh = _ROLE_ZH.get((step.role or "").strip().lower(), step.role or "")
        # 每环节: 序号 + [角色] 实体 — 行为 (+ 证据) (+ MITRE)
        seg = f"{i}. **[{role_zh}] {step.actor}** — {step.action}"
        if step.evidence:
            seg += f"（证据: {step.evidence}）"
        if step.mitre:
            seg += f" `{step.mitre.strip()}`"
        lines.append(seg)
    return "\n".join(lines) + "\n\n"


def _render_vuln_explains(explains: list[VulnExplain]) -> str:
    """渲染「漏洞原理解读（通俗版）」Markdown 段; 空列表返回空串."""
    if not explains:
        return ""
    parts = ["## 漏洞原理解读（通俗版）\n"]
    for v in explains:
        parts.append(f"### {v.vuln}\n")
        parts.append(f"**原理**: {v.principle}\n")
        if v.remediation:
            items = "\n".join(f"- {r}" for r in v.remediation if (r or "").strip())
            if items:
                parts.append(f"**通常修复**:\n\n{items}\n")
    return "\n".join(parts) + "\n"


def _render_fact_sheet(sheet: FactSheet, response_mode: str) -> str:
    """把 FactSheet schema 渲染成 Markdown (response_mode 用硬规则值覆盖)."""
    mitre = ", ".join(sheet.mitre_techniques) or "（无）"
    attackers = ", ".join(sheet.attacker_entities) or "（未知）"
    victims = ", ".join(sheet.victim_entities) or "（未知）"

    action_lines = "\n".join(
        f"- [{i}] {a.action}"
        + (f" — {a.rationale}" if a.rationale else "")
        + (" — 需人工审批" if a.requires_approval else "")
        for i, a in enumerate(sheet.response_actions, 1)
    ) or "（无）"

    # 攻击链路推演 + 漏洞通俗解读: 仅当非空才渲染 (反幻觉 — 空则整段不出)
    chain_section = _render_attack_chain(sheet.attack_chain)
    vuln_section = _render_vuln_explains(sheet.vuln_explains)

    return (
        f"# 安全告警研判报告\n\n"
        f"{REPORT_DISCLAIMER}\n\n"
        f"## 执行摘要\n\n"
        f"{sheet.summary}\n\n"
        f"## 判定结论\n\n"
        f"- **Verdict**: {sheet.verdict}\n"
        f"- **Severity**: {sheet.severity}\n"
        f"- **响应模式**: {response_mode}\n\n"
        f"## 实体\n\n"
        f"- **攻击者**: {attackers}\n"
        f"- **受害者**: {victims}\n\n"
        f"## MITRE ATT&CK\n\n"
        f"{mitre}\n\n"
        f"## 证据引用\n\n"
        + ("\n".join(f"- {r}" for r in sheet.evidence_refs) or "（无）")
        + "\n\n"
        f"{chain_section}"
        f"{vuln_section}"
        f"## 处置建议\n\n"
        f"{action_lines}\n"
    )


async def reporter_node(state: SecOpsState) -> dict:
    """生成最终研判报告.

    Returns: {'fact_sheet', 'verdict', 'severity', 'response_mode', 'response_actions'}
      - verdict/severity 以 Analyst 产出为准 (Reporter 不得推翻)
      - response_mode 由 severity 硬规则决定 (不依赖 LLM)
      - response_actions 转成 'action — rationale' 字符串列表
      - LLM 失败: 规则模板兑底, 不中断
    """
    verdict = state.get("verdict") or "inconclusive"
    severity = _normalize_severity(state.get("severity", ""), "MEDIUM")
    response_mode = resolve_response_mode(severity)
    critic_status = state.get("critic_status", "unavailable")
    needs_review = critic_status != "passed"
    review_banner = ""
    if needs_review:
        reason = "重研判后审计仍驳回" if critic_status == "rejected" else "审计未完成"
        review_banner = f"> **{reason}，需要人工复核。** 以下为初步判断，请核实证据后再处置。\n\n"

    try:
        model = state.get("replay_model") or get_agent_harness().report_model()
        llm = get_chat_llm(model=model, temperature=0.2, timeout=120, max_retries=3)
        verify_replay_model(state, llm)
        sheet: FactSheet = await ainvoke_structured(
            llm=llm,
            schema_cls=FactSheet,
            messages=_build_reporter_messages(state),
            model_name=model,
        )
    except Exception as e:
        detail = f"{type(e).__name__}: {e}"
        logger.warning(f"[Reporter] 报告 LLM 失败, 使用规则模板兑底: {e}")
        actions = _fallback_actions(response_mode)
        fact_sheet = _render_fallback_fact_sheet(state, verdict, severity, response_mode)
        return {
            "fact_sheet": review_banner + fact_sheet,
            "critic_status": critic_status,
            "needs_review": needs_review,
            "verdict": verdict,
            # confidence 原样带回 (校准闭环 join 键; Reporter 只组织不产生置信度)
            "confidence": float(state.get("confidence") or 0.0),
            "severity": severity,
            "response_mode": response_mode,
            "response_actions": [_format_action(a) for a in actions],
            # 兜底不编链: LLM 失败时攻击链/漏洞解读为空 (反幻觉)
            "attack_chain": [],
            "vuln_explains": [],
            "error": f"reporter_llm_failed: {detail}",
        }

    # requires_approval 硬规则: human_approval 档全 true, 其余保持 schema 安全默认 (true)
    actions = []
    for a in sheet.response_actions or []:
        requires = True if response_mode == "human_approval" else bool(a.requires_approval)
        actions.append(
            ResponseRecommendation(
                action=a.action,
                rationale=a.rationale,
                requires_approval=requires,
            )
        )
    if not actions:
        actions = _fallback_actions(response_mode)
    # Markdown 正文与结构化返回值必须共用同一判定和审批规则。
    sheet = sheet.model_copy(update={
        "verdict": verdict, "severity": severity, "response_actions": actions,
    })

    # 实体缺失时用 classify_ips 结果补齐
    attackers, victims = _classify_entities(state.get("iocs") or {})
    if not sheet.attacker_entities and attackers:
        sheet = sheet.model_copy(update={"attacker_entities": attackers})
    if not sheet.victim_entities and victims:
        sheet = sheet.model_copy(update={"victim_entities": victims})

    # 攻击链角色归一 (LLM 会输出「外部攻击者 (经受控服务端中转)」这类自由文本,
    # 前端徽章/配色按白名单映射 — 同 verdict 四态白名单纪律)
    if sheet.attack_chain:
        normalized_steps = [
            s.model_copy(update={"role": _normalize_chain_role(s.role)}) if s.role else s
            for s in sheet.attack_chain
        ]
        sheet = sheet.model_copy(update={"attack_chain": normalized_steps})

    fact_sheet = _render_fact_sheet(sheet, response_mode)
    logger.info(
        f"[Reporter] 报告完成 verdict={verdict} severity={severity} mode={response_mode}"
    )

    return {
        "fact_sheet": review_banner + fact_sheet,
        "critic_status": critic_status,
        "needs_review": needs_review,
        "verdict": verdict,
        # confidence 原样带回 (校准闭环 join 键; Reporter 只组织不产生置信度)
        "confidence": float(state.get("confidence") or 0.0),
        "severity": severity,
        "response_mode": response_mode,
        "response_actions": [_format_action(a) for a in actions],
        # 攻击链/漏洞解读透传给 state (LangGraph schema 已显式声明这两个键)
        "attack_chain": [s.model_dump() for s in (sheet.attack_chain or [])],
        "vuln_explains": [v.model_dump() for v in (sheet.vuln_explains or [])],
    }


def _format_action(action: ResponseRecommendation) -> str:
    """处置动作转 'action — rationale' 字符串."""
    if action.rationale:
        return f"{action.action} — {action.rationale}"
    return action.action
