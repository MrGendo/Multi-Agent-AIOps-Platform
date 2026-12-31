"""仅用当前诊断的工具观测核查专家假设。原始补查参数不进入检查点、报告或 SSE。"""

from __future__ import annotations

import asyncio
from collections import defaultdict
import re

from langchain_core.messages import AIMessage
from loguru import logger

from app.agents.evidence import collect_evidence, get_probe
from app.agents.stream_sink import set_step
from app.runtime.permissions import PermissionMode, evaluate_permission
from app.runtime.tool_filter import filter_tools_for_skill
from app.runtime.tool_runner import _safe_invoke_tool
from app.skills.registry import get_skill_registry
from app.tools.mcp_loader import get_all_tools
from app.tools.meta import get_meta

# 每个假设只描述该类观测能支持的故障方向，单次高占用不能推断泄漏或服务中断。
_METRICS = {
    "tcp_connectivity": ("TCP 连接异常", "核对目标端口监听状态及网络路径"),
    "dns_resolution": ("域名解析异常", "核对解析记录、解析器及缓存"),
    "http_status": ("HTTP 请求返回异常状态", "对照请求时间核查网关与应用日志"),
    "packet_loss": ("探测路径存在丢包", "对比相同时段的业务请求与链路指标"),
    "cpu_percent": ("本机 CPU 压力偏高", "核对高占用进程和持续时间"),
    "memory_percent": ("本机内存压力偏高", "核对可用内存趋势和进程工作集"),
    "disk_percent": ("磁盘空间紧张", "核对分区剩余空间与增长速率"),
    "container_state": ("容器未处于正常运行状态", "核对期望状态、部署计划及最近的退出记录"),
}


def assess(evidence: list[dict]) -> dict:
    """先按目标和测量项交叉核查，再按独立测量数排序。重复测量不增加权重。"""
    groups = defaultdict(list)
    seen = set()
    for row in evidence:
        eid = row.get("id", "")
        if not re.fullmatch(r"E[0-9a-f]{12}", eid) or eid in seen:
            continue
        seen.add(eid)
        if (row.get("status") == "ok" and row.get("signal") in {"healthy", "abnormal"}
                and row.get("metric") in _METRICS and row.get("target")):
            groups[row["target"], row["metric"]].append(row)

    conflicts, hypotheses = [], []
    for (target, metric), rows in sorted(groups.items()):
        positive = [r["id"] for r in rows if r["signal"] == "abnormal"]
        negative = [r["id"] for r in rows if r["signal"] == "healthy"]
        if not positive:
            continue
        if negative:
            # 一次追加探测可说明当前状态，不能抹除相反的历史读数。
            conflicts.append({"ids": [r["id"] for r in rows], "resolved": False})
        title, next_check = _METRICS[metric]
        hypotheses.append({
            "title": f"{title}（{target}）", "metric": metric, "target": target,
            "support": positive[-1:], "against": negative[-1:],
            "status": "contested" if negative else "supported", "next_check": next_check,
        })

    # 只有同一主机的不同资源指标同时异常，才增加一个联合调查方向。
    resources = [h for h in hypotheses if h["metric"] in {"cpu_percent", "memory_percent"}
                 and h["target"] == "local" and h["status"] == "supported"]
    if len(resources) == 2:
        hypotheses.append({
            "title": "本机 CPU 与内存均出现高占用", "metric": "host_pressure", "target": "local",
            "support": [h["support"][0] for h in resources], "against": [], "status": "supported",
            "next_check": "对照进程和时间序列确认两项压力是否同源",
        })
    hypotheses.sort(key=lambda h: (bool(h["against"]), -len(h["support"]), h["metric"], h["target"]))
    status = "conflicted" if conflicts else "supported" if hypotheses else "insufficient"
    return {"evidence": evidence, "hypotheses": hypotheses, "conflicts": conflicts, "status": status,
            "follow_up": {"status": "not_needed", "skill": ""}}


async def _repeat(row: dict, step: int) -> list[dict] | None:
    original = get_probe(row["id"])
    if not original or original[0] != row["tool"]:
        return None
    name, args = original
    skill = row["skill"]
    meta = get_meta(name)
    if not meta.read_only or meta.destructive or meta.is_notification or meta.risk_level != "low":
        return None
    allowed = set(get_skill_registry().get_or_generic(skill).allowed_tools)
    decision = evaluate_permission(name, args, skill_allowed=allowed, mode=PermissionMode.READ_ONLY)
    if not decision.is_allowed():
        return None
    tools, decisions = filter_tools_for_skill(skill, get_all_tools(), mode=PermissionMode.READ_ONLY)
    tool = next((t for t in tools if t.name == name), None)
    if not tool or name not in decisions or not decisions[name].is_allowed():
        return None
    set_step(step, skill=skill)
    call = {"id": "verify_" + row["id"], "name": name, "args": args}
    async with asyncio.timeout(8):
        result = await _safe_invoke_tool(tool, call, hide_details=True)
    return collect_evidence([AIMessage(content="", tool_calls=[call]), result], skill, step)


async def verify_observations(state: dict) -> dict:
    """在所有专家收敛后最多补查一次。维持原有权限、工具熔断与本轮运行预算。"""
    evidence = state.get("evidence") or []
    analysis = assess(evidence)
    if not analysis["conflicts"] or state.get("expert_failures"):
        return {"analysis": analysis}

    candidates = {eid for c in analysis["conflicts"] for eid in c["ids"]}
    row = next((r for r in evidence if r["id"] in candidates
                and get_probe(r["id"])), None)
    follow_up = {"status": "unavailable", "skill": row["skill"] if row else ""}
    if row:
        try:
            step = 1 + max(r["step"] for r in evidence if r["skill"] == row["skill"])
            observations = await _repeat(row, step)
            if observations is not None:
                # 多指标工具只保留本次冲突所涉及的测量，不扩大调查范围。
                same = [r for r in observations if (r["metric"], r["target"]) == (row["metric"], row["target"])]
                if same:
                    analysis = assess([*evidence, *same])
                follow_up["status"] = "performed" if any(r["status"] == "ok" for r in same) else "failed"
        except Exception as exc:
            logger.warning(f"[核查] 只读复测失败 {type(exc).__name__}")
            follow_up["status"] = "failed"
    analysis["follow_up"] = follow_up
    return {"analysis": analysis}


def render_findings(analysis: dict) -> str:
    """引用与证据清单由服务端生成，工作台、后台回执和追问共用同一份事实。"""
    lines = ["## 根因假设与核查依据", "以下为调查方向，仍需验证因果关系。"]
    if analysis["status"] == "insufficient":
        lines.append("缺少可核验的异常观测，请补充目标、发生时段及对应指标。")
    if analysis["conflicts"]:
        status = analysis["follow_up"]["status"]
        outcome = {"performed": "已复测", "failed": "复测失败"}.get(status, "未执行复测")
        lines.append(f"同一目标存在相反观测，{outcome}。请人工核对采样时段及状态变化。")
    for h in analysis["hypotheses"]:
        refs = " ".join(f"[{eid}]" for eid in h["support"])
        against = " ".join(f"[{eid}]" for eid in h["against"])
        if against:
            refs += f"，反证 {against}"
        lines.append(f"- {h['title']} {refs}。{h['next_check']}。")
    if analysis["evidence"]:
        lines.append("\n### 工具观测")
        for r in analysis["evidence"]:
            lines.append(f"- [{r['id']}] {r['skill']} · {r['tool']} · {r['target']} · {r['summary']}")
    return "\n".join(lines)
