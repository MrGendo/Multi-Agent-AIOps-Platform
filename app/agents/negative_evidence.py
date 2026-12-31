"""多次独立网络探测失败时停止重复探测，不据此排除服务故障。"""

from __future__ import annotations

import re
from typing import List, Tuple

from langchain_core.messages import ToolMessage

from app.agents.content_utils import extract_text

# 直接观察到的拒绝、解析或注册失败，不等于目标不存在。
_STRONG_MARKERS = (
    "connection refused",
    "连接被拒绝",
    "无监听",
    "no listener",
    "no such host",
    "name or service not known",
    "nxdomain",
    "域名不存在",
    "无法解析该域名",
    "服务不存在",
    "未知的主机",
)

# 模糊信号: 可能是不存在, 也可能是权限/网络/配置
_WEAK_MARKERS = (
    "not found",
    "404",
    "无数据",
    "查不到",
    "未找到",
    "timeout",
    "超时",
    "无法连接",
    "connection failed",
)

_TARGET = re.compile(r"(?:[a-z0-9_-]+\.)+[a-z0-9_-]+(?::\d+)?|[a-z0-9_-]+:\d+")
_CONTRADICTION = re.compile(
    r"成功|正常|恢复|已连通|(?<!不)可达|未(?:出现|发生|发现|见|检测到|观察到)|没有|并非|不是|排除|否认"
    r"|\b(?:succeeded|success(?:ful)?|connected|reachable|ok|never)\b|\bnot\s+(?!found)"
    r"|\bno\s+(?:connection refused|timeout|nxdomain)|(?:http(?:/\d(?:\.\d)?)?|status)[:：\s]+[1-5]\d\d",
    re.IGNORECASE,
)


def collect_probe_results(messages: list) -> str:
    """只识别内置网络工具的固定输出，未知格式、策略拒绝或任意 HTTP 响应都阻止早停。

    不保留 URL、响应正文或异常详情，也不让正文内出现的错误关键词参与计数。
    """
    probes = []
    for msg in messages:
        if not isinstance(msg, ToolMessage) or msg.name not in {"dns_lookup", "check_port", "http_check"}:
            continue
        if msg.status == "error":
            return "工具执行异常"
        text = extract_text(msg).strip().lower()
        port = re.fullmatch(
            r"## port ([a-z0-9_.-]+:\d+)\n- \*\*不可达\*\* "
            r"\((连接被拒绝, 端口未监听|超时 \d+(?:\.\d+)?s, 可能被防火墙挡)\)",
            text,
        )
        dns = re.fullmatch(
            r"\[失败\] ([a-z0-9_.-]+) dns 解析失败: (?:\[errno -?\d+\] )?"
            r"(?:name or service not known|nodename nor servname provided, or not known|no such host|nxdomain)",
            text,
        )
        if msg.name == "check_port" and port:
            reason = "超时" if port[2].startswith("超时") else "连接被拒绝"
            probes.append(f"{port[1]} {reason}")
        elif msg.name in {"dns_lookup", "check_port"} and dns:
            probes.append(f"{dns[1]} no such host")
        else:
            return "探测有反证或结果不确定"
    return "; ".join(probes)


class NegativeEvidence:
    """跨步骤汇总的负证据统计 (按不同步骤计数, 单步多标记不重复计)."""

    def __init__(self) -> None:
        self.strong_steps: List[Tuple[str, str]] = []   # (步骤名, 命中标记)
        self.weak_steps: List[Tuple[str, str]] = []
        self.blocked = False

    @property
    def strong(self) -> int:
        return len(self.strong_steps)

    @property
    def weak(self) -> int:
        return len(self.weak_steps)

    def samples(self) -> List[str]:
        out = []
        for step, marker in (self.strong_steps + self.weak_steps)[:8]:
            out.append(f"- `{step[:60]}` → 命中「{marker}」")
        return out


def count_negative_evidence(
    past_steps: List[Tuple[str, str]], *, summaries: List[Tuple[str, str]] | None = None
) -> NegativeEvidence:
    """同一步最多两项，跨步骤按探测类型和目标去重，重试不能增加票数。"""
    neg = NegativeEvidence()
    if any(_CONTRADICTION.search(result) for _, result in summaries or []):
        neg.blocked = True
        return neg
    seen_steps = set()
    seen_probes = set()
    for step, result in past_steps or []:
        step_key = (step or "").strip().lower()
        count = 0
        for text in re.split(r"[;；\n]+", (result or "").lower()):
            target = _TARGET.search(text)
            # 主机名里的 timeout、端口 404 等文本不是探测结论。
            status = _TARGET.sub("", text)
            marker = next((m for m in _STRONG_MARKERS + _WEAK_MARKERS if m in status), "")
            if not marker or _CONTRADICTION.search(status):
                neg.blocked = True
                continue
            if marker in {"connection refused", "连接被拒绝", "无监听", "no listener", "timeout", "超时"}:
                kind = "tcp"
            elif marker in _STRONG_MARKERS and marker != "服务不存在":
                kind = "dns"
            else:
                kind = marker
            key = (kind, target[0] if target else "")
            if key in seen_probes:
                continue
            seen_probes.add(key)
            if step_key in seen_steps or count >= 2:
                continue
            count += 1
            bucket = neg.strong_steps if marker in _STRONG_MARKERS else neg.weak_steps
            bucket.append((step or "(未命名步骤)", text.strip() if target else marker))
        seen_steps.add(step_key)
    return neg


def should_stop_for_nonexistence(neg: NegativeEvidence) -> bool:
    """没有反证且至少三项强证据，或两项强证据加两项弱证据。"""
    return not neg.blocked and (neg.strong >= 3 or (neg.strong >= 2 and neg.weak >= 2))


def build_nonexistence_report(
    user_input: str,
    neg: NegativeEvidence,
    skill: str,
    current_time: str,
) -> str:
    """报告实际探测范围，不把不可达写成排除内部故障的依据。"""
    lines = [
        "# 故障诊断报告（提前停止重复探测）",
        "",
        f"**生成时间**: {current_time}",
        f"**执行专家**: {skill or 'generic_oncall'}",
        "",
        "## 一、问题概述",
        f"- 现象: {user_input.strip()[:200]}",
        "- 诊断结论: **多次独立网络探测失败，根因尚未确认**。",
        "",
        "## 二、失败的探测",
        "",
        *neg.samples(),
        "",
        "## 三、分析",
        "当前结果只能说明从本探测点访问失败。服务停机、端口未监听或 DNS 故障均有可能。",
        "",
        "## 四、建议（按顺序确认）",
        "1. **确认目标地址是否正确**：告警中的 host/port/服务名是否拼写正确、是否是预期的那套环境。",
        "2. **确认服务是否真的部署**：目标实例可能从未部署 / 已下线 / 正在迁移。",
        "3. **补充信息后重新发起**：提供正确的 `host:port` 或服务名，我将重新完整诊断。",
        "",
        "## 五、结论",
        "请继续按故障 SOP 核实服务状态、解析配置和网络路径，不要据此关闭告警。",
    ]
    return "\n".join(lines)
