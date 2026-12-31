"""从工具调用和对应的观测构造证据，不采信模型总结、设备日志或网页正文。"""

from __future__ import annotations

from contextvars import ContextVar
import hashlib
import re
from urllib.parse import urlsplit
from uuid import uuid4

from langchain_core.messages import AIMessage, ToolMessage

from app.runtime.tool_runner import _normalize_tool_call
from app.tools.meta import TOOL_META

# 仅这些只读工具可登记供复核，实际补查仍须独立检查权限和预算。
PROBE_FIELDS = {
    "get_local_cpu_memory": set(), "get_local_disk_usage": set(),
    "check_port": {"host", "port", "timeout_sec"}, "dns_lookup": {"domain"},
}
_PERCENT = r"(\d{1,3}(?:\.\d{1,4})?)%"
_HOST = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}")
_STATUS_TEXT = {
    "denied": "工具调用被拒绝",
    "circuit_open": "工具已熔断，未执行",
    "failed": "工具执行失败",
    "unknown": "没有可核验的观测",
}


# 只允许对已观测的目标做一次原样复测。HTTP、脚本、通知和模型自选的新参数不在此列。
_probes: ContextVar[dict | None] = ContextVar("diagnosis_probes", default=None)


def begin_probe_capture() -> None:
    """在单次诊断的独立生产任务中调用，扇出子任务继承同一临时参数表。"""
    _probes.set({})


def remember_probe(evidence_id: str, name: str, args: dict) -> None:
    probes = _probes.get()
    if probes is None or name not in PROBE_FIELDS or not isinstance(args, dict):
        return
    if args.keys() - PROBE_FIELDS[name] or not all(type(v) in (str, int, float) for v in args.values()):
        return
    probes[evidence_id] = (name, args.copy())


def get_probe(evidence_id: str) -> tuple[str, dict] | None:
    return (_probes.get() or {}).get(evidence_id)


def _alias(target: str, prefix: str = "net") -> str:
    # 同一目标在不同专家之间可以对齐，不暴露设备、域名、挂载点或 URL。
    return prefix + "-" + hashlib.sha256(target.encode()).hexdigest()[:12]


def _reading(target: str, metric: str, abnormal: bool, summary: str) -> dict:
    return dict(target=target, metric=metric, status="ok",
                signal="abnormal" if abnormal else "healthy", summary=summary)


def _host_readings(name: str, text: str) -> list[dict]:
    """阈值取自主机排查手册，单次快照不代表持续异常。"""
    readings = []
    if name in {"get_local_cpu_memory", "get_local_system_overview"}:
        overview = name == "get_local_system_overview"
        header = "## 本机系统概览" if overview else "## 本机 CPU / 内存"
        if not text.startswith(header + "\n"):
            return []
        # 总览附带系统版本和磁盘挂载点，只在资源区读取两项数值。
        section = text.split("\n## ", 1)[0]
        capacity = r" \(\d+(?:\.\d+)?GB / \d+(?:\.\d+)?GB\)" if overview else ""
        for label, metric, threshold, suffix in (
            ("CPU 使用率" if overview else "CPU 总使用率", "cpu_percent", 80, ""),
            ("内存使用率", "memory_percent", 85, capacity),
        ):
            matches = re.findall(rf"^- {label}: {_PERCENT}{suffix}$", section, re.M)
            if len(matches) == 1 and float(matches[0]) <= 100:
                value = float(matches[0])
                readings.append(_reading("local", metric, value > threshold, f"{label} {value:g}%"))
    elif name == "get_local_disk_usage" and text.startswith("## 本机磁盘使用情况\n"):
        for line in text.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) != 9 or parts[0] or parts[-1] or not parts[1] or not parts[2]:
                continue
            percent = re.fullmatch(_PERCENT, parts[7])
            if percent and float(percent[1]) <= 100:
                value = float(percent[1])
                target = _alias(f"{parts[1]}|{parts[2]}", "local")
                readings.append(_reading(target, "disk_percent", value > 80, f"磁盘使用率 {value:g}%"))
    return readings


def _container_reading(args: dict, text: str) -> dict | None:
    """只取 inspect 的状态行。未运行可能是预期操作，不能据此断言崩溃。"""
    name = str(args.get("name") or "").strip()
    if not _HOST.fullmatch(name):
        return None
    lines = text.split("\n", 2)
    if len(lines) < 2 or lines[0] != f"## 容器 {name} 详细信息":
        return None
    state = re.fullmatch(r"- 状态: ([a-z]+) \(running=(True|False)\)", lines[1])
    if not state:
        return None
    # 暂停的容器依然可能标记为 Running，不能仅凭布尔值推断正在提供服务。
    labels = {
        "running": "运行中", "paused": "已暂停", "restarting": "正在重启",
        "created": "已创建，未启动", "exited": "已退出", "dead": "状态为 dead",
    }
    status, running = state.groups()
    if status not in labels or (status not in {"paused", "restarting"}
                                and (status == "running") != (running == "True")):
        return None
    return _reading(_alias(name, "container"), "container_state", status != "running",
                    f"容器{labels[status]}")


def _network_reading(name: str, args: dict, text: str) -> dict | None:
    # 必须先核对入参与工具返回的目标，不能把另一台机器的结果作为本次探测的证据。
    if name == "http_check":
        url = str(args.get("url") or "").strip()
        if not url or any(c.isspace() for c in url):
            return None
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        try:
            parsed = urlsplit(url)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return None
        prefix = f"## HTTP Check {url}\n"
        if not parsed.hostname or not text.startswith(prefix):
            return None
        status = re.match(r"- status: ([2-5]\d\d)(?: |\n|$)", text[len(prefix):])
        if status:
            # 只解析第一行状态码，禁止从正文和响应头中提取观测。
            # 同一路径可能通过查询参数选择不同服务，只将其纳入目标别名。
            target = _alias(f"{parsed.scheme}://{parsed.hostname}:{port}{parsed.path or '/'}?{parsed.query}")
            return _reading(target, "http_status", int(status[1]) >= 400, f"HTTP 状态码 {status[1]}")
        return None

    host = str(args.get("domain" if name == "dns_lookup" else "host") or "").strip()
    if not _HOST.fullmatch(host):
        return None
    normalized = host.lower().rstrip(".")
    if name == "check_port":
        port = str(args.get("port") or "")
        if not re.fullmatch(r"\d{1,5}", port) or not 1 <= int(port) <= 65535:
            return None
        prefix = f"## Port {host}:{int(port)}\n"
        if not text.startswith(prefix):
            return None
        body = text[len(prefix):]
        target = _alias(f"{normalized}:{int(port)}")
        if re.fullmatch(r"- 可达 \(TCP 连接成功\)\n- elapsed: \d+ ms", body):
            return _reading(target, "tcp_connectivity", False, "TCP 连接成功")
        if body == "- **不可达** (连接被拒绝, 端口未监听)":
            return _reading(target, "tcp_connectivity", True, "TCP 连接被拒绝")
        if re.fullmatch(r"- \*\*不可达\*\* \(超时 \d+(?:\.\d+)?s, 可能被防火墙挡\)", body):
            return _reading(target, "tcp_connectivity", True, "TCP 连接超时")
    elif name == "dns_lookup":
        if re.fullmatch(
            rf"## DNS Lookup {re.escape(host)}\n- IPs: \['[\d.]+'(?:, '[\d.]+')*\]\n- elapsed: \d+ ms",
            text,
        ):
            return _reading(_alias(normalized), "dns_resolution", False, "DNS 返回地址记录")
        if re.fullmatch(
            rf"\[失败\] {re.escape(host)} DNS 解析失败: (?:\[Errno -?\d+\] )?"
            r"(?:name or service not known|nodename nor servname provided, or not known|no such host|nxdomain)",
            text, re.I,
        ):
            return _reading(_alias(normalized), "dns_resolution", True, "DNS 未解析到目标")
    elif name == "ping_host" and text.startswith(f"## ping {host} (count="):
        loss = re.findall(rf"\b{_PERCENT} packet loss\b", text)
        if len(loss) == 1 and float(loss[0]) <= 100:
            return _reading(_alias(normalized), "packet_loss", float(loss[0]) > 0, f"丢包率 {loss[0]}%")
    return None


def _observations(message: ToolMessage, args: dict | None) -> list[dict]:
    name = message.name or ""
    content = message.content
    if isinstance(content, list):
        content = "\n".join(block["text"] for block in content
                            if isinstance(block, dict) and block.get("type") == "text"
                            and isinstance(block.get("text"), str))
    text = content.strip()
    status = "unknown"
    if message.status == "error" or text.startswith("[执行失败"):
        status = "failed"
    elif text.startswith(("[拒绝]", "[需人工审批")):
        status = "denied"
    elif text.startswith("[circuit-open]"):
        status = "circuit_open"
    elif args is not None:
        if name in {"get_local_cpu_memory", "get_local_disk_usage", "get_local_system_overview"} and not args:
            readings = _host_readings(name, text)
            if readings:
                return readings
        elif name == "docker_inspect":
            reading = _container_reading(args, text)
            if reading:
                return [reading]
        elif name in {"check_port", "dns_lookup", "ping_host", "http_check"}:
            reading = _network_reading(name, args, text)
            if reading:
                return [reading]
        if text.startswith(("[失败]", "本机 CPU/内存采集失败", "本机磁盘采集失败", "本机系统信息采集失败")):
            status = "failed"
    return [dict(target="unknown", metric="unknown", status=status, signal="unknown",
                 summary=_STATUS_TEXT[status])]


def collect_evidence(messages: list, skill: str, step: int) -> list[dict]:
    """每个工具回复只配对同轮同名的一次调用。原始参数和完整输出不进入图状态。"""
    rows = []
    calls = {}
    for msg in messages:
        if isinstance(msg, AIMessage):
            calls = {}
            for raw in msg.tool_calls:
                call = _normalize_tool_call(raw)
                if call:
                    # 重复调用编号无法唯一配对。
                    calls[call["id"]] = None if call["id"] in calls else call
        if not isinstance(msg, ToolMessage):
            continue
        call = calls.pop(msg.tool_call_id, None)
        args = call["args"] if call and call["name"] == msg.name and isinstance(call["args"], dict) else None
        name = msg.name if msg.name in TOOL_META else "other"
        for observation in _observations(msg, args):
            row = dict(id="E" + uuid4().hex[:12], skill=skill, step=step, tool=name, **observation)
            if row["status"] == "ok" and name in PROBE_FIELDS:
                remember_probe(row["id"], name, args)
            rows.append(row)
    return rows
