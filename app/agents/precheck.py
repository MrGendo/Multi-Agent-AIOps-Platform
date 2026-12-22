"""只对明确的本机目标做预检。远端或证据不全时继续诊断。

本机连接被拒绝也可能是服务故障，不能推断服务从未部署或主机已经恢复。
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from typing import List, Literal

from loguru import logger
from pydantic import BaseModel, Field

from app.runtime.transitions import (
    PRECHECK_ENABLED_OFF,
    PRECHECK_TARGET_REFUTED,
    PRECHECK_OK,
    make_transition,
)

# ---- 目标提取规则 ----

# 常见服务 → 默认端口 (本机未写 host 时的判定对象)
_SERVICE_PORTS: dict[str, int] = {
    "mysql": 3306,
    "mariadb": 3306,
    "postgres": 5432,
    "postgresql": 5432,
    "redis": 6379,
    "mongo": 27017,
    "mongodb": 27017,
    "nginx": 80,
}

# 只接受句首明确归属本机的目标，避免把客户端所在主机当作故障主机。
_LOCAL_CONTEXT = (
    "本机", "我的电脑", "我电脑", "这台电脑", "这台机器", "我的机器",
    "本地", "localhost", "my computer", "my pc", "this machine",
)
_LOCAL_PREFIX_RE = re.compile(rf"^(?:{'|'.join(_LOCAL_CONTEXT)})\s*(?:上的|的)?\s*")

_HOST_PORT_RE = re.compile(r"(?<![a-z0-9.:-])([a-z0-9_.-]+|\[::1\]|::1)[:：](\d+)")
_REMOTE_RE = re.compile(r"(?:[a-z0-9_-]+\.)+[a-z][a-z0-9_-]*|(?:\d{1,3}\.){3}\d{1,3}")
_PORT_RE = re.compile(r"(?:端口|port)\s*[:：]?\s*(\d+)", re.IGNORECASE)
_PORT_ALT_RE = re.compile(r"(\d+)\s*(?:端口|port)", re.IGNORECASE)


class RefutedTarget(BaseModel):
    kind: Literal["tcp_port"] = "tcp_port"
    spec: str = Field(..., description="如 127.0.0.1:3306")
    evidence: str = Field(..., description="证伪证据摘要")


class PrecheckVerdict(BaseModel):
    status: Literal["verified", "refuted", "unverifiable"]
    targets: List[RefutedTarget] = Field(default_factory=list)
    report: str = ""
    elapsed_ms: int = 0


def _extract_local_candidates(text: str) -> List[str]:
    """只判断明确属于诊断进程本机的目标，不能把远端告警映射到本机。"""
    q = (text or "").strip().lower()
    prefix = _LOCAL_PREFIX_RE.match(q)
    target = q[prefix.end():] if prefix else q
    if not (_HOST_PORT_RE.match(q) or _HOST_PORT_RE.match(target)):
        # “本机 Redis”明确说明归属。“本机连接 Redis”只说明从哪里发起请求。
        port_match = _PORT_RE.match(target) or _PORT_ALT_RE.match(target)
        if not prefix or not (port_match or target.startswith(tuple(_SERVICE_PORTS))):
            return []
    explicit = _HOST_PORT_RE.findall(q)
    if any(host != "127.0.0.1" for host in _REMOTE_RE.findall(q)):
        return []
    if re.search(r"线上|远端|远程|云上|云端|云服务|外网|异地|生产环境|集群|容器|实例[:：]|remote", q):
        return []
    # 短主机名和 IPv6 也可能是远端目标。目标不明确时交给专家，不提前结束诊断。
    remaining = _HOST_PORT_RE.sub(" ", q)
    words = set(re.findall(r"[a-z][a-z0-9_.-]*", remaining))
    known = {"localhost", "port", "my", "pc", "computer", "this", "machine"}
    if words - known - _SERVICE_PORTS.keys() or re.search(r"::|(?:[a-f0-9]+:){2}", remaining):
        return []
    services = {_SERVICE_PORTS[word] for word in words if word in _SERVICE_PORTS}

    def ambiguous(ports: list[int]) -> bool:
        # 允许单服务的自定义端口，但另一个已知服务的默认端口可能属于独立目标。
        other = set(ports).intersection(_SERVICE_PORTS.values()) - services
        return len(services) > len(set(ports)) or bool(services and other)

    if explicit:
        local = {"localhost": "127.0.0.1", "127.0.0.1": "127.0.0.1", "::1": "::1", "[::1]": "::1"}
        if any(h not in local or len(p) > 5 or not 0 < int(p) <= 65535 for h, p in explicit):
            return []
        if re.search(r"\d", remaining) or ambiguous([int(p) for _, p in explicit]):
            return []
        return list(dict.fromkeys(f"{local[h]}:{int(p)}" for h, p in explicit))

    # 用户指定非标准端口时不能再用默认端口提前结束诊断。
    raw_ports = _PORT_RE.findall(q) + _PORT_ALT_RE.findall(q)
    if any(len(p) > 5 or not 0 < int(p) <= 65535 for p in raw_ports):
        return []
    ports = [int(p) for p in raw_ports]
    # “本机 Redis 6380”未使用端口关键字，不能用默认 6379 替代用户写下的数字。
    unparsed = re.findall(r"\d+", _PORT_ALT_RE.sub(" ", _PORT_RE.sub(" ", q)))
    if any(len(p) > 5 or int(p) not in (ports or services) for p in unparsed):
        return []
    if not ports:
        ports = [port for svc, port in _SERVICE_PORTS.items() if svc in words]
    elif ambiguous(ports):
        return []
    return [f"127.0.0.1:{p}" for p in dict.fromkeys(ports)]


async def _probe_port(host: str, port: int) -> str:
    """只检查诊断进程本机。超时和其他异常不能作为提前结束的依据。"""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, limit=128), timeout=3.0
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return "open: connected"
    except ConnectionRefusedError:
        return "Connection refused (RST, no listener)"
    except asyncio.TimeoutError:
        return "timeout"
    except OSError as exc:
        return f"os-error: {type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001
        return f"probe-error: {type(exc).__name__}: {exc}"


def _is_refused(result: str) -> bool:
    """只认连接明确被拒绝，超时或其他错误不算。"""
    r = (result or "").lower()
    return "connection refused" in r


def _is_open(result: str) -> bool:
    r = (result or "").lower()
    return "open" in r or "成功" in r or ("connected" in r and "refused" not in r)


def _build_refuted_report(targets: List[RefutedTarget]) -> str:
    lines = [
        "# 本机预检结束，连接被拒绝",
        "",
        "以下地址连续两次拒绝连接。本轮未启动专家诊断，也没有执行修复。",
        *[f"- `{t.spec}` · {t.evidence}" for t in targets],
        "",
        "请先核对服务部署位置、进程状态和实际监听端口。若目标在远端，"
        "请补充真实主机名和端口重新诊断。本机结果无法说明远端状态。",
    ]
    return "\n".join(lines)


def precheck_enabled() -> bool:
    """env 总开关, 默认开 (AIOPS_PRECHECK_ENABLED=false 可回退旧行为)."""
    raw = os.environ.get("AIOPS_PRECHECK_ENABLED", "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False
    return True


async def run_precheck(query: str) -> PrecheckVerdict:
    """执行预检. 任何内部异常都退化为 unverifiable (fail-open)."""
    t0 = time.perf_counter()
    try:
        candidates = _extract_local_candidates(query)
        if not candidates:
            return PrecheckVerdict(
                status="unverifiable",
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
            )

        refuted: List[RefutedTarget] = []
        verified_any = False
        for spec in candidates:
            host, _, port_s = spec.rpartition(":")
            port = int(port_s)
            # 每端口探 2 次, 2 次都 refused 才证伪 (防瞬时抖动)
            r1 = await _probe_port(host, port)
            r2 = await _probe_port(host, port)
            if _is_refused(r1) and _is_refused(r2):
                refuted.append(RefutedTarget(
                    spec=spec,
                    evidence="连接被拒绝，两次结果一致",
                ))
            elif _is_open(r1) or _is_open(r2):
                verified_any = True
            # timeout/异常 → 不下结论 (unverifiable 语义, 不加入 refuted)

        elapsed = int((time.perf_counter() - t0) * 1000)
        if len(refuted) == len(candidates):
            # 任一目标未明确拒绝就继续诊断，避免丢掉其他服务的线索。
            return PrecheckVerdict(
                status="refuted",
                targets=refuted,
                report=_build_refuted_report(refuted),
                elapsed_ms=elapsed,
            )
        return PrecheckVerdict(
            status="verified" if verified_any else "unverifiable",
            elapsed_ms=elapsed,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"[Precheck] 内部异常, 放行: {type(exc).__name__}: {exc}")
        return PrecheckVerdict(
            status="unverifiable",
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
        )


async def precheck_node(state: dict) -> dict:
    """LangGraph 节点: refuted 时填 response 短路整张图, 否则透传."""
    from app.agents.stream_sink import emit as emit_stream  # 惰性 import 防循环依赖

    query = state.get("input", "")

    if not precheck_enabled():
        logger.info("[Precheck] 开关关闭, 放行")
        return {
            "precheck_status": "unverifiable",
            "transition_history": [make_transition("precheck", PRECHECK_ENABLED_OFF, "")],
        }

    verdict = await run_precheck(query)
    logger.info(f"[Precheck] status={verdict.status} targets={[t.spec for t in verdict.targets]} elapsed={verdict.elapsed_ms}ms")

    if verdict.status == "refuted":
        # 与 orchestrator 的 out_of_scope 短路同构: response 已填 → 主图跳过专家
        await emit_stream({
            "type": "precheck",
            "status": "refuted",
            "message": "本机连接被拒绝，预检结束",
            "targets": [t.spec for t in verdict.targets],
        })
        # 此路径不会到达报告合并节点，直接推送预检说明。
        await emit_stream({"type": "report", "report": verdict.report, "skill": ""})
        return {
            "precheck_status": "refuted",
            "response": verdict.report,
            "iteration": 0,
            "transition_history": [
                make_transition(
                    "precheck", PRECHECK_TARGET_REFUTED,
                    f"refuted={[(t.spec, t.evidence) for t in verdict.targets]}",
                ),
            ],
        }

    await emit_stream({
        "type": "precheck",
        "status": verdict.status,
        "message": f"预检通过 ({verdict.status}), 继续诊断",
    })
    return {
        "precheck_status": verdict.status,
        "transition_history": [make_transition("precheck", PRECHECK_OK, verdict.status)],
    }
