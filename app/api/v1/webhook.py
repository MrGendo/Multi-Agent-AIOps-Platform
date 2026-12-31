"""Alertmanager 告警事务登记与安全设备告警接入，共用兼容的 JSONL 历史。"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from loguru import logger
from pydantic import BaseModel, Field

from app.config import settings
from app.core.metrics import (
    record_admission, record_alert_deduplicated, record_alert_received, record_alert_write_failure,
)
from app.db import session as db
from app.db.dispatch import Admission, ClaimedRun, admit_alert, normalize_fingerprint
from app.exceptions import AppException
from app.security.device_adapters import detect_and_normalize
from app.services import alert_worker

_notify_bg_tasks: set = set()   # 保留后台推送任务的强引用

router = APIRouter(prefix="/webhook", tags=["webhook"])


# ============================================================
# Alertmanager v4 webhook payload
#   \u89c4\u8303: https://prometheus.io/docs/alerting/latest/configuration/#webhook_config
# ============================================================
class AlertmanagerAlert(BaseModel):
    """\u5355\u6761 firing/resolved \u544a\u8b66."""

    status: str = Field(default="firing", description="firing | resolved")
    labels: Dict[str, Any] = Field(
        default_factory=dict,
        description="\u544a\u8b66\u6807\u7b7e (alertname / severity / instance \u7b49)",
    )
    annotations: Dict[str, Any] = Field(
        default_factory=dict,
        description="\u63cf\u8ff0\u4fe1\u606f (summary / description / runbook_url)",
    )
    startsAt: str = Field(default="", description="\u544a\u8b66\u5f00\u59cb\u65f6\u95f4 ISO8601")
    endsAt: str = Field(default="", description="\u544a\u8b66\u7ed3\u675f\u65f6\u95f4 (resolved \u624d\u6709)")
    generatorURL: str = Field(default="", description="\u539f\u59cb\u544a\u8b66\u89c4\u5219 URL")
    fingerprint: str = Field(default="", description="\u544a\u8b66\u6307\u7eb9 (\u7528\u4e8e\u53bb\u91cd)")


class AlertmanagerPayload(BaseModel):
    """Alertmanager v4 webhook \u5b8c\u6574 payload."""

    version: str = Field(default="4")
    groupKey: str = Field(default="")
    truncatedAlerts: int = Field(default=0)
    status: str = Field(default="firing")
    receiver: str = Field(default="")
    groupLabels: Dict[str, Any] = Field(default_factory=dict)
    commonLabels: Dict[str, Any] = Field(default_factory=dict)
    commonAnnotations: Dict[str, Any] = Field(default_factory=dict)
    externalURL: str = Field(default="")
    alerts: List[AlertmanagerAlert] = Field(default_factory=list)


# ============================================================
# History \u843d\u76d8
# ============================================================
HISTORY_DIR = Path(__file__).resolve().parents[3] / "data"
HISTORY_FILE = HISTORY_DIR / "alert_history.jsonl"

# 设备告警指纹去重窗口 (同指纹 5 分钟内只研判一次; 幂等防重复烧 token)
_DEDUP_WINDOW_SEC = 300


def _ensure_history_dir():
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)


def _append_history(record: Dict[str, Any]) -> None:
    """\u8ffd\u5199\u4e00\u6761 history \u8bb0\u5f55 (JSONL \u683c\u5f0f, \u7b80\u5355\u53ef\u9760)."""
    _ensure_history_dir()
    with HISTORY_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


# ============================================================
# \u544a\u8b66 \u2192 \u81ea\u7136\u8bed\u8a00 query (\u4f9b LangGraph \u7406\u89e3)
# ============================================================
def _format_alert_as_query(alert: AlertmanagerAlert) -> str:
    """\u628a\u7ed3\u6784\u5316\u544a\u8b66\u6e32\u67d3\u6210\u4e00\u6bb5\u4eba\u53ef\u8bfb\u3001LLM \u53ef\u7406\u89e3\u7684\u63cf\u8ff0."""
    name = alert.labels.get("alertname", "UnknownAlert")
    severity = alert.labels.get("severity", "warning")
    instance = alert.labels.get("instance", "")
    service = alert.labels.get("service", "")
    summary = alert.annotations.get("summary", "")
    description = alert.annotations.get("description", "")
    runbook = alert.annotations.get("runbook_url", "")

    instance_text = instance or "(\u672a\u6307\u5b9a)"
    parts = [
        f"[{severity.upper()}] {name} \u544a\u8b66\u89e6\u53d1",
        f"\u5b9e\u4f8b: {instance_text}",
    ]
    if service:
        parts.append(f"\u670d\u52a1: {service}")
    if summary:
        parts.append(f"\u6458\u8981: {summary}")
    if description:
        parts.append(f"\u63cf\u8ff0: {description}")
    if alert.startsAt:
        parts.append(f"\u5f00\u59cb\u65f6\u95f4: {alert.startsAt}")
    if runbook:
        parts.append(f"\u5e94\u6025\u624b\u518c: {runbook}")
    parts.append("\u8bf7\u4f60\u4f5c\u4e3a OnCall \u5de5\u7a0b\u5e08, \u8bca\u65ad\u4e0a\u8ff0\u544a\u8b66\u6839\u56e0\u5e76\u7ed9\u51fa\u5904\u7f6e\u5efa\u8bae.")
    return "\n".join(parts)


# ============================================================
# 安全设备告警 payload (Wazuh/Suricata/Falco 风格通用 schema)
# ============================================================
class SecurityAlertPayload(BaseModel):
    """安全设备 webhook 单条告警."""

    source: str = Field(default="generic", description="告警来源: wazuh/suricata/falco/generic")
    severity: str = Field(default="MEDIUM", description="严重度 LOW/MEDIUM/HIGH/CRITICAL")
    rule: str = Field(default="", description="规则名/检测名, 如 SSH brute force")
    description: str = Field(default="", description="告警描述 (含 IOC 更佳)")
    src_ip: str = Field(default="", description="源 IP")
    dst_ip: str = Field(default="", description="目标 IP")
    agent: str = Field(default="", description="上报主机/Agent 名")
    fingerprint: str = Field(default="", description="告警指纹 (去重用, 可空)")


def _format_security_alert_as_query(alert: SecurityAlertPayload) -> str:
    """把安全设备告警渲染成统一入口可读的告警文本."""
    parts = [f"[{alert.severity.upper()}] 安全告警 ({alert.source}): {alert.rule or '未命名规则'}"]
    if alert.src_ip:
        parts.append(f"源 IP: {alert.src_ip}")
    if alert.dst_ip:
        parts.append(f"目标 IP: {alert.dst_ip}")
    if alert.agent:
        parts.append(f"主机: {alert.agent}")
    if alert.description:
        parts.append(f"描述: {alert.description}")
    parts.append("请研判该安全告警的真实性与风险。")
    return "\n".join(parts)


async def _run_triage_background(
    query: str, session_id: str, alert_meta: Dict[str, Any]
) -> None:
    """后台跑 SecOps 统一入口 stream_triage, 事件流落盘 (与诊断后台任务同构)."""
    from app.security.service import stream_triage

    started_at = datetime.now(timezone.utc).isoformat()
    events: List[Dict[str, Any]] = []
    final_report = ""
    verdict = ""
    critic_status = ""
    needs_review = False
    confidence = 0.0
    error_msg = ""

    logger.info(f"[webhook] 后台启动安全研判 session={session_id} source={alert_meta.get('source')}")

    try:
        async for ev in stream_triage(query, session_id=session_id):
            events.append(ev)
            etype = ev.get("type", "")
            data = ev.get("data", {}) or {}
            if etype == "report":
                final_report = data.get("report", "") or final_report
                verdict = data.get("verdict", "") or verdict
                critic_status = data.get("critic_status", "")
                needs_review = bool(data.get("needs_review"))
                # confidence 落盘供置信度校准 join (report 事件透传)
                try:
                    confidence = float(data.get("confidence") or 0.0)
                except (TypeError, ValueError):
                    pass
            elif etype == "error":
                error_msg = ev.get("message", "")
    except Exception as e:
        error_msg = f"{type(e).__name__}: {e}"
        logger.exception(f"[webhook] 安全研判异常: {e}")

    record = {
        "session_id": session_id,
        "alert": alert_meta,
        "query": query,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "critic_status": critic_status,
        "needs_review": needs_review,
        "confidence": confidence,  # 校准闭环: disposition 真值 join 的自评端
        "report": final_report,
        "event_count": len(events),
        "error": error_msg,
    }
    _append_history(record)
    logger.info(
        f"[webhook] 安全研判完成 session={session_id} verdict={verdict or '(无)'} "
        f"events={len(events)} report_len={len(final_report)}"
    )

    # 高危结果推送 (飞书/企微/邮件, 全 fail-soft) — webhook 是无人值守路径, 人不在 UI 前
    from app.core.notifier import notify_security, should_notify_security

    severity = str((alert_meta or {}).get("severity", "")).upper()
    if should_notify_security(verdict, severity) and not error_msg:
        _task = asyncio.create_task(notify_security(
            verdict=verdict, severity=severity or "UNKNOWN",
            alert_summary=str((alert_meta or {}).get("rule") or query[:120]),
            reason=final_report[:400],
            iocs=list((alert_meta or {}).get("iocs", []) or []),
        ))
        _notify_bg_tasks.add(_task)
        _task.add_done_callback(_notify_bg_tasks.discard)


# ============================================================
# 路由
# ============================================================
@router.post(
    "/alertmanager",
    summary="Alertmanager 告警接入与调度",
    description=(
        "按指纹登记后返回逐条 decisions 回执，用 run_id 查询运行详情。"
        "启动时持久化不可用则标记 degraded，仅尽力执行。登记异常返回 503。"
    ),
)
async def alertmanager_webhook(
    payload: AlertmanagerPayload,
    request: Request,
    background: BackgroundTasks,
):
    # 全包先校验再写入。按指纹分组减少写事务，回执仍与输入一一对应。
    groups: dict[str, list[int]] = {}
    decisions = [
        {"index": i, "reason": "skipped", "run_id": None, "session_id": None}
        for i in range(len(payload.alerts))
    ]
    for i, alert in enumerate(payload.alerts):
        if alert.status != "firing":
            record_admission("skipped")
            continue
        name = alert.labels.get("alertname", f"alert_{i}")
        instance = alert.labels.get("instance", "unknown")
        severity = alert.labels.get("severity", "")
        # PostgreSQL 文本不接受空字符。预先检查要写入的字段，防止半包提交。
        text_fields = (
            name, instance, severity, alert.fingerprint, alert.startsAt,
            alert.labels.get("service", ""), alert.annotations.get("summary", ""),
            alert.annotations.get("description", ""), alert.annotations.get("runbook_url", ""),
        )
        if any(not isinstance(v, str) or "\x00" in v for v in text_fields):
            raise HTTPException(422, "告警字段必须为不含空字符的文本")
        if len(name) > 255 or len(instance) > 255 or len(severity) > 32:
            raise HTTPException(422, "告警标签超长")
        fp = alert.fingerprint or f"{name}-{instance}-{alert.startsAt}"
        groups.setdefault(normalize_fingerprint(fp), []).append(i)

    triggered = []
    for fp, indices in groups.items():
        first = indices[0]
        alert = payload.alerts[first]
        name = alert.labels.get("alertname", f"alert_{first}")
        meta = {
            "alertname": name, "severity": alert.labels.get("severity", ""),
            "instance": alert.labels.get("instance", "unknown"),
            "summary": alert.annotations.get("summary", ""),
            "fingerprint": fp, "startsAt": alert.startsAt,
        }
        query = _format_alert_as_query(alert)
        if db.persistence_enabled:
            try:
                admission = await admit_alert(
                    fingerprint=fp, meta=meta, query=query, count=len(indices),
                    window_sec=settings.alert_dedupe_window_sec,
                )
            except Exception as exc:
                # 提交结果可能未知，此时走降级路径会绕过已有的调度记录。
                record_alert_write_failure("admission")
                logger.warning(f"告警登记失败，等待上游重试：{type(exc).__name__}")
                raise HTTPException(503, "告警登记失败，请重试") from None
        else:
            admission = Admission("degraded", None, f"alertmanager-{uuid4()}")

        if admission.reason in ("created", "degraded"):
            triggered.append(admission.session_id)
            if admission.run_id:
                wake = getattr(request.app.state, "alert_wakeup", None)
                if wake:
                    wake.set()
            else:
                background.add_task(
                    alert_worker.run_diagnosis,
                    ClaimedRun(None, admission.session_id, query, meta), _append_history,
                )
        for i in indices:
            reason = admission.reason if i == first else "batch"
            decisions[i].update(reason=reason, run_id=admission.run_id, session_id=admission.session_id)
            record_admission(reason)
            record_alert_received(name)
            if reason in ("batch", "window", "active"):
                record_alert_deduplicated()

    skipped = []
    for item, alert in zip(decisions, payload.alerts):
        if item["reason"] in ("created", "degraded"):
            continue
        name = alert.labels.get("alertname", f"unknown_{item['index']}")
        skipped.append(name if item["reason"] == "skipped" else f"{name} (dedup)")
    return {
        "status": "accepted", "received": len(payload.alerts), "triggered": triggered,
        "skipped": skipped, "decisions": decisions,
    }


@router.post(
    "/security",
    summary="安全设备告警接收 (Wazuh/Suricata/Falco 风格, 全自动研判)",
    description=(
        "接收安全设备 webhook payload, 渲染成告警文本后走统一事件入口: "
        "域分类 → security 域进 SecOps 研判子图 (Triage→Scout→Analyst→Critic→Reporter), "
        "ops 域自动转投 AIOps 诊断. 立即返回 202, 研判后台跑, 结果写入 data/alert_history.jsonl."
    ),
)
async def security_webhook(
    request: Request,
    background: BackgroundTasks,
):
    """安全告警统一入口 (后台研判, 与 Alertmanager 路径同构).

    自动识别原生格式: Wazuh ({"alert":{...}}/裸 alert dict) / Suricata EVE
    ({"event_type":"alert"}) / Falco ({"rule","output","priority"}) / 长亭雷池
    (deny_count+pass_count 聚合事件) / CEF 文本 自动归一化;
    未识别结构走通用 SecurityAlertPayload schema.
    """
    raw: Dict[str, Any] = {}
    normalized: Optional[SecurityAlertPayload] = None
    try:
        raw = await request.json()
        normalized = detect_and_normalize(raw)
    except Exception:
        pass

    if normalized is None:
        # 未识别的设备格式 -> 走通用 schema 校验
        try:
            normalized = SecurityAlertPayload(**raw)
        except Exception as exc:
            raise AppException(
                code="INVALID_SECURITY_PAYLOAD",
                message="无法识别的安全告警格式且不满足通用 schema",
                detail=f"{type(exc).__name__}: {exc}",
            ) from exc

    payload = normalized
    detected = f"native-{payload.source}" if raw else "generic"
    text = _format_security_alert_as_query(payload)
    logger.info(f"[webhook] 安全告警格式识别: {detected}")

    # 幂等去重 (滑动窗口 TTL): 设备侧重发/网络重试很常见, 同指纹在窗口内
    # 只触发一次研判 — 重复研判烧整条流水 token, 必须在入口挡住.
    fp = payload.fingerprint or f"{payload.source}-{payload.rule}-{payload.src_ip}-{payload.description[:80]}"
    now = time.time()
    _seen_fp = getattr(security_webhook, "_seen_fp", None)
    if _seen_fp is None:
        _seen_fp = {}
        security_webhook._seen_fp = _seen_fp  # type: ignore[attr-defined]
    # 清理过期项 (简单滑动窗口, 防 dict 无限增长)
    for k in [k for k, ts in _seen_fp.items() if now - ts > _DEDUP_WINDOW_SEC]:
        _seen_fp.pop(k, None)
    if fp in _seen_fp:
        record_alert_deduplicated()
        logger.info(f"[webhook] 安全告警重复指纹跳过，窗口 {_DEDUP_WINDOW_SEC}s")
        return {
            "status": "accepted",
            "received": 1,
            "triggered": [],
            "skipped": [f"{payload.rule or 'security_alert'} (dedup)"],
        }
    _seen_fp[fp] = now
    # 指纹只在去重窗口内复用，窗口外的新研判不能覆盖旧对话或命中旧诊断检查点。
    session_id = f"security-{uuid4().hex}"

    alert_meta = {
        "kind": "security",
        "source": payload.source,
        "severity": payload.severity,
        "rule": payload.rule,
        "fingerprint": payload.fingerprint,
        "description": payload.description[:200],
    }
    record_alert_received(payload.rule or "security_alert")
    background.add_task(
        _run_triage_background, text, session_id, alert_meta
    )
    logger.info(
        f"[webhook] 安全告警接入 session={session_id}"
    )
    return {
        "status": "accepted",
        "received": 1,
        "triggered": [session_id],
        "skipped": [],
    }


@router.get(
    "/history",
    summary="\u67e5\u770b webhook \u540e\u53f0\u8dd1\u8fc7\u7684\u8bca\u65ad",
    description="\u8fd4\u56de\u6700\u8fd1 N \u6761\u540e\u53f0\u8bca\u65ad\u8bb0\u5f55, \u6309\u65f6\u95f4\u500d\u5e8f.",
)
async def get_history(limit: int = 20):
    if not HISTORY_FILE.exists():
        return {"count": 0, "items": []}

    records: List[Dict[str, Any]] = []
    with HISTORY_FILE.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except Exception:
                continue

    records = list(reversed(records))[:limit]
    return {"count": len(records), "items": records}


@router.delete(
    "/history",
    summary="\u6e05\u7a7a webhook \u8bca\u65ad\u5386\u53f2 (\u6f14\u793a\u7528)",
)
async def clear_history():
    if HISTORY_FILE.exists():
        HISTORY_FILE.unlink()
    return {"status": "cleared"}
