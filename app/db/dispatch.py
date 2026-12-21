"""告警接入和调度必须共享事务，出错时由路由决定是否允许重试。"""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, update

from app.db import session as db
from app.db.models import (
    AlertDispatch,
    DiagnosticRun,
    RunStatus,
    ToolExecution,
    _utcnow,
)
from app.db.persistence import upsert_alert

RUN_TIMEOUT = 1800


def normalize_fingerprint(value: str) -> str:
    """接入和查询共用同一个键，避免截断长指纹造成误合并。"""
    return value if len(value) <= 255 else "sha256:" + hashlib.sha256(value.encode()).hexdigest()


@dataclass(frozen=True)
class Admission:
    reason: str
    run_id: str | None
    session_id: str


async def admit_alert(
    *, fingerprint: str, meta: dict, query: str, count: int, window_sec: int
) -> Admission:
    async with db.get_session() as sess, sess.begin():
        alert_id = await upsert_alert(
            sess,
            fingerprint,
            count=count,
            alertname=meta["alertname"],
            severity=meta["severity"],
            instance=meta["instance"],
            payload=meta,
        )
        # PostgreSQL 默认读已提交。等上一个写事务提交后再取当前时间、查窗口，
        # 避免把锁等待计入窗口，或在读旧快照后才尝试竞争写锁。
        now = _utcnow()
        # 旧版运行没有调度行，不能永久挡住重诊。时钟回拨或时间相同时，
        # 仍需优先合并到在途单，不能靠随机编号判定哪一单更新。
        active = AlertDispatch.run_id.is_not(None) & DiagnosticRun.status.in_(
            (RunStatus.QUEUED, RunStatus.RUNNING)
        )
        eligible = active
        if window_sec > 0:
            eligible = active | (DiagnosticRun.created_at > now - timedelta(seconds=window_sec))
        latest = (
            await sess.execute(
                select(DiagnosticRun.id, DiagnosticRun.session_id, active.label("active"))
                .outerjoin(AlertDispatch)
                .where(DiagnosticRun.alert_id == alert_id, eligible)
                .order_by(active.desc(), DiagnosticRun.created_at.desc(), DiagnosticRun.id.desc())
                .limit(1)
            )
        ).first()
        if latest:
            await sess.execute(
                update(AlertDispatch)
                .where(AlertDispatch.run_id == latest.id)
                .values(delivery_count=AlertDispatch.delivery_count + count)
            )
            return Admission("active" if latest.active else "window", latest.id, latest.session_id)

        run_id = str(uuid4())
        session_id = f"alertmanager-{run_id}"
        sess.add(
            DiagnosticRun(
                id=run_id,
                alert_id=alert_id,
                session_id=session_id,
                trace_id=run_id,
                query=query,
                status=RunStatus.QUEUED,
                created_at=now,
            )
        )
        # 两个模型未配置 ORM 关系，显式刷新父行保证外键顺序。
        await sess.flush()
        sess.add(AlertDispatch(run_id=run_id, alert_meta=meta, delivery_count=count))
        return Admission("created", run_id, session_id)


@dataclass(frozen=True)
class ClaimedRun:
    run_id: str | None
    session_id: str
    query: str
    meta: dict
    version: int = 0
    created_at: datetime | None = None


async def claim_next() -> ClaimedRun | None:
    async with db.get_session() as sess:
        # 空队列只读。先结束读事务再竞争写入，避免 SQLite 读锁升级。
        async with sess.begin():
            row = (
                await sess.execute(
                    select(DiagnosticRun.id, DiagnosticRun.version)
                    .join(AlertDispatch)
                    .where(DiagnosticRun.status == RunStatus.QUEUED)
                    .order_by(DiagnosticRun.created_at, DiagnosticRun.id)
                    .limit(1)
                )
            ).first()
        if not row:
            return None

        async with sess.begin():
            run = (
                await sess.execute(
                    update(DiagnosticRun)
                    .where(
                        DiagnosticRun.id == row.id,
                        DiagnosticRun.status == RunStatus.QUEUED,
                        DiagnosticRun.version == row.version,
                    )
                    .values(status=RunStatus.RUNNING, version=row.version + 1, updated_at=_utcnow())
                    .returning(DiagnosticRun)
                )
            ).scalar_one_or_none()
            if not run:
                return None
            job = await sess.get(AlertDispatch, run.id)
            return ClaimedRun(
                run.id,
                run.session_id,
                run.query,
                job.alert_meta,
                run.version,
                run.created_at.replace(tzinfo=timezone.utc),
            )


async def expire_stale() -> int:
    """给正常超时留一分钟结算，结果不明时只记失败，不自动重放外部调用。"""
    now = _utcnow()
    async with db.get_session() as sess, sess.begin():
        result = await sess.execute(
            update(DiagnosticRun)
            .where(
                DiagnosticRun.status == RunStatus.RUNNING,
                DiagnosticRun.id.in_(select(AlertDispatch.run_id)),
                DiagnosticRun.updated_at < now - timedelta(seconds=RUN_TIMEOUT + 60),
            )
            .values(
                status=RunStatus.FAILED,
                version=DiagnosticRun.version + 1,
                error="执行超时或工作进程中断，结果未知",
                updated_at=now,
            )
            .execution_options(synchronize_session=False)
        )
        return result.rowcount


@dataclass
class RunResult:
    status: str = RunStatus.FAILED
    error: str = ""
    report: str = ""
    started_at: datetime | None = None
    duration_ms: int = 0
    experts: list[str] = field(default_factory=list)
    tools: list[ToolExecution] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    tool_calls: int = 0


async def finish_dispatch(claim: ClaimedRun, result: RunResult) -> bool:
    """先认领终态写入权，同一事务保存明细。回收后的迟到结果不得留下孤立明细。"""
    async with db.get_session() as sess, sess.begin():
        finished = await sess.scalar(
            update(DiagnosticRun)
            .where(
                DiagnosticRun.id == claim.run_id,
                DiagnosticRun.status == RunStatus.RUNNING,
                DiagnosticRun.version == claim.version,
            )
            .values(
                status=result.status,
                version=claim.version + 1,
                report=result.report,
                error=result.error,
                duration_ms=result.duration_ms,
                input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
                total_tokens=result.total_tokens,
                tool_calls=result.tool_calls,
            )
            .returning(DiagnosticRun.id)
        )
        if not finished:
            return False
        # 只更新本次执行产生的字段，不能覆盖并发接入时递增的投递数。
        await sess.execute(
            update(AlertDispatch)
            .where(AlertDispatch.run_id == claim.run_id)
            .values(started_at=result.started_at, experts=result.experts)
        )
        sess.add_all(result.tools)
        return True
