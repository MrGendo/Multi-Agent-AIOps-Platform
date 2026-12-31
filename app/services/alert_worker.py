"""每个进程只启动有限个消费者。数据库是任务来源，唤醒信号仅缩短等待。"""

import asyncio
import time
from collections.abc import Callable
from contextlib import asynccontextmanager

from loguru import logger

from app.core import metrics
from app.db import dispatch
from app.db.models import RunStatus, ToolExecStatus, ToolExecution
from app.runtime.agent_harness import get_agent_harness
from app.services import aiops_service

HistoryWriter = Callable[[dict], None]


async def run_diagnosis(claim: dispatch.ClaimedRun, write_history: HistoryWriter) -> None:
    result = dispatch.RunResult()
    started = time.monotonic()
    events = 0
    complete = waiting = cancelled = False
    stats = {}
    try:
        async with asyncio.timeout(dispatch.RUN_TIMEOUT):
            async for event in aiops_service.stream_diagnose(
                claim.query,
                session_id=claim.session_id,
                wait_for_slot=True,
            ):
                events += 1
                kind, data = event["type"], event.get("data") or {}
                if kind == "start" and result.started_at is None:
                    started = time.monotonic()
                    result.started_at = dispatch._utcnow()
                    metrics.record_diagnostic_start(
                        (result.started_at - claim.created_at).total_seconds()
                        if claim.created_at
                        else None
                    )
                elif kind in ("skills_selected", "skill_selected"):
                    for skill in data.get("skills") or [data.get("skill")]:
                        if skill and skill not in result.experts:
                            result.experts.append(skill)
                elif kind == "report":
                    result.report = data.get("report") or result.report
                elif kind == "error":
                    # 消息可能包含工具参数或堆栈，只持久化已知的失败类别。
                    stage = event.get("stage")
                    result.error = (
                        stage
                        if stage in ("diagnosis_failed", "concurrency_limited", "planning_failed", "budget_exceeded")
                        else "stream_error"
                    )
                elif kind == "action_request":
                    waiting = bool((data.get("plan") or "").strip())
                elif kind == "complete":
                    complete = True
                    if data.get("outcome") == "partial":
                        # 沿用现有失败终态，保留部分报告供人工复核，不增加成功计数。
                        result.error = "partial_diagnosis"
                elif kind == "tool_call":
                    status = data.get("status")
                    if status not in (ToolExecStatus.OK, ToolExecStatus.CIRCUIT_OPEN):
                        status = ToolExecStatus.FAILED
                    result.tools.append(
                        ToolExecution(
                            run_id=claim.run_id,
                            tool_name=data["name"][:255],
                            status=status,
                            elapsed_ms=int(data.get("elapsed_ms") or 0),
                            created_at=dispatch._utcnow(),
                        )
                    )
                elif kind == "usage":
                    result.input_tokens += int(data.get("input_tokens") or 0)
                    result.output_tokens += int(data.get("output_tokens") or 0)
                    result.total_tokens += int(data.get("total_tokens") or 0)
                elif kind == "progress" and event.get("stage") == "stats":
                    stats = data

        if not result.error:
            if not complete or not result.report.strip():
                result.error = "incomplete_stream"
            else:
                result.status = RunStatus.WAITING_HITL if waiting else RunStatus.SUCCESS
    except asyncio.CancelledError:
        result.error = "任务取消，结果未知"
        cancelled = True
    except TimeoutError:
        result.error = "诊断超时"
    except Exception as exc:
        result.error = type(exc).__name__

    # 统计帧是增量的汇总，不能再次累加。流异常断开时保留已观测到的成本。
    result.input_tokens = stats.get("input_tokens", result.input_tokens)
    result.output_tokens = stats.get("output_tokens", result.output_tokens)
    result.total_tokens = stats.get("total_tokens", result.total_tokens) or (
        result.input_tokens + result.output_tokens
    )
    result.tool_calls = stats.get("tool_calls", len(result.tools))
    elapsed = time.monotonic() - started
    result.duration_ms = int(elapsed * 1000) if result.started_at else 0
    try:
        await _save_result(claim, result, events, elapsed, write_history)
    finally:
        if cancelled:
            raise asyncio.CancelledError


async def _save_result(
    claim: dispatch.ClaimedRun,
    result: dispatch.RunResult,
    events: int,
    elapsed: float,
    write_history: HistoryWriter,
) -> None:
    metrics.record_tokens(result.input_tokens, result.output_tokens)
    try:
        if claim.run_id and not await dispatch.finish_dispatch(claim, result):
            # 超时回收已生效，丢弃迟到结果，监控也不能再计一次成功。
            result.status = RunStatus.FAILED
            return
    except asyncio.CancelledError:
        # 取消可能发生在事务提交中，结果未知时不能上报成功或继续写历史。
        result.status = RunStatus.FAILED
        metrics.record_alert_write_failure("result")
        raise
    except Exception as exc:
        result.status, result.error = RunStatus.FAILED, "persistence_failed"
        metrics.record_alert_write_failure("result")
        logger.warning(f"诊断结果写入失败：{type(exc).__name__}")
    finally:
        metrics.record_diagnostic_end(
            result.status.lower(), elapsed, started=result.started_at is not None
        )

    record = {
        "run_id": claim.run_id,
        "session_id": claim.session_id,
        "alert": claim.meta,
        "query": claim.query,
        "selected_skill": next(iter(result.experts), ""),
        "selected_skills": result.experts,
        "status": result.status,
        "event_count": events,
        "started_at": result.started_at.isoformat() if result.started_at else "",
        "finished_at": dispatch._utcnow().isoformat(),
        "report": result.report,
        "error": result.error,
        "total_tokens": result.total_tokens,
        "tool_calls": result.tool_calls,
    }
    try:
        await asyncio.to_thread(write_history, record)
    except Exception as exc:
        metrics.record_alert_write_failure("history")
        logger.warning(f"诊断历史追加失败：{type(exc).__name__}")


async def _consume(wake: asyncio.Event, write_history: HistoryWriter) -> None:
    while True:
        wake.clear()
        try:
            claim = await dispatch.claim_next()
            if claim:
                await run_diagnosis(claim, write_history)
                continue
        except Exception as exc:
            logger.warning(f"后台告警处理失败：{type(exc).__name__}")
        try:
            await asyncio.wait_for(wake.wait(), 2)
        except TimeoutError:
            pass


async def _recover() -> None:
    while True:
        try:
            await dispatch.expire_stale()
        except Exception as exc:
            logger.warning(f"过期诊断检查失败：{type(exc).__name__}")
        await asyncio.sleep(30)


@asynccontextmanager
async def workers(write_history: HistoryWriter):
    wake = asyncio.Event()
    tasks = [
        asyncio.create_task(_consume(wake, write_history))
        for _ in range(get_agent_harness().agent_max_concurrency())
    ]
    tasks.append(asyncio.create_task(_recover()))
    try:
        yield wake
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
