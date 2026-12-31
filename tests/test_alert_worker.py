"""调度、恢复与诊断事件消费，使用临时文件库和真实异步会话。"""

import asyncio
from datetime import timedelta

import pytest
from prometheus_client import REGISTRY
from sqlalchemy import select

import app.db.dispatch as dispatch
import app.db.session as db
from app.api.v1.runs import get_run as get_detail
from app.db.models import DiagnosticRun, RunStatus, ToolExecution
from app.db.persistence import persistence
from app.services import aiops_service, alert_worker


@pytest.fixture(autouse=True)
async def database(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/jobs.db")
    db.reset_for_tests()
    assert await db.init_db()
    yield
    await db.close_db()


async def enqueue(key="demo", window=900):
    return await dispatch.admit_alert(
        fingerprint=key,
        meta={"alertname": "告警", "instance": "demo", "severity": "high"},
        query="故障描述",
        count=1,
        window_sec=window,
    )


async def get_run(run_id):
    async with db.get_session() as s:
        return await s.get(DiagnosticRun, run_id)


async def test_two_workers_one_claim():
    queued = await enqueue()
    assert (await enqueue(window=0)).reason == "active"
    results = await asyncio.gather(*(dispatch.claim_next() for _ in range(8)))
    (claim,) = [item for item in results if item is not None]
    assert claim.run_id == queued.run_id and claim.version == 2
    assert (await enqueue(window=0)).run_id == claim.run_id
    assert (await get_run(claim.run_id)).status == RunStatus.RUNNING


async def test_same_timestamp_prefers_active_run(monkeypatch):
    now = dispatch._utcnow()
    monkeypatch.setattr(dispatch, "_utcnow", lambda: now)
    # 相同时间下旧单编号更大，单纯按时间和编号排序会遮住新建的在途单。
    monkeypatch.setattr(dispatch, "uuid4", iter(["200", "100", "101"]).__next__)
    await enqueue()
    claim = await dispatch.claim_next()
    assert await dispatch.finish_dispatch(claim, dispatch.RunResult(status=RunStatus.SUCCESS))
    second = await enqueue(window=0)
    third = await enqueue(window=0)
    assert third.reason == "active" and third.run_id == second.run_id


async def test_restart_drains_queue(monkeypatch):
    queued = await enqueue()
    await db.close_db()
    assert await db.init_db()
    loop = asyncio.get_running_loop()
    completed = asyncio.Event()
    calls = []

    async def fake(query, **kwargs):
        calls.append(kwargs["session_id"])
        yield {"type": "start"}
        yield {"type": "report", "data": {"report": "完成"}}
        yield {"type": "complete"}

    monkeypatch.setattr(aiops_service, "stream_diagnose", fake)
    async with alert_worker.workers(lambda record: loop.call_soon_threadsafe(completed.set)):
        await asyncio.wait_for(completed.wait(), timeout=5)
    assert calls == [queued.session_id]
    assert (await get_run(queued.run_id)).status == RunStatus.SUCCESS


async def test_expired_run_rejects_late_finish(monkeypatch):
    legacy = await persistence.start_run(query="交互运行")
    await enqueue()
    claim = await dispatch.claim_next()
    now = dispatch._utcnow() + timedelta(seconds=1900)
    monkeypatch.setattr(dispatch, "_utcnow", lambda: now)
    assert await dispatch.expire_stale() == 1
    assert await dispatch.expire_stale() == 0
    result = dispatch.RunResult(
        status=RunStatus.SUCCESS, tools=[ToolExecution(run_id=claim.run_id, tool_name="late")]
    )
    assert not await dispatch.finish_dispatch(claim, result)
    async with db.get_session() as s:
        assert not (await s.scalars(select(ToolExecution))).all()
    assert (await get_run(claim.run_id)).status == RunStatus.FAILED
    assert (await get_run(legacy)).status == RunStatus.RUNNING


async def test_shutdown_stops_consumer(monkeypatch):
    started = asyncio.Event()

    async def blocking(query, **kwargs):
        yield {"type": "start"}
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(aiops_service, "stream_diagnose", blocking)
    queued = await enqueue()
    active = sample("active_diagnoses")
    async with alert_worker.workers(lambda record: None):
        await asyncio.wait_for(started.wait(), 5)
    assert (await get_run(queued.run_id)).status == RunStatus.FAILED
    assert sample("active_diagnoses") == active


async def test_background_waits_for_capacity(monkeypatch):
    sem = asyncio.Semaphore(1)
    monkeypatch.setattr(aiops_service, "_agent_semaphore", sem)
    async with sem:
        interactive = aiops_service.stream_diagnose("手工诊断")
        assert (await anext(interactive))["stage"] == "concurrency_limited"
        background = aiops_service.stream_diagnose("后台", wait_for_slot=True)
        task = asyncio.create_task(anext(background))
        await asyncio.sleep(0)
        assert not task.done()
    assert (await task)["type"] == "start"
    await background.aclose()
    assert not sem.locked()


def sample(name, **labels):
    return REGISTRY.get_sample_value("aiops_" + name, labels) or 0


@pytest.mark.parametrize(
    "end,status",
    [
        ("complete", "SUCCESS"),
        ("action_request", "WAITING_HITL"),
        ("error", "FAILED"),
        ("partial", "FAILED"),
        ("budget_exceeded", "FAILED"),
        ("truncated", "FAILED"),
        ("exception", "FAILED"),
        ("empty", "FAILED"),
        ("timeout", "FAILED"),
    ],
)
async def test_stream_outcome(monkeypatch, end, status):
    marker = "PRIVATE_INPUT_NOT_FOR_STORAGE"
    start = dispatch._utcnow()
    monkeypatch.setattr(dispatch, "_utcnow", lambda: start)
    await enqueue()
    await enqueue()
    claim = await dispatch.claim_next()

    async def stream(*args, **kwargs):
        # 领取后仍需等待共享并发额度，这段时间必须计入排队。
        monkeypatch.setattr(dispatch, "_utcnow", lambda: start + timedelta(seconds=2))
        yield {"type": "start"}
        yield {"type": "skills_selected", "data": {"skills": ["network", "database"]}}
        yield {"type": "usage", "data": {"input_tokens": 100, "output_tokens": 23}}
        yield {
            "type": "tool_call",
            "data": {
                "name": "check",
                "status": "circuit_open",
                "elapsed_ms": 4,
                "args": marker,
                "result_preview": marker,
            },
        }
        if end != "empty":
            yield {"type": "report", "data": {"report": "故障报告"}}
        if end == "exception":
            raise RuntimeError(marker)
        if end == "timeout":
            raise TimeoutError
        yield {
            "type": "progress",
            "stage": "stats",
            "data": {
                "input_tokens": 100,
                "output_tokens": 23,
                "total_tokens": 123,
                "tool_calls": 1,
            },
        }
        if end == "action_request":
            yield {"type": end, "data": {"plan": "提议"}}
        if end == "error":
            yield {"type": end, "stage": "diagnosis_failed", "message": marker}
        elif end == "budget_exceeded":
            yield {"type": "error", "stage": end, "message": marker}
        elif end == "partial":
            yield {"type": "complete", "data": {"outcome": "partial"}}
        elif end != "truncated":
            yield {"type": "complete"}

    monkeypatch.setattr(aiops_service, "stream_diagnose", stream)
    history = []
    before = sample("diagnostic_total", status=status.lower())
    active = sample("active_diagnoses")
    queue = sample("alert_queue_wait_seconds_sum")
    tokens = sample("token_usage_total", kind="input")
    await alert_worker.run_diagnosis(claim, history.append)
    run = await get_run(claim.run_id)
    assert run.status == status and bool(run.error) == (status == "FAILED")
    if end == "partial":
        assert run.error == "partial_diagnosis" and history[0]["report"] == "故障报告"
    if end == "budget_exceeded":
        assert run.error == "budget_exceeded"
    assert (run.input_tokens, run.output_tokens, run.total_tokens, run.tool_calls) == (
        100,
        23,
        123,
        1,
    )
    assert marker not in run.error and marker not in str(history)
    assert history[0]["status"] == status and history[0]["selected_skill"] == "network"
    async with db.get_session() as s:
        tool = (await s.scalars(select(ToolExecution))).one()
        assert (tool.status, tool.args, tool.result_preview) == ("circuit_open", {}, "")
    detail = (await get_detail(claim.run_id)).data
    assert detail.experts == ["network", "database"]
    assert detail.delivery_count == 2 and detail.queue_ms == 2000
    assert detail.input_tokens == 100 and detail.output_tokens == 23
    assert sample("active_diagnoses") == active
    assert sample("diagnostic_total", status=status.lower()) - before == 1
    assert sample("alert_queue_wait_seconds_sum") - queue == pytest.approx(2)
    assert sample("token_usage_total", kind="input") - tokens == 100


async def test_history_failure_does_not_retry(monkeypatch):
    async def stream(*args, **kwargs):
        yield {"type": "skill_selected", "data": {"skill": "host"}}
        yield {"type": "report", "data": {"report": "故障报告"}}
        yield {"type": "complete"}

    def broken_history(row):
        raise OSError("历史不可写")

    monkeypatch.setattr(aiops_service, "stream_diagnose", stream)
    await enqueue()
    claim = await dispatch.claim_next()
    failures = sample("alert_write_failures_total", target="history")
    await alert_worker.run_diagnosis(claim, broken_history)
    assert (await get_run(claim.run_id)).status == "SUCCESS"
    assert (await get_detail(claim.run_id)).data.experts == ["host"]
    assert not await dispatch.claim_next()
    assert sample("alert_write_failures_total", target="history") - failures == 1


async def test_planner_failure_no_approval(monkeypatch):
    from app.agents import remediation_planner
    from app.agents.graph import route_after_remediation
    from app.agents.verification import assess

    async def broken(**kwargs):
        raise RuntimeError("规划失败")

    monkeypatch.setattr(remediation_planner, "get_chat_llm", lambda **kwargs: object())
    monkeypatch.setattr(remediation_planner, "ainvoke_structured", broken)
    # 无证据时会在规划前短路，此处必须提供可核实的异常，才能覆盖规划失败分支。
    analysis = assess([{
        "id": "E0123456789ab", "tool": "get_local_cpu_memory", "skill": "generic_oncall",
        "step": 1, "target": "local", "metric": "cpu_percent", "signal": "abnormal",
        "status": "ok", "summary": "CPU 使用率 97%",
    }])
    output = await remediation_planner.remediation_planner_node({"response": "已有诊断", "analysis": analysis})
    assert route_after_remediation(output) != "action_executor"
    events = [e async for e in aiops_service._convert_node_event("remediation_planner", output)]
    assert [e["type"] for e in events] == ["error"]


async def test_storage_failure_is_observable(monkeypatch):
    async def stream(*args, **kwargs):
        yield {"type": "start"}
        yield {"type": "report", "data": {"report": "报告"}}
        yield {"type": "complete"}

    async def fail(*args):
        raise OSError

    monkeypatch.setattr(aiops_service, "stream_diagnose", stream)
    monkeypatch.setattr(dispatch, "finish_dispatch", fail)
    await enqueue()
    claim = await dispatch.claim_next()
    failures = sample("alert_write_failures_total", target="result")
    active = sample("active_diagnoses")
    await alert_worker.run_diagnosis(claim, lambda row: None)
    assert sample("alert_write_failures_total", target="result") - failures == 1
    assert sample("active_diagnoses") == active
    assert not await dispatch.claim_next()


async def test_cancel_during_commit_does_not_report_success(monkeypatch):
    saving = asyncio.Event()

    async def stream(*args, **kwargs):
        yield {"type": "start"}
        yield {"type": "report", "data": {"report": "报告"}}
        yield {"type": "complete"}

    async def blocked(*args):
        saving.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(aiops_service, "stream_diagnose", stream)
    monkeypatch.setattr(dispatch, "finish_dispatch", blocked)
    await enqueue()
    claim = await dispatch.claim_next()
    active = sample("active_diagnoses")
    success = sample("diagnostic_total", status="success")
    history = []
    task = asyncio.create_task(alert_worker.run_diagnosis(claim, history.append))
    await asyncio.wait_for(saving.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not history and (await get_run(claim.run_id)).status == RunStatus.RUNNING
    assert sample("active_diagnoses") == active
    assert sample("diagnostic_total", status="success") == success


async def test_late_completion_does_not_report_success(monkeypatch):
    await enqueue()
    claim = await dispatch.claim_next()

    async def late(*args, **kwargs):
        yield {"type": "start"}
        future = dispatch._utcnow() + timedelta(seconds=1900)
        monkeypatch.setattr(dispatch, "_utcnow", lambda: future)
        assert await dispatch.expire_stale() == 1
        yield {"type": "report", "data": {"report": "迟到的报告"}}
        yield {"type": "complete"}

    monkeypatch.setattr(aiops_service, "stream_diagnose", late)
    success = sample("diagnostic_total", status="success")
    history = []
    await alert_worker.run_diagnosis(claim, history.append)
    assert not history
    assert sample("diagnostic_total", status="success") == success
