"""仅使用离线响应验证预算终止、并行计量和取消语义。"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from langchain_core.messages import AIMessage

from app.agents import graph
from app.agents.stream_sink import emit
from app.config import settings
from app.core.structured import ainvoke_structured
from app.runtime.budget import budgeted_stream
from app.security import service
from app.security.domain_classifier import DomainChoice
from app.services import aiops_service, rag_service


@pytest.fixture(autouse=True)
def budget(monkeypatch):
    monkeypatch.setattr(settings, "harness_max_total_tokens", 10)
    monkeypatch.setattr(settings, "harness_max_total_ms", 0)


async def collect(events):
    return [e async for e in events]


async def test_expert_budget_stops_before_planning_and_learning(monkeypatch):
    async def diagnose(*args, **kwargs):
        await emit({"type": "usage", "total_tokens": 12})
        pytest.fail("超额后应当立刻停止专家")

    planner = AsyncMock()
    monkeypatch.setattr(graph, "precheck_node", AsyncMock(return_value={}))
    monkeypatch.setattr(graph, "orchestrator_node", AsyncMock(return_value={"selected_skills": ["a"]}))
    monkeypatch.setattr(graph, "build_expert_subgraph", lambda: SimpleNamespace(ainvoke=diagnose))
    monkeypatch.setattr(graph, "remediation_planner_node", planner)
    monkeypatch.setattr(aiops_service, "_graph", graph.build_aiops_graph())
    monkeypatch.setattr(aiops_service, "consolidate_diagnosis_report", AsyncMock())
    events = await collect(aiops_service.stream_diagnose("测试", session_id="budget"))
    assert all({"type", "stage", "message", "data"} <= ev.keys() for ev in events)
    assert events[-1]["stage"] == "budget_exceeded"
    assert events[-1]["data"]["total_tokens"] == 12
    assert not any(e["type"] in ("report", "complete", "action_request") for e in events)
    planner.assert_not_called()
    aiops_service.consolidate_diagnosis_report.assert_not_called()
    assert "budget" not in aiops_service._active_sessions


async def test_deadline_interrupts_stalled_graph(monkeypatch):
    monkeypatch.setattr(settings, "harness_max_total_ms", 60)
    stopped = asyncio.Event()

    async def stream(*args, **kwargs):
        try:
            await asyncio.Event().wait()
            yield {}
        finally:
            stopped.set()

    fake = SimpleNamespace(aget_state=AsyncMock(return_value=SimpleNamespace(values={})), astream=stream)
    monkeypatch.setattr(aiops_service, "_graph", fake)
    async with asyncio.timeout(2):
        events = await collect(aiops_service.stream_diagnose("测试", session_id="slow"))
    assert events[-1]["stage"] == "budget_exceeded"
    assert stopped.is_set() and "slow" not in aiops_service._active_sessions


async def test_shared_between_branches_but_not_requests():
    @budgeted_stream
    async def run(usage):
        await asyncio.gather(*(emit({"type": "usage", "total_tokens": n}) for n in usage))
        yield {"type": "complete"}

    first, second = await asyncio.gather(collect(run([6, 4])), collect(run([3, 4])))
    assert first[-1]["stage"] == "budget_exceeded"
    assert first[-1]["data"]["total_tokens"] == 10
    assert second == [{"type": "complete"}]


async def test_domain_classification_charges_before_fallback(monkeypatch):
    model = Mock()
    model.bind.return_value.ainvoke = AsyncMock(return_value=AIMessage(
        content="{}", usage_metadata={"input_tokens": 9, "output_tokens": 2, "total_tokens": 11}
    ))

    async def classify(query):
        await ainvoke_structured(llm=model, schema_cls=DomainChoice, messages=[], model_name="test")

    monkeypatch.setattr(service, "classify_domain", classify)
    monkeypatch.setattr(aiops_service, "stream_diagnose", Mock())
    events = await collect(service.stream_triage("测试"))
    assert events[-1]["stage"] == "budget_exceeded"
    assert events[-1]["data"]["total_tokens"] == 11
    aiops_service.stream_diagnose.assert_not_called()


@pytest.mark.parametrize("tools", [False, True])
async def test_chat_stops_before_tool_or_memory_write(monkeypatch, tools):
    async def stream(messages):
        yield AIMessage(content="部分答案", tool_calls=[{"name": "read", "args": {}, "id": "1"}],
                        usage_metadata={"input_tokens": 5, "output_tokens": 6, "total_tokens": 11})

    memory = rag_service.chat_memory
    tool = SimpleNamespace(name="read", ainvoke=AsyncMock())
    llm = Mock(astream=stream)
    llm.bind_tools.return_value = llm
    monkeypatch.setattr(memory, "load_session", AsyncMock(return_value={}))
    monkeypatch.setattr(memory, "get_recent_diagnosis_reports", AsyncMock(return_value=[]))
    monkeypatch.setattr(memory, "append_message", AsyncMock())
    monkeypatch.setattr(rag_service, "rewrite_question", AsyncMock(return_value="测试"))
    monkeypatch.setattr(rag_service, "build_context", AsyncMock(return_value=("", 0, [], [])))
    monkeypatch.setattr(rag_service, "_select_rag_tools", lambda: [tool])
    monkeypatch.setattr(rag_service, "get_chat_llm", lambda **kw: llm)
    events = await collect(rag_service.stream_chat("测试", mcp_tools=tools))
    assert events[-1]["stage"] == "budget_exceeded"
    assert events[-1]["data"]["total_tokens"] == 11
    tool.ainvoke.assert_not_called()
    memory.append_message.assert_not_called()


async def test_external_cancellation_propagates():
    started = asyncio.Event()

    @budgeted_stream
    async def run():
        started.set()
        await asyncio.Event().wait()
        yield {}

    task = asyncio.create_task(collect(run()))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_missing_usage_stops_metered_run_but_not_default(monkeypatch):
    from app.runtime.budget import invoke_model

    model = AsyncMock()
    model.ainvoke.return_value = AIMessage(content="无用量")

    @budgeted_stream
    async def run():
        await invoke_model(model, [])
        yield {"type": "complete"}

    assert "未返回用量" in (await collect(run()))[-1]["message"]
    monkeypatch.setattr(settings, "harness_max_total_tokens", 0)
    assert await collect(run()) == [{"type": "complete"}]


@pytest.mark.parametrize("spent,retried", [(11, False), (None, False), (8, True)])
async def test_interrupted_stream_counts_usage_before_retry(spent, retried):
    from app.runtime.tool_runner import run_parallel_agent

    def message(usage):
        tokens = {"input_tokens": usage, "output_tokens": 0, "total_tokens": usage}
        return AIMessage(content="片段", usage_metadata=tokens if usage else None)

    async def stream(messages):
        yield message(spent)
        raise OSError("合成断流")

    llm = Mock(astream=stream, ainvoke=AsyncMock(return_value=message(2)))
    llm.bind_tools.return_value = llm

    @budgeted_stream
    async def run():
        await run_parallel_agent(llm=llm, tools=[SimpleNamespace(name="read")],
                                 system_prompt="", inputs={"messages": []})
        yield {"type": "complete"}

    events = await collect(run())
    assert llm.ainvoke.await_count == int(retried)
    assert events[-1]["stage"] == "budget_exceeded"
    assert events[-1]["data"]["total_tokens"] == (spent or 0) + (2 if retried else 0)
