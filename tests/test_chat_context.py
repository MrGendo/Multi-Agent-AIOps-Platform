"""只用虚构的告警和搜索结果验证对话边界。"""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from app.services import chat_memory, rag_service
from app.services.rag import web_context


async def test_reports_do_not_cross_sessions(monkeypatch):
    cache = AsyncMock()
    monkeypatch.setattr(chat_memory, "_get_redis", AsyncMock(return_value=cache))
    rows = {}

    async def push(key, data):
        rows.setdefault(key, []).insert(0, data)

    cache.lpush.side_effect = push
    cache.lrange.side_effect = lambda key, start, end: rows.get(key, [])[start:end + 1]
    for name in ("alpha", "beta"):
        await chat_memory.append_diagnosis_report(f"仅供 {name} 核对", session_id=name)
    assert len(rows) == 2
    for name in ("alpha", "beta"):
        found = await chat_memory.get_recent_diagnosis_reports(session_id=name)
        assert [r["report"] for r in found] == [f"仅供 {name} 核对"]
    assert not await chat_memory.get_recent_diagnosis_reports(session_id="default")
    assert not await chat_memory.get_recent_diagnosis_reports(session_id="gamma")
    assert all(json.loads(row[0])["session_id"] not in key for key, row in rows.items())


@pytest.mark.parametrize("context", ["summary", "assistant", "report"])
async def test_search_only_sends_referenced_topics(monkeypatch, context):
    monkeypatch.setattr(web_context.settings, "rag_chat_web_search_enabled", True)
    monkeypatch.setattr(web_context.settings, "rag_chat_web_search_keywords", "redis,mysql")
    search = Mock(return_value=[])
    monkeypatch.setattr(web_context, "search", search)
    args = {
        "enabled": True,
        "summary": "Redis" if context == "summary" else "",
        "recent_messages": [{"role": context, "content": "Redis"}],
        "extra_reports": ["Redis"] if context == "report" else [],
    }
    await web_context.build_web_context("订单甲 Redis 延迟，另查 MySQL", **args)
    assert search.call_count == 1 and search.call_args.args[0] == "redis"


@pytest.mark.parametrize("question", ["新主题 MySQL", "Redis 私钥", "TestRedis", "无关信息"])
async def test_unreferenced_search_is_skipped(monkeypatch, question):
    monkeypatch.setattr(web_context.settings, "rag_chat_web_search_enabled", True)
    search = Mock(return_value=[])
    monkeypatch.setattr(web_context, "search", search)
    result = await web_context.build_web_context(
        question, summary="Redis", recent_messages=[{"role": "user", "content": "MySQL"}],
        enabled=True,
    )
    assert not search.called and result[-1]


async def test_clear_removes_only_current_report_cache(monkeypatch):
    cache = AsyncMock()
    monkeypatch.setattr(chat_memory, "_get_redis", AsyncMock(return_value=cache))
    assert await chat_memory.clear_session("first")
    keys = cache.delete.await_args.args
    assert chat_memory._reports_key("first") in keys
    assert chat_memory._reports_key("other") not in keys


@pytest.mark.parametrize("disconnect", [False, True])
async def test_chat_tool_stream_closes_when_queue_is_full(monkeypatch, disconnect):
    from app.agents.stream_sink import emit

    stopped = asyncio.Event()

    async def tool_round(**kwargs):
        try:
            for _ in range(2049):
                await emit({"type": "step_token", "content": "字"})
            if disconnect:
                await asyncio.Event().wait()
            return {"messages": []}
        finally:
            stopped.set()

    monkeypatch.setattr(chat_memory, "load_session", AsyncMock(return_value={}))
    monkeypatch.setattr(chat_memory, "get_recent_diagnosis_reports", AsyncMock(return_value=[]))
    monkeypatch.setattr(chat_memory, "append_message", AsyncMock())
    monkeypatch.setattr(rag_service, "compact_if_needed", AsyncMock())
    monkeypatch.setattr(rag_service, "rewrite_question", AsyncMock(return_value="查询"))
    monkeypatch.setattr(rag_service, "build_context", AsyncMock(side_effect=TimeoutError("内部详情")))
    monkeypatch.setattr(rag_service, "get_chat_llm", Mock())
    monkeypatch.setattr(rag_service, "_select_rag_tools", lambda: [SimpleNamespace(name="read")])
    monkeypatch.setattr(rag_service, "run_parallel_agent", tool_round)
    stream = rag_service.stream_chat("查询")
    async with asyncio.timeout(5):
        events = []
        async for event in stream:
            events.append(event)
            if disconnect and event["type"] == "token":
                break
        await stream.aclose()
        await stopped.wait()
    assert sum(e["type"] == "token" for e in events) == (1 if disconnect else 2049)
    assert "内部详情" not in str(events)
    assert any(e.get("stage") == "retrieve_degraded" for e in events)
    assert not any(e.get("stage") == "retrieve_done" for e in events)


async def test_web_failure_omits_provider_details(monkeypatch):
    monkeypatch.setattr(web_context.settings, "rag_chat_web_search_enabled", True)
    monkeypatch.setattr(web_context.settings, "rag_chat_web_search_keywords", "redis")
    search = Mock(side_effect=RuntimeError("上游内部详情"))
    monkeypatch.setattr(web_context, "search", search)
    result = await web_context.build_web_context(
        "Redis", summary="Redis", recent_messages=[], enabled=True,
    )
    search.assert_called_once()
    assert result[-1] and "上游内部详情" not in str(result)


async def test_disconnect_after_retrieval_stops_web_search(monkeypatch):
    started, stopped = asyncio.Event(), asyncio.Event()

    async def search(*args, **kwargs):
        try:
            started.set()
            await asyncio.Event().wait()
        finally:
            stopped.set()

    async def retrieve(*args):
        await started.wait()
        return "", 0, [], []

    monkeypatch.setattr(chat_memory, "load_session", AsyncMock(return_value={}))
    monkeypatch.setattr(chat_memory, "get_recent_diagnosis_reports", AsyncMock(return_value=[]))
    monkeypatch.setattr(rag_service, "rewrite_question", AsyncMock(return_value="查询"))
    monkeypatch.setattr(rag_service, "build_context", retrieve)
    monkeypatch.setattr(rag_service, "build_web_context", search)
    stream = rag_service.stream_chat("查询", web_search=True)
    async with asyncio.timeout(5):
        async for event in stream:
            if event.get("stage") == "retrieve_done":
                break
        await stream.aclose()
        assert stopped.is_set()
