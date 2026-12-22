"""对话式告警关联研判 (correlation) 离线单测 — 全 mock, 无真实 LLM/网络."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.security import correlation as corr


# ---------- 持久化 round-trip ----------
def test_session_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    s = corr.create_session("corr-test-1")
    s.alerts.append(corr.CorrAlert(raw="[HIGH] WAF: SQL注入 src=1.2.3.4", source="safeline", src_ip="1.2.3.4"))
    s.turns.append(corr.CorrTurn(role="user", content="告警1", tools_used=[], ts="t1"))
    corr.save_session(s)

    loaded = corr.get_session("corr-test-1")
    assert loaded is not None
    assert loaded.alerts[0].src_ip == "1.2.3.4"
    assert loaded.turns[0].content == "告警1"
    assert loaded.status == "active"

    items = corr.list_sessions(limit=5)
    assert any(i["cid"] == "corr-test-1" for i in items)


def test_reported_session_rejects_turn(tmp_path, monkeypatch):
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    s = corr.create_session("corr-test-2")
    s.status = "reported"
    corr.save_session(s)

    async def noop(etype, data):
        pass

    import asyncio
    result = asyncio.run(corr.correlation_turn("corr-test-2", "再补一条", emit=noop))
    # 契约: reported 会话返回 error dict 并发 corr_error 事件, 不抛异常
    assert result.get("error") == "session_reported"


# ---------- FakeLLM 桩 ----------
class _Msg:
    def __init__(self, content, tool_calls=None):
        self.content = content
        self.tool_calls = tool_calls or []


class _FakeLLM:
    def __init__(self):
        self.n = 0

    def bind_tools(self, tools):
        return self

    async def ainvoke(self, messages):
        self.n += 1
        if self.n == 1:
            return _Msg("我先查 DNS", tool_calls=[
                {"name": "dns_lookup", "id": "tc1", "args": {"domain": "evil.example"}}])
        return _Msg("调查完成")


@pytest.mark.asyncio
async def test_turn_event_sequence(tmp_path, monkeypatch):
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    events = []

    async def emit(etype, data):
        if etype == "corr_alert_added":
            saved = json.loads((tmp_path / f"{data['cid']}.json").read_text())
            assert saved["alerts"][data["alert_index"]]["raw"] == saved["turns"][-1]["content"]
        events.append((etype, data))

    fake = _FakeLLM()

    async def fake_structured(**kw):
        return corr.CorrelationAnswer(
            verdict_estimate="suspicious", confidence=0.6,
            summary="同源 IP 关联", correlation_points=["IP 相同"],
            next_hints=["补充 auth 日志"])

    class _FakeToolResult:
        content = "A 1.2.3.4"

    async def fake_safe_invoke(tool, tc):
        return _FakeToolResult()

    class _FakeTool:
        name = "dns_lookup"

        def arun(self, args=None):
            return "ok"

    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: fake)
    monkeypatch.setattr(corr, "ainvoke_structured", fake_structured)
    monkeypatch.setattr(corr, "_get_tool", lambda name: _FakeTool())
    import app.runtime.tool_runner as tr
    monkeypatch.setattr(tr, "_safe_invoke_tool", fake_safe_invoke)

    answer = await corr.correlation_turn("", "[HIGH] WAF SQL注入 src=1.2.3.4", emit=emit)
    types = [t for t, _ in events]
    assert types[0] == "corr_alert_added"
    assert "corr_tool_call" in types
    assert types[-1] == "corr_assistant"
    assert answer["summary"] == "同源 IP 关联"

    # corr_assistant 事件的 answer 嵌套在 answer 字段 (API 层平铺进事件 data)
    last_data = events[-1][1]
    assert last_data["answer"]["summary"] == "同源 IP 关联"

    # 会话内已累积告警与对话
    cid = [d.get("cid") for t, d in events if d.get("cid")][0]
    s = corr.get_session(cid)
    assert s is not None
    assert len(s.alerts) == 1
    assert len(s.turns) == 2  # user + assistant


@pytest.mark.asyncio
async def test_tool_unavailable_degrades(tmp_path, monkeypatch):
    """工具不可用时事件流仍完整 (fail-soft)."""
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    events = []

    async def emit(etype, data):
        events.append((etype, data))

    fake = _FakeLLM()

    async def fake_structured(**kw):
        return corr.CorrelationAnswer(
            verdict_estimate="inconclusive", confidence=0.3,
            summary="工具不可用, 无法深查", correlation_points=[], next_hints=[])

    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: fake)
    monkeypatch.setattr(corr, "ainvoke_structured", fake_structured)
    monkeypatch.setattr(corr, "_get_tool", lambda name: None)

    answer = await corr.correlation_turn("", "内网扫描告警 10.0.0.9", emit=emit)
    types = [t for t, _ in events]
    assert "corr_alert_added" in types
    assert types[-1] == "corr_assistant"
    assert answer["verdict_estimate"] == "inconclusive"


@pytest.mark.asyncio
async def test_generate_report_persists(tmp_path, monkeypatch):
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    s = corr.create_session("corr-rep-1")
    s.alerts.append(corr.CorrAlert(raw="[HIGH] WAF: SQL注入 src=1.2.3.4", source="safeline"))
    s.alerts.append(corr.CorrAlert(raw="[HIGH] HIDS: 异常进程", source="wazuh"))
    s.turns.append(corr.CorrTurn(role="user", content="a", tools_used=[], ts="t"))
    corr.save_session(s)

    async def fake_structured(**kw):
        return corr.CorrelationReport(
            verdict="malicious", severity="HIGH", confidence=0.85,
            attack_chain=["初始探测", "SQL 注入", "落地 webshell"],
            correlations=[{"alerts_involved": [0, 1], "link": "同源 IP"}],
            mitre=["T1190"], key_evidence=["WAF 拦截记录"],
            response_actions=["封禁源 IP"], conclusion="确认为攻击链")

    monkeypatch.setattr(corr, "ainvoke_structured", fake_structured)
    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: _FakeLLM())

    report = await corr.generate_correlation_report("corr-rep-1", emit=None)
    assert report["verdict"] == "malicious"
    assert report["attack_chain"][0] == "初始探测"

    s2 = corr.get_session("corr-rep-1")
    assert s2.status == "reported"
    assert s2.report["mitre"] == ["T1190"]


def test_untrusted_wrapping(tmp_path, monkeypatch):
    """注入防御: 告警原文进 prompt 前被 untrusted 包裹."""
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)

    session = corr.create_session("corr-wrap")
    session.alerts.append(corr.CorrAlert(raw="需复核的告警原文"))
    turn = corr._build_turn_messages(session, "补充线索")[-1]["content"]
    report = corr._build_report_messages(session)[-1]["content"]
    for content in (turn, report):
        assert '<untrusted source="alert">\n需复核的告警原文\n</untrusted>' in content
    assert '<untrusted source="user_input">\n补充线索\n</untrusted>' in turn


# ---------- disposition 落库 ----------
def test_disposition_writes_history(tmp_path, monkeypatch):
    from app.api.v1 import secops as api

    hist = tmp_path / "alert_history.jsonl"
    monkeypatch.setattr(api, "_HISTORY_FILE", hist)

    # corr- 会话维度
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path / "corr")
    s = corr.create_session("corr-disp-1")
    corr.save_session(s)

    import asyncio
    from app.api.v1.secops import DispositionRequest

    resp = asyncio.run(api.secops_disposition(
        "corr-disp-1",
        DispositionRequest(action="resolved", note="已封禁")))
    # 端点直接返回 dict (FastAPI 序列化), recorded=True 表示落库成功
    assert resp["recorded"] is True
    assert resp["disposition"]["action"] == "resolved"

    lines = [json.loads(l) for l in hist.read_text().splitlines() if l.strip()]
    assert lines[-1]["kind"] == "disposition"
    assert lines[-1]["disposition"]["action"] == "resolved"

    s2 = corr.get_session("corr-disp-1")
    assert s2 is not None
    assert s2.disposition["action"] == "resolved"


async def test_report_and_append_are_serialized(tmp_path, monkeypatch):
    import asyncio

    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: _FakeLLM())
    monkeypatch.setattr(corr, "_load_tools", lambda: [])
    session = corr.create_session()
    session.alerts.append(corr.CorrAlert(raw="首条告警"))
    started, finish = asyncio.Event(), asyncio.Event()
    calls = []

    async def answer(**kwargs):
        calls.append(kwargs["schema_cls"])
        started.set()
        await finish.wait()
        return corr.CorrelationReport(verdict="suspicious", severity="HIGH", conclusion="待复核")

    monkeypatch.setattr(corr, "ainvoke_structured", answer)
    async with asyncio.timeout(5):
        report = asyncio.create_task(corr.generate_correlation_report(session.cid))
        await started.wait()
        extra = asyncio.create_task(corr.correlation_turn(session.cid, "补充告警"))
        await asyncio.sleep(0)
        finish.set()
        result, rejected = await asyncio.gather(report, extra)
    assert rejected["error"] == "session_reported"
    assert len(session.alerts) == 1
    assert await corr.generate_correlation_report(session.cid) == result
    assert calls == [corr.CorrelationReport]


async def test_explicit_disposition_accepts_legacy_id(tmp_path, monkeypatch):
    from fastapi import HTTPException
    from app.api.v1 import secops as api

    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    monkeypatch.setattr(api, "_HISTORY_FILE", tmp_path / "history.jsonl")
    session = corr.create_session("custom-id")
    await api.secops_correlation_disposition(session.cid, api.DispositionRequest(action="deferred"))
    saved = json.loads((tmp_path / "custom-id.json").read_text())
    assert saved["disposition"]["action"] == "deferred"
    with pytest.raises(HTTPException) as exc:
        await api.secops_triage(api.SecurityTriageRequest(query="合成告警", session_id="corr-other"))
    assert exc.value.status_code == 422


async def test_http_turn_keeps_session_and_stops_on_error(tmp_path, monkeypatch):
    import httpx
    from fastapi import FastAPI

    from app.api.v1 import secops

    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    monkeypatch.setattr(corr, "_load_tools", lambda: [])
    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: _FakeLLM())

    async def answer(**kw):
        return corr.CorrelationAnswer(verdict_estimate="suspicious", confidence=0.5, summary="继续核对")

    monkeypatch.setattr(corr, "ainvoke_structured", answer)
    app = FastAPI()
    app.include_router(secops.router)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        async def send(cid):
            resp = await client.post("/secops/correlation", json={"cid": cid, "message": "事件"})
            assert resp.status_code == 200
            return [json.loads(s[6:]) for s in resp.text.splitlines() if s.startswith("data: ")]

        first = await send("")
        cid = first[0]["cid"]
        assert cid.startswith("corr-") and len(cid) == 37
        other = await send("")
        assert other[0]["cid"] != cid
        assert first[-1]["type"] == "complete" and first[-1]["cid"] == cid
        second = await send(cid)
        assert second[-2]["answer"]["alert_count"] == 2
        assert all(ev["cid"] == cid for ev in second)
        corr.get_session(cid).status = "reported"
        failed = await send(cid)
        assert failed[-1]["type"] == "corr_error"
        assert not any(e["type"] == "complete" for e in failed)


async def test_report_failure_can_retry_in_same_session(tmp_path, monkeypatch):
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    session = corr.create_session("corr-retry")
    session.alerts.append(corr.CorrAlert(raw="临时测试告警"))

    async def unavailable(**kwargs):
        raise TimeoutError

    async def recovered(**kwargs):
        return corr.CorrelationReport(verdict="suspicious", severity="LOW", conclusion="继续核查")

    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: _FakeLLM())
    monkeypatch.setattr(corr, "ainvoke_structured", unavailable)
    result = await corr.generate_correlation_report(session.cid)
    assert result["llm_failed"] and session.status == "active"
    assert not session.report
    monkeypatch.setattr(corr, "ainvoke_structured", recovered)
    report = await corr.generate_correlation_report(session.cid)
    assert report["conclusion"] == "继续核查" and session.status == "reported"


async def test_legacy_failed_report_can_retry_after_restart(tmp_path, monkeypatch):
    from unittest.mock import AsyncMock

    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    monkeypatch.setattr(corr, "_sessions", {})
    legacy = {
        "cid": "corr-legacy", "status": "reported", "alerts": [{"raw": "已保存的告警"}],
        "report": {"llm_failed": True, "verdict": "inconclusive"},
    }
    path = tmp_path / "corr-legacy.json"
    path.write_text(json.dumps(legacy))
    assert corr.list_sessions()[0]["status"] == "active"
    session = corr.get_session("corr-legacy")
    assert session.status == "active" and session.report is None
    assert json.loads(path.read_text()) == legacy
    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: _FakeLLM())
    mock = AsyncMock(return_value=corr.CorrelationReport(verdict="benign", severity="LOW", conclusion="已核实"))
    monkeypatch.setattr(corr, "ainvoke_structured", mock)
    report = await corr.generate_correlation_report(session.cid)
    mock.assert_awaited_once()
    assert report["conclusion"] == "已核实"
    assert json.loads(path.read_text())["report"] == report


async def test_failed_persistence_does_not_confirm_evidence_or_report(tmp_path, monkeypatch):
    from unittest.mock import AsyncMock, Mock

    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    session = corr.create_session()
    session.alerts.append(corr.CorrAlert(raw="首条告警"))
    corr.save_session(session)
    emit = AsyncMock()
    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: _FakeLLM())
    mock = AsyncMock(return_value=corr.CorrelationReport(verdict="benign", severity="LOW", conclusion="已核实"))
    monkeypatch.setattr(corr, "ainvoke_structured", mock)
    with monkeypatch.context() as patch:
        patch.setattr(corr, "save_session", Mock(side_effect=OSError("磁盘不可写")))
        with pytest.raises(OSError):
            await corr.correlation_turn(session.cid, "未保存的告警", emit=emit)
        with pytest.raises(OSError):
            await corr.generate_correlation_report(session.cid, emit=emit)
    emit.assert_not_awaited()
    assert len(session.alerts) == 1 and not session.turns
    assert session.status == "active" and session.report is None
    report = await corr.generate_correlation_report(session.cid)
    saved = json.loads((tmp_path / f"{session.cid}.json").read_text())
    assert saved["status"] == "reported" and saved["report"] == report


@pytest.mark.parametrize("indices", ["0,1", [True], ["0"], [-1], [1], []])
async def test_invalid_correlations_do_not_close_session(tmp_path, monkeypatch, indices):
    from unittest.mock import AsyncMock

    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path)
    monkeypatch.setattr(corr, "_sessions", {})
    session = corr.create_session()
    session.alerts.append(corr.CorrAlert(raw="本轮唯一告警"))
    bad = corr.CorrelationReport(
        verdict="suspicious", severity="LOW", conclusion="错误引用",
        correlations=[{"alerts_involved": indices, "link": "相同地址"}],
    )
    monkeypatch.setattr(corr, "get_chat_llm", lambda **kw: _FakeLLM())
    monkeypatch.setattr(corr, "ainvoke_structured", AsyncMock(return_value=bad))
    result = await corr.generate_correlation_report(session.cid)
    assert result["llm_failed"] and session.report is None and session.status == "active"

    # 旧文件中的坏引用也不能把会话永久锁定在结案状态。
    session.status = "reported"
    session.report = bad.model_dump()
    corr.save_session(session)
    corr._sessions.clear()
    assert corr.list_sessions()[0]["status"] == "active"
    assert corr.get_session(session.cid).report is None
    valid = corr.CorrelationReport(verdict="benign", severity="LOW", conclusion="已核实")
    monkeypatch.setattr(corr, "ainvoke_structured", AsyncMock(return_value=valid))
    assert (await corr.generate_correlation_report(session.cid))["conclusion"] == "已核实"
