"""安全研判的一致性、并发删除和处置重试回归，仅用临时目录和模拟模型。"""

import asyncio
import json
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException

from app.api.v1 import secops as api
from app.security import correlation as corr, dialogue as dlg, history_mgmt


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    monkeypatch.setattr(dlg, "SESSIONS_DIR", tmp_path / "dialogue")
    monkeypatch.setattr(corr, "CORRELATION_DIR", tmp_path / "corr")
    monkeypatch.setattr(api, "_HISTORY_FILE", tmp_path / "history.jsonl")
    monkeypatch.setattr(history_mgmt, "HISTORY_FILE", api._HISTORY_FILE)
    for module in (dlg, corr):
        monkeypatch.setattr(module, "_sessions", {})
        monkeypatch.setattr(module, "get_chat_llm", lambda **kwargs: object())
    monkeypatch.setattr(corr, "_load_tools", lambda: [])


def _dialogue():
    return dlg.create_session("合成事件", "初判", "suspicious", "LOW", "observe", {}, "",
                              base_session_id="sample", confidence=0.6)


def _history():
    return [json.loads(line) for line in api._HISTORY_FILE.read_text().splitlines() if line]


async def test_mode_changes_without_verdict_change_and_survives_reload(monkeypatch):
    session = _dialogue()
    model = AsyncMock(side_effect=[
        dlg.VerdictUpdate(reply="需复核", severity=" high ", verdict="suspicious", confidence=0.9),
        RuntimeError("离线"),
        dlg.VerdictUpdate(reply="已排查", severity="MEDIUM", verdict="suspicious"),
    ])
    monkeypatch.setattr(dlg, "ainvoke_structured", model)
    result = await api.secops_dialogue_turn(session.session_id, api.DialogueRequest(message="补证"))
    assert result["severity_changed"] and not result["verdict_changed"]
    assert result["response_mode"] == "human_approval"
    path = dlg.SESSIONS_DIR / f"{session.session_id}.json"
    saved = json.loads(path.read_text())
    assert saved["verdict_updates"][-1]["severity"] == "HIGH"
    assert saved["response_mode"] == "human_approval"
    # 模拟旧版错误组合，恢复后不应继续沿用初始响应模式。
    saved["response_mode"] = "observe"
    path.write_text(json.dumps(saved))
    dlg._sessions.clear()
    restored = await api.secops_dialogue_detail(session.session_id)
    assert restored["response_mode"] == "human_approval"
    failed = await api.secops_dialogue_turn(session.session_id, api.DialogueRequest(message="追问"))
    assert failed["llm_failed"] and failed["confidence"] == 0.9
    assert "severity=HIGH mode=human_approval" in model.call_args.kwargs["messages"][1]["content"]
    monkeypatch.setattr(api, "validate_image_b64", lambda *_: (True, ""))
    monkeypatch.setattr(api, "extract_image_evidence", AsyncMock(return_value="合成图片文字"))
    image = await api.secops_dialogue_image(session.session_id, api.ImageEvidenceRequest(image_b64="a" * 36))
    assert image["severity"] == "MEDIUM" and image["response_mode"] == "recommend"


@pytest.mark.parametrize("purge,failed", [(False, False), (False, True), (True, False)])
async def test_dialogue_deletion_invalidates_running_and_queued_turns(monkeypatch, purge, failed):
    session = _dialogue()
    sid = session.session_id
    entered, release = asyncio.Event(), asyncio.Event()

    async def pause(**kwargs):
        entered.set()
        await release.wait()
        if failed:
            raise RuntimeError("离线")
        return dlg.VerdictUpdate(reply="结果", verdict="benign")

    monkeypatch.setattr(dlg, "ainvoke_structured", pause)
    async with asyncio.timeout(5):
        first = asyncio.create_task(api.secops_dialogue_turn(sid, api.DialogueRequest(message="a")))
        await entered.wait()
        queued = asyncio.create_task(api.secops_dialogue_turn(sid, api.DialogueRequest(message="b")))
        await asyncio.sleep(0)
        if purge:
            assert history_mgmt.purge(targets=["dialogue"])["deleted"]["dialogue"] == 1
        else:
            assert await api.secops_dialogue_delete(sid) == {"deleted": sid}
        release.set()
        assert [r.status_code for r in await asyncio.gather(first, queued)] == [404, 404]
    dlg._sessions.clear()
    assert dlg.get_session(sid) is None


async def test_deleted_dialogue_not_reused_after_image_extraction(monkeypatch):
    session = _dialogue()

    async def extract(*args):
        dlg.delete_session(session.session_id)
        _dialogue()
        return "已提取"

    monkeypatch.setattr(api, "validate_image_b64", lambda *_: (True, ""))
    monkeypatch.setattr(api, "extract_image_evidence", extract)
    model = AsyncMock()
    monkeypatch.setattr(dlg, "ainvoke_structured", model)
    result = await api.secops_dialogue_image(session.session_id, api.ImageEvidenceRequest(image_b64="a" * 36))
    assert result.status_code == 404
    model.assert_not_awaited()
    dlg._sessions.clear()
    assert _dialogue().turns == []


@pytest.mark.parametrize("report", [False, True])
async def test_correlated_turn_cannot_recreate_deleted_session(monkeypatch, report):
    session = corr.create_session()
    session.alerts.append(corr.CorrAlert(raw="合成告警"))
    entered, release = asyncio.Event(), asyncio.Event()
    emit = AsyncMock()

    async def pause(**kwargs):
        entered.set()
        await release.wait()
        if report:
            return corr.CorrelationReport(verdict="suspicious", severity="HIGH", conclusion="复核")
        return corr.CorrelationAnswer(verdict_estimate="suspicious", summary="初筛")

    monkeypatch.setattr(corr, "ainvoke_structured", pause)
    async with asyncio.timeout(5):
        task = asyncio.create_task(corr.generate_correlation_report(session.cid, emit=emit)
                                   if report else corr.correlation_turn(session.cid, "补证", emit=emit))
        await entered.wait()
        if report:
            history_mgmt.purge(targets=["correlation"])
        else:
            assert corr.delete_session(session.cid)
        release.set()
        assert (await task)["error"] == "session_not_found"
    assert emit.call_args.args[0] == "corr_error"
    corr._sessions.clear()
    assert corr.get_session(session.cid) is None


async def test_history_failure_does_not_mutate_session(monkeypatch):
    session = corr.create_session()
    req = api.DispositionRequest(action="resolved", request_id="attempt")
    with monkeypatch.context() as patch:
        patch.setattr(api, "_append_disposition_history", Mock(side_effect=OSError()))
        result = await api.secops_correlation_disposition(session.cid, req)
    assert result.status_code == 500 and session.disposition is None
    corr._sessions.clear()
    assert corr.get_session(session.cid).disposition is None
    assert (await api.secops_correlation_disposition(session.cid, req))["recorded"]
    assert len(_history()) == 1


async def test_retry_repairs_session_after_history_commit_and_restart(monkeypatch):
    session = corr.create_session()
    req = api.DispositionRequest(action="resolved", request_id="attempt")
    with monkeypatch.context() as patch:
        patch.setattr(corr, "save_session", Mock(side_effect=OSError()))
        result = await api.secops_correlation_disposition(session.cid, req)
    assert result.status_code == 503 and json.loads(result.body)["recorded"]
    assert session.disposition is None
    corr._sessions.clear()
    retry = await api.secops_correlation_disposition(session.cid, req)
    assert retry["replayed"] and len(_history()) == 1
    corr._sessions.clear()
    assert corr.get_session(session.cid).disposition == _history()[0]["disposition"]


@pytest.mark.parametrize("sid", ["single-test", "corr-test"])
async def test_concurrent_registration_dedup_and_stale_retry(sid):
    if sid.startswith("corr-"):
        corr.create_session(sid)
    req = api.DispositionRequest(action="deferred", request_id="first")
    results = await asyncio.gather(*(api.secops_disposition(sid, req) for _ in range(4)))
    assert sum(not r["replayed"] for r in results) == 1
    with pytest.raises(HTTPException) as conflict:
        await api.secops_disposition(sid, api.DispositionRequest(action="resolved", request_id="first"))
    assert conflict.value.status_code == 409
    # 旧客户端未提供编号时，相同的连续登记仍应幂等。
    legacy = api.DispositionRequest(action="resolved")
    await api.secops_disposition(sid, legacy)
    assert (await api.secops_disposition(sid, legacy))["replayed"]
    with pytest.raises(HTTPException) as stale:
        await api.secops_disposition(sid, req)
    assert stale.value.status_code == 409
    assert [r["disposition"]["action"] for r in _history()] == ["deferred", "resolved"]


async def test_interrupted_tail_does_not_corrupt_retry_and_purge_does_not_interleave():
    api._HISTORY_FILE.write_bytes(b'{"kind":"disposition"')
    req = api.DispositionRequest(action="deferred", request_id="attempt")
    await api.secops_disposition("single", req)
    assert (await api.secops_disposition("single", req))["replayed"]
    with api._disposition_lock:
        response = await api.secops_history_purge(api.HistoryPurgeRequest(targets=["history"]))
    assert response.status_code == 409
    lines = api._HISTORY_FILE.read_bytes().splitlines()
    assert len(lines) == 2 and json.loads(lines[1])["request_id"] == "attempt"


@pytest.mark.parametrize("report", [False, True])
async def test_unlink_failure_keeps_cached_session_and_does_not_claim_404(monkeypatch, report):
    from pathlib import Path

    session = corr.create_session() if report else _dialogue()
    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", Mock(side_effect=PermissionError()))
        if report:
            result = await api.secops_correlation_delete(session.cid)
            assert corr.get_session(session.cid) is session
        else:
            result = await api.secops_dialogue_delete(session.session_id)
            assert dlg.get_session(session.session_id) is session
    assert result.status_code == 500
