"""验证告警登记、消费提交和持久化不可用时的降级行为。"""

import asyncio

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

import app.api.v1.webhook as webhook
import app.db.session as db
from app.db.models import Alert, DiagnosticRun, RunStatus
from app.services import aiops_service, alert_worker

URL = "/api/v1/webhook/alertmanager"


def _payload(fingerprint: str = "fp-a") -> dict:
    return {
        "version": "4",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "HighCPUUsage",
                    "severity": "critical",
                    "instance": "db-01:9100",
                },
                "annotations": {"summary": "CPU 高"},
                "startsAt": "2026-08-27T08:00:00Z",
                "fingerprint": fingerprint,
            }
        ],
    }


@pytest.fixture
async def app_client(monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/webhook.db")
    db.reset_for_tests()
    monkeypatch.setattr(webhook, "HISTORY_FILE", tmp_path / "history.jsonl")

    async def stream(query, **kwargs):
        yield {"type": "skill_selected", "data": {"skill": "redis"}}
        yield {"type": "report", "data": {"report": "# 诊断报告"}}
        yield {"type": "complete"}

    monkeypatch.setattr(aiops_service, "stream_diagnose", stream)
    app = FastAPI()
    app.include_router(webhook.router, prefix="/api/v1")
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            yield app, client
    finally:
        await db.close_db()


async def test_webhook_persists_alert_and_run(app_client):
    app, client = app_client
    assert await db.init_db()
    loop = asyncio.get_running_loop()
    done = asyncio.Event()
    async with alert_worker.workers(lambda row: loop.call_soon_threadsafe(done.set)) as wake:
        app.state.alert_wakeup = wake
        resp = await client.post(URL, json=_payload())
        assert resp.status_code == 200
        assert resp.json()["status"] == "accepted"
        assert len(resp.json()["triggered"]) == 1
        await asyncio.wait_for(done.wait(), 5)
    async with db.get_session() as s:
        alert = (await s.scalars(select(Alert))).one()
        run = (await s.scalars(select(DiagnosticRun))).one()
        assert alert.fingerprint == "fp-a" and alert.occurrence_count == 1
        assert run.alert_id == alert.id and run.status == RunStatus.SUCCESS
        assert run.report == "# 诊断报告" and run.duration_ms >= 0


async def test_webhook_dedup_within_window(app_client):
    _, client = app_client
    assert await db.init_db()
    first = await client.post(URL, json=_payload())
    second = await client.post(URL, json=_payload())
    assert len(first.json()["triggered"]) == 1
    assert not second.json()["triggered"]
    assert "dedup" in second.json()["skipped"][0]
    async with db.get_session() as s:
        assert (await s.scalars(select(Alert))).one().occurrence_count == 2
        assert (await s.scalars(select(DiagnosticRun))).one().status == RunStatus.QUEUED


async def test_webhook_disabled_persistence_still_accepts(app_client, tmp_path):
    _, client = app_client
    blocker = tmp_path / "blocker"
    blocker.write_text("不可写")
    db.reset_for_tests(f"sqlite+aiosqlite:///{blocker}/sub/x.db")
    assert not await db.init_db()
    response = await client.post(URL, json=_payload())
    assert response.status_code == 200
    body = response.json()
    assert len(body["triggered"]) == 1 and not body["skipped"]
    assert body["decisions"][0]["reason"] == "degraded"
    assert webhook.HISTORY_FILE.exists()
    assert not db.persistence_enabled


async def test_application_starts_and_stops_workers(app_client, monkeypatch):
    """通过实际应用生命周期验证唤醒与关闭，不依赖真实外部服务。"""
    from unittest.mock import AsyncMock

    from app import main

    done = asyncio.Event()
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(type(main.settings), "validate_runtime", lambda self: None)
    monkeypatch.setattr(main.milvus_manager, "connect", lambda: None)
    monkeypatch.setattr(main.milvus_manager, "disconnect", lambda: None)
    monkeypatch.setattr(main.mcp_client_manager, "connect", AsyncMock())
    monkeypatch.setattr(main.mcp_client_manager, "close", AsyncMock())
    monkeypatch.setattr(webhook, "_append_history", lambda row: loop.call_soon_threadsafe(done.set))
    async with (
        main.lifespan(main.app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main.app), base_url="http://test"
        ) as client,
    ):
        response = await client.post(URL, json=_payload())
        run_id = response.json()["decisions"][0]["run_id"]
        await asyncio.wait_for(done.wait(), 5)
        detail = (await client.get(f"/api/v1/runs/{run_id}")).json()["data"]
        assert detail["run"]["status"] == "SUCCESS"
        assert detail["experts"] == ["redis"]
        assert detail["delivery_count"] == 1
    assert not db.persistence_enabled
