"""用真实异步 HTTP 竞争数据库事务，避免串行客户端掩盖重复调度。"""

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI
from prometheus_client import REGISTRY
from sqlalchemy import select, update

import app.api.v1.webhook as webhook
import app.db.session as db
from app.api.v1.runs import alerts_router
from app.db.models import Alert, DiagnosticRun


@pytest.fixture
async def client(monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/race.db")
    db.reset_for_tests()
    assert await db.init_db()
    monkeypatch.setattr(webhook, "HISTORY_FILE", tmp_path / "history.jsonl")

    app = FastAPI()
    app.include_router(webhook.router)
    app.include_router(alerts_router)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            yield c
    finally:
        await db.close_db()


async def send(client, *keys):
    alerts = [
        {
            "fingerprint": key,
            "status": "firing" if key else "resolved",
            "labels": {"alertname": "HighLatency", "instance": "example"},
        }
        for key in keys
    ]
    response = await client.post("/webhook/alertmanager", json={"alerts": alerts})
    assert response.status_code == 200
    return response.json()


async def test_parallel_firing_claims_once(client):
    def admissions(reason):
        return REGISTRY.get_sample_value("aiops_alert_admissions_total", {"reason": reason}) or 0

    created, active = admissions("created"), admissions("active")
    responses = await asyncio.gather(*(send(client, "same") for _ in range(32)))
    async with db.get_session() as s:
        alert = (await s.scalars(select(Alert))).one()
        runs = (await s.scalars(select(DiagnosticRun))).all()
        assert alert.occurrence_count == 32
        assert len(runs) == 1 and runs[0].alert_id == alert.id
        assert {r["decisions"][0]["run_id"] for r in responses} == {runs[0].id}
    assert admissions("created") - created == 1
    assert admissions("active") - active == 31
    assert sum(len(r["triggered"]) for r in responses) == 1
    assert sum(len(r["skipped"]) for r in responses) == 31


async def test_same_fingerprint_duplicate_in_one_payload(client):
    prefix = "a" * 255
    result = await send(client, prefix + "b", "", prefix + "c", prefix + "b")
    decisions = result["decisions"]
    assert [d["index"] for d in decisions] == list(range(4))
    assert [d["reason"] for d in decisions] == ["created", "skipped", "created", "batch"]
    assert decisions[0]["run_id"] == decisions[3]["run_id"] != decisions[2]["run_id"]
    assert len(result["triggered"]) == 2
    assert any("dedup" in s for s in result["skipped"])
    async with db.get_session() as s:
        assert sorted(await s.scalars(select(Alert.occurrence_count))) == [1, 2]


@pytest.mark.parametrize("window,age,repeat", [(900, 899, False), (900, 900, True), (0, 0, True)])
async def test_window_expiry_allows_re_diagnosis(client, monkeypatch, window, age, repeat):
    from app.db import dispatch

    now = datetime.now(timezone.utc)
    monkeypatch.setattr(dispatch, "_utcnow", lambda: now)
    monkeypatch.setattr(webhook.settings, "alert_dedupe_window_sec", window)
    first = await send(client, "rapid")
    async with db.get_session() as s:
        await s.execute(
            update(DiagnosticRun).values(created_at=now - timedelta(seconds=age), status="SUCCESS")
        )
        await s.commit()
    second = await send(client, "rapid")
    assert bool(second["triggered"]) is repeat
    assert (first["decisions"][0]["session_id"] != second["decisions"][0]["session_id"]) is repeat
    if not repeat:
        assert second["decisions"][0]["reason"] == "window"


async def test_lookup_long_fingerprint(client):
    key = "a" * 256
    receipt = await send(client, key)
    detail = (await client.get(f"/alerts/{key}")).json()["data"]
    assert detail and detail["runs"][0]["run_id"] == receipt["decisions"][0]["run_id"]


async def test_out_of_order_delivery_keeps_last_seen(client):
    await send(client, "same")
    future = datetime.now(timezone.utc) + timedelta(seconds=60)
    async with db.get_session() as s, s.begin():
        await s.execute(update(Alert).values(last_seen_at=future))
    await send(client, "same")
    async with db.get_session() as s:
        alert = (await s.scalars(select(Alert))).one()
        assert alert.last_seen_at.replace(tzinfo=timezone.utc) == future
        assert alert.occurrence_count == 2


async def test_no_fallback_on_uncertain_commit(client, monkeypatch):
    async def fail(**kwargs):
        raise RuntimeError("提交结果未知")

    monkeypatch.setattr(webhook, "admit_alert", fail)
    name = "aiops_alert_write_failures_total"
    labels = {"target": "admission"}
    before = REGISTRY.get_sample_value(name, labels) or 0
    response = await client.post("/webhook/alertmanager", json={"alerts": [{"fingerprint": "x"}]})
    assert REGISTRY.get_sample_value(name, labels) - before == 1
    assert response.status_code == 503
    assert "提交结果未知" not in response.text


@pytest.mark.parametrize(
    "invalid",
    [
        {"fingerprint": "invalid\x00id"},
        {"annotations": {"summary": "invalid\x00summary"}},
        {"labels": {"severity": ["critical"]}},
    ],
)
async def test_invalid_batch_rejected_before_writes(client, invalid):
    response = await client.post(
        "/webhook/alertmanager",
        json={
            "alerts": [{"fingerprint": "ok"}, invalid],
        },
    )
    assert response.status_code == 422
    async with db.get_session() as s:
        assert not (await s.scalars(select(Alert))).all()
