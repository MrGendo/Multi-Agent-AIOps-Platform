"""webhook /security 幂等去重测试 (设备告警重发不重复触发研判)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

from fastapi import BackgroundTasks

from app.api.v1 import webhook as wh


async def test_falco_only_collapses_redelivery(monkeypatch):
    """跨主机、升级或另一条事件必须独立受理，设备原样重发只投递一次。"""
    monkeypatch.setattr(wh.security_webhook, "_seen_fp", {}, raising=False)
    background = BackgroundTasks()

    async def send(**changes):
        event = {"rule": "示例规则", "output": "同一描述", "priority": "Warning",
                 "output_fields": {"host.name": "a", "evt.num": 1}, **changes}
        result = await wh.security_webhook(SimpleNamespace(json=AsyncMock(return_value=event)), background)
        return bool(result["triggered"])

    assert await send()
    assert not await send(output_fields={"evt.num": 1, "host.name": "a"})
    assert await send(output_fields={"host.name": "b", "evt.num": 1})
    assert await send(priority="Critical", output_fields={"host.name": "b", "evt.num": 1})
    assert await send(output_fields={"host.name": "a", "evt.num": 2})
    assert await send(event_id="1", hostname="c", output_fields={})
    assert not await send(event_id="1", hostname="c", output_fields={}, output="重发文本")
    assert await send(event_id="2", hostname="c", output_fields={})
    assert len(background.tasks) == 6


async def test_background_keeps_review_flag_for_regression_candidates(monkeypatch):
    from app.core import notifier
    from app.security import service

    async def triage(*args, **kwargs):
        yield {"type": "report", "data": {
            "report": "需要复核", "verdict": "suspicious",
            "critic_status": "unavailable", "needs_review": True,
        }}

    records = []
    monkeypatch.setattr(service, "stream_triage", triage)
    monkeypatch.setattr(wh, "_append_history", records.append)
    monkeypatch.setattr(notifier, "should_notify_security", lambda *_: False)
    await wh._run_triage_background("测试", "session", {"kind": "security"})
    assert records[0]["needs_review"] is True
    assert records[0]["critic_status"] == "unavailable"


async def test_security_webhook_dedup_same_fingerprint(monkeypatch):
    """同指纹 5 分钟内第二次 POST 被跳过 (skipped 带 dedup)."""
    # 清掉函数级缓存
    if hasattr(wh.security_webhook, "_seen_fp"):
        del wh.security_webhook._seen_fp

    triggered = []

    class _BT:
        def add_task(self, fn, *a, **kw):
            triggered.append(a[1])

    class _Req:
        async def json(self):
            return {"source": "wazuh", "severity": "HIGH", "rule": "SSH brute",
                    "description": "1.2.3.4 attacking", "fingerprint": "fp-abc"}

    r1 = await wh.security_webhook(_Req(), _BT())
    assert r1["triggered"], "首次应触发研判"
    r2 = await wh.security_webhook(_Req(), _BT())
    assert not r2["triggered"], "同指纹窗口内重复应跳过"
    assert any("dedup" in s for s in r2["skipped"])
    assert len(triggered) == 1


async def test_security_webhook_different_fingerprint_passes(monkeypatch):
    """不同指纹互不影响."""
    if hasattr(wh.security_webhook, "_seen_fp"):
        del wh.security_webhook._seen_fp

    class _BT:
        def add_task(self, fn, *a, **kw):
            pass

    class _Req:
        def __init__(self, desc):
            self._d = desc

        async def json(self):
            return {"source": "generic", "rule": "r", "description": self._d}

    r = await wh.security_webhook(_Req("alert A"), _BT())
    assert r["triggered"]
    r = await wh.security_webhook(_Req("alert B different"), _BT())
    assert r["triggered"], "不同描述=不同指纹, 都应触发"


async def test_security_webhook_window_expiry(monkeypatch):
    """窗口过期后同指纹可再次触发 (滑动窗口 TTL)."""
    import time

    if hasattr(wh.security_webhook, "_seen_fp"):
        del wh.security_webhook._seen_fp

    class _BT:
        def add_task(self, fn, *a, **kw):
            pass

    class _Req:
        async def json(self):
            return {"source": "x", "rule": "r", "description": "same", "fingerprint": "fp-old"}

    first = await wh.security_webhook(_Req(), _BT())
    # 把已见时间拨回窗口外
    wh.security_webhook._seen_fp["fp-old"] = time.time() - wh._DEDUP_WINDOW_SEC - 1
    r = await wh.security_webhook(_Req(), _BT())
    assert r["triggered"], "窗口外同指纹应重新触发"
    assert first["triggered"] != r["triggered"]
