"""工作台依赖与记录管理接口。只使用替身，不清理真实数据。"""

from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client():
    from app.main import app

    return TestClient(app)


@pytest.mark.parametrize("online, status", [(True, 200), (False, 503)])
def test_knowledge_readiness(client, monkeypatch, online, status):
    from app.api.v1 import health

    monkeypatch.setattr(health.milvus_manager, "is_alive", lambda: online)
    response = client.get("/api/v1/health/ready")
    assert response.status_code == status
    data = response.json()["data"]
    dependencies = (data if online else data["detail"])["dependencies"]
    assert dependencies["milvus"]["status"] == ("ok" if online else "down")


@pytest.mark.parametrize("kind, sid", [("dialogue", "dlg-fixture"), ("correlation", "corr-fixture")])
def test_history_routes_only_address_selected_session(client, monkeypatch, kind, sid):
    from app.security import correlation, dialogue

    remove = Mock(side_effect=[True, False])
    monkeypatch.setattr(dialogue if kind == "dialogue" else correlation, "delete_session", remove)
    path = f"/api/v1/secops/{kind}/{sid}"
    assert client.delete(path).json() == {"deleted": sid}
    remove.assert_called_once_with(sid)
    assert client.delete(path).status_code == 404


def test_clear_webhook_history_when_already_empty(client, monkeypatch, tmp_path):
    from app.api.v1 import webhook

    monkeypatch.setattr(webhook, "HISTORY_FILE", tmp_path / "absent.jsonl")
    assert client.delete("/api/v1/webhook/history").json() == {"status": "cleared"}
    assert client.get("/api/v1/webhook/history").json() == {"count": 0, "items": []}


def test_history_policy_requires_targets_and_preserves_feedback(client, monkeypatch):
    from app.security import history_mgmt

    purge = Mock(return_value={"deleted": {"history": 0}})
    monkeypatch.setattr(history_mgmt, "purge", purge)
    path = "/api/v1/secops/history/purge"
    assert client.post(path, json={"targets": []}).status_code == 422
    purge.assert_not_called()
    assert client.post(path, json={"targets": ["history"], "keep_last": 20}).status_code == 200
    purge.assert_called_once_with(targets=["history"], keep_days=0, keep_last=20, keep_disposition=True)


def test_experience_removal_requires_explicit_scope_and_confirmation(client, monkeypatch):
    from app.security import consolidation

    remove = Mock(return_value=0)
    monkeypatch.setattr(consolidation, "delete_experiences", remove)
    path = "/api/v1/secops/experience/delete"
    for body in ({"content_contains": "合成演练"}, {"confirm": True}):
        assert client.post(path, json=body).status_code == 422
    remove.assert_not_called()
    response = client.post(path, json={"content_contains": "合成演练", "confirm": True})
    assert response.json() == {"deleted": 0}
    remove.assert_called_once_with(content_contains="合成演练", all_experiences=False)
