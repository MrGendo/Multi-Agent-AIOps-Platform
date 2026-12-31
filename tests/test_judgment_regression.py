"""通过真实 SecOps 子图验证最终判定，模型、实时情报及调查工具全部离线。"""

import json
import sys
from unittest.mock import AsyncMock, Mock

import pytest

from app.security import analyst, critic, graph, judgment_regression, reporter, triage
from app.security.state import AnalystAssessment, FactSheet, SecCriticDecision, TriageDecision
from scripts import judgment_regression as cli


@pytest.mark.parametrize("verdict", ["benign", "suspicious", "malicious", "inconclusive"])
async def test_replay_uses_selected_model_and_final_verdict(monkeypatch, verdict):
    model = "offline-selected"
    requests = []
    llm = Mock(return_value=Mock(model_name=model))

    async def respond(**kwargs):
        requests.append((kwargs["schema_cls"], kwargs["model_name"]))
        return {
            TriageDecision: TriageDecision(alert_type="anomaly", severity="LOW",
                                           should_investigate=verdict != "benign"),
            AnalystAssessment: AnalystAssessment(threat_assessment="测试", verdict=verdict,
                                                  confidence=0.3, needs_more_data=True,
                                                  investigation_needs="调查目标"),
            SecCriticDecision: SecCriticDecision(is_passed=True),
            FactSheet: FactSheet(summary="测试", severity="LOW", verdict="benign"),
        }[kwargs["schema_cls"]]

    def forbidden(*args, **kwargs):
        pytest.fail("固定输入的判定重放不可调用实时工具或历史检索")

    for module in (triage, analyst, critic, reporter):
        monkeypatch.setattr(module, "get_chat_llm", llm)
        monkeypatch.setattr(module, "ainvoke_structured", respond)
    for name in ("build_prior_history_context", "recall_similar_patterns", "recall_mitre_details"):
        monkeypatch.setattr(analyst, name, forbidden)
    monkeypatch.setattr(graph, "enrich_iocs", forbidden)
    monkeypatch.setattr(graph, "run_investigation", forbidden)
    assert await cli.replay_one("合成告警", model) == verdict
    stages = [TriageDecision]
    if verdict != "benign":
        stages.extend([AnalystAssessment, SecCriticDecision, FactSheet])
    assert requests == [(stage, model) for stage in stages]
    assert [call.kwargs["model"] for call in llm.call_args_list] == [model] * len(stages)


async def test_local_fallback_cannot_impersonate_requested_model(monkeypatch):
    call = AsyncMock()
    monkeypatch.setattr(triage, "get_chat_llm", Mock(return_value=Mock(model_name="fallback")))
    monkeypatch.setattr(triage, "ainvoke_structured", call)
    result = await triage.triage_node({"input": "测试", "replay_model": "requested"})
    call.assert_not_called()
    assert "重放模型与指定模型不符" in result["error"]


def test_build_keeps_candidates_separate_and_filters_old_rows(monkeypatch, tmp_path):
    history = tmp_path / "history.jsonl"
    golden = tmp_path / "golden.jsonl"
    candidates = tmp_path / "candidates.jsonl"
    monkeypatch.setattr(judgment_regression, "_GOLDEN_FILE", golden)
    monkeypatch.setattr(judgment_regression, "_HISTORY_FILE", history)
    monkeypatch.setattr(cli, "CANDIDATE_PATH", candidates)
    source = {"query": "合成告警" * 10, "verdict": "suspicious", "alert": {"kind": "security"}}
    history.write_text(json.dumps(source), encoding="utf-8")
    legacy = {"query": "旧候选", "verdict": "malicious", "note": "auto-candidate-需人审"}
    golden.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["judgment_regression.py", "--build"])
    cli.main()
    assert json.loads(golden.read_text()) == legacy
    row = json.loads(candidates.read_text())
    assert row["reviewed"] is False
    assert not judgment_regression.load_golden_set()
    approved = dict(row, reviewed=True)
    with golden.open("a", encoding="utf-8") as out:
        for rec in (row, approved, dict(approved, verdict="investigate")):
            out.write(json.dumps(rec) + "\n")
    assert judgment_regression.load_golden_set() == [approved]


async def test_degraded_replay_never_counts_as_correct(monkeypatch, tmp_path):
    degraded = AsyncMock(return_value={"verdict": "inconclusive", "needs_review": True})
    monkeypatch.setattr(graph, "build_secops_graph", lambda: Mock(ainvoke=degraded))
    monkeypatch.setattr(cli, "load_golden_set", lambda: [{"query": "合成告警", "verdict": "inconclusive"}])
    output = tmp_path / "replay.json"
    await cli.run_replay("offline-selected", output)
    rows = json.loads(output.read_text())
    assert "query" not in rows[0]
    assert judgment_regression.score_replay(rows)["errors"] == 1
