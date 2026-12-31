"""多专家合流和定向复测。所有工具和模型边界均使用离线替身。"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from langchain_core.messages import AIMessage, ToolMessage
import pytest

from app.agents import graph, merger, remediation_planner, verification as verify
from app.agents.evidence import begin_probe_capture, collect_evidence
from app.services import aiops_service as service


def _sample(host, ok, skill, step=1):
    call = {"id": "p", "name": "check_port", "args": {"host": host, "port": 443}}
    text = f"## Port {host}:443\n" + (
        "- 可达 (TCP 连接成功)\n- elapsed: 2 ms" if ok else "- **不可达** (连接被拒绝, 端口未监听)"
    )
    return collect_evidence([
        AIMessage(content="", tool_calls=[call]),
        ToolMessage(content=text, name="check_port", tool_call_id="p"),
    ], skill, step)


def test_two_targets_and_retries_do_not_vote():
    evidence = _sample("a.example", False, "a") + _sample("a.example", False, "b")
    evidence += _sample("b.example", True, "b")
    analysis = verify.assess(evidence)
    assert not analysis["conflicts"]
    hypothesis, = analysis["hypotheses"]
    assert hypothesis["support"] == [evidence[1]["id"]]
    assert not hypothesis["against"]
    assert "a.example" not in verify.render_findings(analysis)


@pytest.mark.parametrize("kind", ["permitted", "blocked", "missing", "failed"])
async def test_parallel_experts_recheck_once_and_keep_conflict(monkeypatch, kind):
    calls = []
    host = "asset.example"

    async def retest(args):
        calls.append(args)
        if kind == "failed":
            raise OSError("内部详情")
        return f"## Port {host}:443\n- 可达 (TCP 连接成功)\n- elapsed: 1 ms"

    async def expert(state, **kwargs):
        skill = state["selected_skill"]
        readings = _sample(host, skill == "network_diagnosis", skill)
        readings += _sample("second.example", skill == "network_diagnosis", skill, 2)
        return {"response": "假设 [E000000000000]", "evidence": readings}

    async def merge(**kwargs):
        assert "反证" in kwargs["messages"][-1]["content"]
        return merger.MergerOutput(response="请核对趋势 [E000000000000]")

    monkeypatch.setattr(graph, "build_expert_subgraph", lambda: SimpleNamespace(ainvoke=expert))
    monkeypatch.setattr(graph, "orchestrator_node", AsyncMock(return_value={
        "selected_skills": ["network_diagnosis", "host_resource_diagnosis"]}))
    monkeypatch.setattr(graph, "precheck_node", AsyncMock(return_value={}))
    monkeypatch.setattr(merger, "get_chat_llm", lambda **kw: object())
    monkeypatch.setattr(merger, "ainvoke_structured", merge)
    tool = SimpleNamespace(name="check_port", ainvoke=retest)
    monkeypatch.setattr(verify, "get_all_tools", lambda: [] if kind == "missing" else [tool])
    if kind == "blocked":
        monkeypatch.setattr(verify, "evaluate_permission",
                            lambda *a, **kw: SimpleNamespace(is_allowed=lambda: False))
    planner = AsyncMock()
    monkeypatch.setattr(graph, "remediation_planner_node", planner)
    monkeypatch.setattr(service, "_graph", graph.build_aiops_graph())
    monkeypatch.setattr(service, "consolidate_diagnosis_report", AsyncMock())
    events = [e async for e in service.stream_diagnose("核对两条链路")]
    assert events[-1]["data"]["outcome"] == "partial"
    report, = [e["data"] for e in events if e["type"] == "report"]
    analysis = report["analysis"]
    assert analysis["status"] == "conflicted"
    assert len(analysis["conflicts"]) == 2
    assert all(h["against"] and h["status"] == "contested" for h in analysis["hypotheses"])
    assert "E000000000000" not in report["report"]
    assert host not in str(events) and "内部详情" not in str(events)
    assert all(f"[{e['id']}]" in report["report"] for e in analysis["evidence"])
    assert len(analysis["evidence"]) == (5 if kind == "permitted" else 4)
    if kind == "permitted":
        assert analysis["evidence"][-1]["step"] == 3
    expected = {"permitted": "performed", "failed": "failed"}.get(kind, "unavailable")
    assert analysis["follow_up"]["status"] == expected
    assert calls == ([{"host": host, "port": 443}] if kind in ("permitted", "failed") else [])
    planner.assert_not_called()
    service.consolidate_diagnosis_report.assert_not_called()


async def test_text_only_never_calls_planner(monkeypatch):
    model = AsyncMock()
    monkeypatch.setattr(remediation_planner, "ainvoke_structured", model)
    monkeypatch.setattr(remediation_planner, "get_chat_llm", lambda **kw: object())
    result = await remediation_planner.remediation_planner_node({"response": "已有诊断"})
    assert graph.route_after_remediation(result) != "action_executor"
    model.assert_not_called()


async def test_model_only_claim_is_never_a_citation():
    result = await merger.merger_node({"expert_reports": ["根因已确认 [E000000000001]"]})
    assert result["diagnosis_partial"]
    assert result["analysis"]["status"] == "insufficient"
    assert "[E000000000001]" not in result["response"]
    assert graph.route_after_merger(result) != "remediation_planner"


async def test_probe_arguments_are_run_local(monkeypatch):
    async def own_session(host):
        begin_probe_capture()
        row, = _sample(host, False, "network_diagnosis")
        await asyncio.sleep(0)
        return row

    rows = await asyncio.gather(own_session("a.example"), own_session("b.example"))
    assert rows[0]["target"] != rows[1]["target"]
    for row in rows:
        assert await verify._repeat(row, 2) is None
