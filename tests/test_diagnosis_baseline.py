"""固定的工具结果回放，检验首选调查方向、冲突、引用和转人工边界。"""

import json
from pathlib import Path
import re

from langchain_core.messages import AIMessage, ToolMessage
import pytest

from app.agents.evidence import collect_evidence
from app.agents.graph import route_after_merger
from app.agents.merger import merger_node
from app.agents.verification import assess

CASES = json.loads((Path(__file__).parent / "fixtures" / "aiops_diagnosis.json").read_text("utf-8"))


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
async def test_fixed_observations(case):
    evidence = []
    for step, probe in enumerate(case["probes"], 1):
        call = {"id": str(step), "name": probe["tool"], "args": probe["args"]}
        evidence.extend(collect_evidence([
            AIMessage(content="", tool_calls=[call]),
            ToolMessage(content=probe["result"], name=call["name"], tool_call_id=call["id"]),
        ], "generic_oncall", step))
    analysis = assess(evidence)
    report = await merger_node({"expert_reports": ["调查摘要"], "analysis": analysis})
    expected = case["expected"]
    if expected in ("conflicted", "insufficient"):
        assert analysis["status"] == expected
        assert report["diagnosis_partial"]
        assert route_after_merger(report) != "remediation_planner"
    else:
        assert analysis["status"] == "supported"
        assert analysis["hypotheses"][0]["metric"] == expected
        assert route_after_merger(report) == "remediation_planner"

    readings = {row["id"]: row for row in evidence}
    assert len(readings) == len(evidence)
    citations = set(re.findall(r"\[(E[0-9a-f]{12})\]", report["response"]))
    assert citations == set(readings)
    for hypothesis in analysis["hypotheses"]:
        assert hypothesis["support"]
        for role, signal in (("support", "abnormal"), ("against", "healthy")):
            for ref in hypothesis[role]:
                row = readings[ref]
                assert row["status"] == "ok" and row["signal"] == signal
                assert row["target"] == hypothesis["target"]
                assert row["metric"] == hypothesis["metric"] or hypothesis["metric"] == "host_pressure"
