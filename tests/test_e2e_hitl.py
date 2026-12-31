"""E2E: HITL 人机共驾 — interrupt_before action_executor 审批流.

场景: 诊断产出可自愈方案 → 图在 action_executor 前中断 (HITL) →
人类批准 (update_state remediation_approved=True) → resume →
仅模拟处置并追加结果，不操作主机。

验证点:
  - 图确实停在 action_executor 之前 (interrupt 生效)
  - 未批准时执行被强制终止 (防御: 到达执行节点但未授权)
  - 批准后 resume, 自愈结果追加进最终报告
"""

from __future__ import annotations

from typing import List

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool

import app.services.aiops_service as service
import app.agents.critic as critic_mod
import app.agents.executor as executor_mod
import app.agents.merger as merger_mod
import app.agents.orchestrator as orchestrator_mod
import app.agents.planner as planner_mod
import app.agents.remediation_planner as remediation_mod
import app.agents.replanner as replanner_mod
from app.agents.graph import build_aiops_graph
from app.agents.merger import MergerOutput
from app.agents.orchestrator import OrchestratorChoice
from app.agents.remediation_planner import RemediationPlan
from app.agents.state import Act, Plan


class NoopLLM:
    def bind_tools(self, tools):  # noqa: ANN001
        return self

    async def astream(self, messages):  # noqa: ANN001
        if isinstance(messages[-1], ToolMessage):
            yield AIMessage(content="内存使用率 97%")
        else:
            yield AIMessage(content="", tool_calls=[
                {"name": "get_local_cpu_memory", "args": {}, "id": "memory"}
            ])

    async def ainvoke(self, messages):  # noqa: ANN001
        return AIMessage(content="指标已采集")


@pytest.fixture()
def hitl_e2e(monkeypatch):
    noop = NoopLLM()

    @tool
    async def get_local_cpu_memory() -> str:
        """返回固定主机快照，不访问真实主机。"""
        return "## 本机 CPU / 内存\n\n- CPU 总使用率: 20%\n- 内存使用率: 97%"

    monkeypatch.setattr(executor_mod, "get_all_tools", lambda: [get_local_cpu_memory])

    async def fake_critic(**kw):
        return critic_mod.CriticDecision(is_passed=True, feedback="OK")

    async def fake_planner(**kw):
        return Plan(steps=["采集指标"])

    async def fake_replanner(**kw):
        return Act(is_finished=True, response="根因: 内存泄漏")

    async def fake_merger(**kw):
        return MergerOutput(response="# 诊断报告\n根因: 进程内存泄漏, 建议重启 worker")

    async def fake_orch(**kw):
        return OrchestratorChoice(
            is_oncall=True, skill_names=["generic_oncall"], confidence=0.9, reason="通用"
        )

    async def fake_remediation(**kw):
        assert "内存使用率 97%" in kw["messages"][-1]["content"]
        assert "根因: 内存泄漏" not in kw["messages"][-1]["content"]
        # 这次给出可自愈方案 → route_after_remediation 会进 action_executor
        return RemediationPlan(
            has_remediation=True, plan_text="重启 order-worker 容器并观察 5 分钟"
        )

    for mod, fn in [
        (critic_mod, fake_critic),
        (planner_mod, fake_planner),
        (replanner_mod, fake_replanner),
        (merger_mod, fake_merger),
        (orchestrator_mod, fake_orch),
        (remediation_mod, fake_remediation),
    ]:
        monkeypatch.setattr(mod, "ainvoke_structured", fn)
        monkeypatch.setattr(mod, "get_chat_llm", lambda **kw: noop)
    monkeypatch.setattr(executor_mod, "get_chat_llm", lambda **kw: noop)
    executor_mod._agent_cache.clear()

    from unittest.mock import AsyncMock, Mock

    monkeypatch.setattr(orchestrator_mod, "get_vector_store", Mock(
        return_value=Mock(similarity_search=Mock(return_value=[]))
    ))
    monkeypatch.setattr(service, "consolidate_diagnosis_report", AsyncMock())
    monkeypatch.setattr(service.chat_memory, "append_diagnosis_report", AsyncMock())
    monkeypatch.setattr(service, "_graph", None)


CFG = {"recursion_limit": 60, "configurable": {"thread_id": "hitl-1"}}


async def test_rejected_probe_then_text_retry_cannot_trigger_plan(hitl_e2e, monkeypatch):
    from unittest.mock import AsyncMock

    readings = [
        AIMessage(content="", tool_calls=[{"name": "get_local_cpu_memory", "args": {}, "id": "cpu"}]),
        ToolMessage(content="## 本机 CPU / 内存\n- 内存使用率: 97%",
                    name="get_local_cpu_memory", tool_call_id="cpu"),
        AIMessage(content="内存异常"),
    ]
    runner = AsyncMock(side_effect=[{"messages": readings}, {"messages": [AIMessage(content="无法复现")]}])
    reviewer = AsyncMock(side_effect=[
        critic_mod.CriticDecision(is_passed=False, feedback="目标不符"),
        critic_mod.CriticDecision(is_passed=True, feedback="OK"),
    ])
    planner = AsyncMock()
    monkeypatch.setattr(executor_mod, "run_parallel_agent", runner)
    monkeypatch.setattr(critic_mod, "ainvoke_structured", reviewer)
    monkeypatch.setattr(remediation_mod, "ainvoke_structured", planner)
    events = [event async for event in service.stream_diagnose("内存占用告警")]
    assert runner.await_count == reviewer.await_count == 2
    report, = [e["data"] for e in events if e["type"] == "report"]
    assert report["analysis"]["status"] == "insufficient"
    assert not report["analysis"]["evidence"]
    assert events[-1]["data"]["outcome"] == "partial"
    planner.assert_not_called()
    service.consolidate_diagnosis_report.assert_not_called()


async def test_hitl_interrupt_then_approve(hitl_e2e):
    graph = build_aiops_graph()

    # 第一段: 诊断 + 自愈计划 → 应停在 action_executor 前
    state1 = await graph.ainvoke(
        {"input": "订单服务内存泄漏告警", "permission_mode": "normal"}, config=CFG
    )
    assert state1.get("remediation_plan") == "重启 order-worker 容器并观察 5 分钟"

    # 图中断在 action_executor (interrupt_before), 尚未执行
    snapshot = await graph.aget_state(CFG)
    assert snapshot.next, "图应停在中断点等待人工审批"
    assert "action_executor" in snapshot.next

    # 人类批准 → 注入授权 → resume
    await graph.aupdate_state(CFG, {"remediation_approved": True})
    state2 = await graph.ainvoke(None, config=CFG)

    # 模拟不构成恢复证明。
    final = state2.get("response", "")
    assert "模拟" in final and "未修改" in final and "系统目前状态正常" not in final


async def test_hitl_reject_blocks_execution(hitl_e2e):
    """未批准直接 resume → action_executor 防御性拒绝."""
    graph = build_aiops_graph()

    state1 = await graph.ainvoke(
        {"input": "订单服务内存泄漏告警", "permission_mode": "normal"},
        config={"recursion_limit": 60, "configurable": {"thread_id": "hitl-2"}},
    )
    assert state1.get("remediation_plan"), "自愈计划应已生成"
    cfg2 = {"recursion_limit": 60, "configurable": {"thread_id": "hitl-2"}}

    # 明确不批准
    await graph.aupdate_state(cfg2, {"remediation_approved": False})
    state2 = await graph.ainvoke(None, config=cfg2)

    assert state2["response"].startswith(state1["response"])
    assert "已拒绝" in state2["response"] and "未执行" in state2["response"]


@pytest.mark.parametrize("approved,outcome", [(True, "simulated"), (False, "declined")])
async def test_resume_outcome_and_replay(hitl_e2e, approved, outcome):
    async def run(resume):
        return [ev async for ev in service.stream_diagnose(
            "" if resume else "订单服务内存泄漏告警", session_id="approval-1",
            resume_action=resume, action_approved=approved,
        )]

    first = await run(False)
    assert first[-1]["type"] == "complete"
    assert first[-1]["data"]["outcome"] == "waiting_approval"
    assert next(e for e in first if e["type"] == "action_request")["data"]["simulation"]
    result = await run(True)
    assert result[-1]["data"]["outcome"] == outcome
    assert any(e["stage"] == "action_" + outcome for e in result)
    assert service.consolidate_diagnosis_report.call_count == 1
    data = next(e["data"] for e in first if e["type"] == "report")
    refs = data["analysis"]["hypotheses"][0]["support"]
    assert refs and f"[{refs[0]}]" in data["report"]
    assert service.consolidate_diagnosis_report.call_args.kwargs["evidence_ids"] == tuple(refs)
    again = await run(True)
    assert again[-1]["stage"] == "approval_unavailable" and again[-1]["type"] == "error"
    assert not any(e["type"] == "report" for e in again)


async def test_precheck_report_available_for_followup(hitl_e2e, monkeypatch):
    from unittest.mock import AsyncMock

    monkeypatch.setenv("AIOPS_PRECHECK_ENABLED", "true")
    monkeypatch.setattr("app.agents.precheck._probe_port", AsyncMock(return_value="Connection refused"))
    events = [e async for e in service.stream_diagnose("本机 Redis 连接失败", session_id="early")]
    assert events[-1]["data"]["outcome"] == "precheck_stopped"
    report = next(e["data"]["report"] for e in events if e["type"] == "report")
    service.chat_memory.append_diagnosis_report.assert_awaited_once_with(report, session_id="early")
    service.consolidate_diagnosis_report.assert_not_called()


async def test_unknown_approval_does_not_run_graph(hitl_e2e):
    result = [e async for e in service.stream_diagnose("", session_id="expired", resume_action=True)]
    assert result[-1]["stage"] == "approval_unavailable"
    assert not any(e["type"] == "complete" for e in result)


async def test_diagnosis_cannot_overwrite_pending_or_closed_session(hitl_e2e):
    async def run(resume=False):
        return [e async for e in service.stream_diagnose(
            "" if resume else "演练", session_id="single-diagnosis", resume_action=resume,
        )]

    assert (await run())[-1]["data"]["outcome"] == "waiting_approval"
    assert (await run())[-1]["stage"] == "session_in_use"
    assert (await run(True))[-1]["data"]["outcome"] == "declined"
    assert (await run())[-1]["stage"] == "session_in_use"
    assert not service._active_sessions
