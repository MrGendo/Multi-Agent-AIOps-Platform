"""LangGraph 图编排 (Phase 2 并行多专家重构版).

图结构:

    [START]
       │
       ▼
   ┌────────────────┐
   │ Orchestrator   │ (分析输入，选出多个专家)
   └───────┬────────┘
           ▼ (Send 扇出)
   ┌────────────────┐
   │  Expert Nodes  │ (并行执行子图: Planner -> Executor <-> Replanner)
   └───────┬────────┘
           ▼
   ┌────────────────┐
   │ 核查证据与合并 │ (检查冲突、按需复测，输出带引用的报告)
   └───────┬────────┘
           ▼
   ┌──────────────────────────┐
   │ Remediation Planner      │ (提议修复计划)
   └───────┬──────────────────┘
           ▼
   ┌──────────────────────────┐
   │ Action Executor (HITL)   │ (执行修复，生成终态)
   └───────┬──────────────────┘
           ▼
         [END]
"""

from typing import Literal

from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import Send
from langgraph.graph import END, START, StateGraph
from loguru import logger

from app.agents.action_executor import action_executor_node
from app.agents.executor import execute_node
from app.agents.planner import plan_node
from app.agents.precheck import precheck_node
from app.agents.remediation_planner import remediation_planner_node
from app.agents.replanner import replan_node
from app.agents.orchestrator import orchestrator_node
from app.agents.merger import merger_node
from app.agents.critic import critic_node
from app.agents.state import PlanExecuteState
from app.agents.verification import verify_observations
from app.runtime.transitions import (
    EXECUTOR_OK,
    EXECUTOR_TOOL_ERROR,
    REPLANNER_FINISHED_EMPTY,
    REPLANNER_LLM_FAILED,
    REPLANNER_NOT_FINISHED_EMPTY,
)


# =====================================================================
# 子图：Expert Subgraph (单专家的 Plan-Execute-Replan 闭环)
# =====================================================================

def expert_should_end(state: PlanExecuteState) -> Literal["executor", "planner", "__end__"]:
    response = state.get("response", "")
    if response:
        return END
    if state.get("pending_reroute"):
        return "planner"
    if not state.get("plan"):
        return END
    return "executor"


def route_after_critic(state: PlanExecuteState) -> Literal["executor", "replanner"]:
    # 仅明确驳回才重试，审查不可用时保留证据并交给人工复核。
    if state.get("critic_passed") is not False:
        return "replanner"
    return "executor"


def build_expert_subgraph():
    workflow = StateGraph(PlanExecuteState)
    workflow.add_node("planner", plan_node)
    workflow.add_node("executor", execute_node)
    workflow.add_node("critic", critic_node)
    workflow.add_node("replanner", replan_node)

    workflow.add_edge(START, "planner")
    workflow.add_edge("planner", "executor")
    workflow.add_edge("executor", "critic")
    workflow.add_conditional_edges(
        "critic",
        route_after_critic,
        {
            "executor": "executor",
            "replanner": "replanner",
        }
    )
    workflow.add_conditional_edges(
        "replanner",
        expert_should_end,
        {
            "executor": "executor",
            "planner": "planner",
            END: END,
        },
    )
    return workflow.compile()


async def expert_node(state: PlanExecuteState) -> dict:
    """只向合并节点提交有效报告，失败分支单独记录。"""
    skill = state.get("selected_skill") or "generic_oncall"
    logger.info(f"[ExpertNode] 开始执行专家子图: {skill}")
    try:
        subgraph = build_expert_subgraph()
        result = await subgraph.ainvoke(state, config={"recursion_limit": 50})
    except Exception as e:
        logger.warning(f"[ExpertNode] {skill} 执行失败: {type(e).__name__}")
        return {"expert_failures": [skill]}

    response = result.get("response")
    history = result.get("transition_history", [])
    reasons = {item.get("reason") for item in history}
    # Replanner 异常时仍会生成非空的步骤摘要，不能据此认定专家完成诊断。
    if (
        not isinstance(response, str) or not response.strip()
        or reasons.intersection({REPLANNER_LLM_FAILED, REPLANNER_FINISHED_EMPTY, REPLANNER_NOT_FINISHED_EMPTY})
        or (EXECUTOR_TOOL_ERROR in reasons and EXECUTOR_OK not in reasons)
    ):
        logger.warning(f"[ExpertNode] {skill} 未生成有效报告")
        return {"expert_failures": [skill]}
    return {"expert_reports": [response], "transition_history": history,
            "evidence": result.get("evidence", [])}


# =====================================================================
# 主图：Main AIOps Graph (Orchestrator -> 并行专家 -> Merger -> 修复)
# =====================================================================

def route_after_precheck(state: PlanExecuteState) -> Literal["orchestrator", "__end__"]:
    """Precheck 之后: 目标被证伪 (response 已填) 时直接短路到 END, 不进专家."""
    if state.get("response"):
        return END  # type: ignore[return-value]
    return "orchestrator"


def route_after_orchestrator(state: PlanExecuteState):
    """Orchestrator 之后，判断是直接结束还是扇出(Send)给多个专家。"""
    response = state.get("response", "")
    if response:
        return END

    skills = state.get("selected_skills", [])
    if not skills:
        return "merger"

    # Send API 并行拉起多个 expert_node
    return [Send("expert_node", {
        "input": state.get("input", ""),
        "selected_skill": skill,
        "permission_mode": state.get("permission_mode", "")
    }) for skill in skills]


def route_after_merger(state: PlanExecuteState) -> Literal["remediation_planner", "__end__"]:
    if state.get("diagnosis_partial") or not state.get("response", "").strip():
        return END
    return "remediation_planner"


def route_after_remediation(state: PlanExecuteState) -> Literal["action_executor", "__end__"]:
    plan = state.get("remediation_plan", "")
    if plan and plan != "无需自愈":
        return "action_executor"
    return END


def build_aiops_graph():
    """构建 AIOps 主图."""
    workflow = StateGraph(PlanExecuteState)

    workflow.add_node("precheck", precheck_node)
    workflow.add_node("orchestrator", orchestrator_node)
    workflow.add_node("expert_node", expert_node)
    workflow.add_node("verify_observations", verify_observations)
    workflow.add_node("merger", merger_node)
    workflow.add_node("remediation_planner", remediation_planner_node)
    workflow.add_node("action_executor", action_executor_node)

    workflow.add_edge(START, "precheck")

    workflow.add_conditional_edges(
        "precheck",
        route_after_precheck,
        ["orchestrator", END],
    )

    workflow.add_conditional_edges(
        "orchestrator",
        route_after_orchestrator,
        ["expert_node", "merger", END]
    )
    
    workflow.add_edge("expert_node", "verify_observations")
    workflow.add_edge("verify_observations", "merger")
    workflow.add_conditional_edges("merger", route_after_merger)
    
    workflow.add_conditional_edges(
        "remediation_planner",
        route_after_remediation,
        {
            "action_executor": "action_executor",
            END: END,
        }
    )
    workflow.add_edge("action_executor", END)

    memory = MemorySaver()
    compiled = workflow.compile(
        checkpointer=memory,
        interrupt_before=["action_executor"]
    )
    logger.info("[Graph] Phase 2: 并行多专家主图编译完成")
    return compiled
