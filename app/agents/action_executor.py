"""人工审批演示。此节点没有操作主机或验证恢复的能力。"""

from app.agents.state import PlanExecuteState


async def action_executor_node(state: PlanExecuteState) -> PlanExecuteState:
    plan = (state.get("remediation_plan") or "").strip()
    if not plan or plan == "无需自愈":
        outcome, note = "skipped", "没有有效方案，已跳过。"
    elif not state.get("remediation_approved"):
        outcome, note = "declined", "已拒绝方案，未执行任何操作。"
    else:
        outcome = "simulated"
        note = f"仅完成模拟，未修改主机，尚未验证服务恢复。\n\n建议人工核查的步骤\n\n{plan}"

    return {
        "response": f"{state.get('response', '')}\n\n## 处置记录\n\n{note}",
        "remediation_outcome": outcome,
        "remediation_plan": "",
    }
