from __future__ import annotations

from loguru import logger
from pydantic import BaseModel, Field

from app.agents.state import PlanExecuteState
from app.core.llm import get_chat_llm
from app.core.structured import ainvoke_structured
from app.runtime.agent_harness import get_agent_harness
from app.runtime.transitions import REPLANNER_MAX_STEPS_FORCE, REPLANNER_NEG_EVIDENCE_STOP, make_transition

class MergerOutput(BaseModel):
    response: str = Field(..., description="融合后的最终诊断报告，格式必须是 Markdown。综合各个专家的结论，给出最终的根因分析和处置建议。如果各个专家的报告有冲突，你需要自行辨别并解决冲突（Debate）。")

async def merger_node(state: PlanExecuteState) -> PlanExecuteState:
    """Merger 节点: 等待所有并行的专家子图完成后，汇总它们的报告并输出最终报告。"""
    expert_reports = [r for r in state.get("expert_reports", []) if r and r.strip()]
    if not expert_reports:
        logger.warning("[Merger] 没有收到任何专家的报告")
        return {"response": ""}

    reports_text = "\n\n".join(f"=== 专家报告 {i} ===\n{r}" for i, r in enumerate(expert_reports, 1))
    failures = state.get("expert_failures", [])
    reasons = {item.get("reason") for item in state.get("transition_history", [])}
    stopped = reasons & {REPLANNER_NEG_EVIDENCE_STOP, REPLANNER_MAX_STEPS_FORCE, "harness_force_report"}
    unreviewed = "CRITIC_UNAVAILABLE" in reasons
    if failures or stopped or unreviewed:
        # 证据不齐时保留已有原文，避免合并模型补写缺失部分。
        gap = f"{', '.join(failures)} 未能提供有效报告。" if failures else ""
        if stopped:
            gap += "有专家提前停止探测，根因尚未确认。"
        if unreviewed:
            gap += "部分执行步骤未完成校验。"
        return {
            "diagnosis_partial": True,
            "response": (
                f"# 部分诊断报告\n\n证据缺口：{gap}"
                f"请人工复核，已跳过处置规划。\n\n{reports_text}"
            ),
        }

    if len(expert_reports) == 1:
        logger.info("[Merger] 只有一个专家报告，直接采用")
        return {"response": expert_reports[0]}
        
    logger.info(f"[Merger] 收到 {len(expert_reports)} 份专家报告，正在进行融合 (Debate) ...")
    
    system_prompt = (
        "你是一个资深的 SRE（站点可靠性工程师）架构师。\n"
        "目前系统发生了一个故障，我派出了多名垂直领域的专家（例如网络专家、数据库专家等）去排查，"
        "并收集到了他们各自的诊断报告。\n\n"
        "你的任务是：\n"
        "1. 阅读并理解所有专家的报告。\n"
        "2. 综合各方结论，撰写一份统一的最终故障诊断报告（Markdown 格式）。\n"
        "3. **解决冲突**：如果不同专家的报告存在矛盾（例如 A 专家认为正常，B 专家认为异常），"
        "你需要基于最确凿的证据来解决冲突，找出真正的根因。\n"
        "4. 最终报告的格式应包含：【问题概述】、【根因分析】、【排查过程】、【修复建议】。"
    )
    
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": f"以下是各个专家独立排查后得出的报告，请进行综合：\n\n{reports_text}"}
    ]

    try:
        model_name = get_agent_harness().planner_model()
        llm = get_chat_llm(model=model_name, temperature=0, timeout=60, max_retries=1)
        output = await ainvoke_structured(
            llm=llm,
            schema_cls=MergerOutput,
            messages=messages,
            model_name=model_name,
        )
        final_report = output.response.strip()
        if not final_report:
            raise ValueError("融合报告为空")
        logger.info("[Merger] 融合完成")
        transition = make_transition("merger", "merger_ok", f"Merged {len(expert_reports)} reports")
        return {
            "response": final_report,
            "transition_history": [transition]
        }
    except Exception as e:
        logger.warning(f"[Merger] 融合失败: {type(e).__name__}")
        fallback_report = f"# 多专家诊断报告 (未融合)\n\n由于合并失败，以下是各专家的原始结论：\n\n{reports_text}"
        transition = make_transition("merger", "merger_failed", "报告未融合，请人工复核")
        return {
            "diagnosis_partial": True,
            "response": fallback_report,
            "transition_history": [transition]
        }
