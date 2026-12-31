"""带 read-only 并行编排的轻量 ReAct 执行器.

替代 langchain.agents.create_agent, 因为后者默认串行执行 tool_calls.
保持与 create_agent 相同的对外契约: ainvoke({"messages": [...]}) -> {"messages": [...]}

设计要点 (§3 cc-haha 借鉴):
  - 一次 LLM round 可能产生多个 tool_calls (并行查询 metrics+logs+rag 等)
  - 用 ToolMeta.concurrency_safe 把 tool_calls 切成"批": 相邻的 safe call 合一批 gather()
  - 顺序仍然受保护: 写工具会切批, 写之前的读全并行, 写之后的读再开新一批
  - fail-isolation: 同批一个工具失败不影响兄弟工具结果
  - max_result_chars 自动截断, 防止 20KB 日志直接喂回 LLM 导致 context 爆炸
  - max_iters 硬上限, 防止 LLM 死循环调用工具

参考:
  cc-haha src/services/tools/toolOrchestration.ts:partitionToolCalls
  CLAUDE_CODE_MAX_TOOL_USE_CONCURRENCY (cc-haha 默认 10, 这里取 6 更保守)
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool
from loguru import logger

from app.core.metrics import record_tool_call
from app.core.resilience import get_breaker
from app.runtime.budget import charge_usage, check_budget
from app.tools.meta import get_meta


def emit_stream(event):  # noqa: ANN001, ANN202
    """延迟转发到 stream_sink.emit — 防循环 import.

    顶部直接 `from app.agents.stream_sink import emit` 会触发
    app.agents.__init__ → graph → executor → 回到本模块的环.
    """
    from app.agents.stream_sink import emit

    return emit(event)


# ============================================================
# 常量
# ============================================================
DEFAULT_MAX_ITERS = 6      # LLM <-> tool 往返上限 (防死循环)
DEFAULT_MAX_PARALLEL = 6   # 单批并发上限 (cc-haha 默认 10, OnCall 保守取 6)


# ============================================================
# 工具调用规范化
# ============================================================
def _normalize_tool_call(tc: Any) -> Optional[Dict[str, Any]]:
    """LangChain v1 中 tool_calls 既可能是 dict 也可能是 ToolCall TypedDict, 统一成 dict.

    返回结构:
        {"id": str, "name": str, "args": dict}
    任一字段缺失时返回 None (跳过).
    """
    if isinstance(tc, dict):
        tid = tc.get("id") or tc.get("tool_call_id")
        name = tc.get("name")
        args = tc.get("args") or tc.get("arguments") or {}
    else:
        tid = getattr(tc, "id", None)
        name = getattr(tc, "name", None)
        args = getattr(tc, "args", None) or getattr(tc, "arguments", None) or {}

    if not name or not tid:
        return None
    if not isinstance(args, dict):
        # 偶尔模型返回 JSON 字符串, 容错一下
        try:
            import json
            args = json.loads(args) if isinstance(args, str) else {}
        except Exception:
            args = {}
    return {"id": tid, "name": name, "args": args}


# ============================================================
# 分批 (partition)
# ============================================================
def partition_tool_calls(
    tool_calls: Sequence[Dict[str, Any]],
    max_parallel: int = DEFAULT_MAX_PARALLEL,
) -> List[Tuple[bool, List[Dict[str, Any]]]]:
    """把 tool_calls 切成批, 每批要么全 concurrency_safe (并行), 要么单工具 (串行).

    规则:
      - 相邻 safe 工具合并到同一批, 直到 batch 达到 max_parallel
      - 遇到 unsafe 工具, 立即新开一批, 该批只放它自己 (并标记 is_safe=False)
      - 未在 TOOL_META 登记的工具 → get_meta() 返回保守默认 → concurrency_safe=False, 单批

    Args:
        tool_calls: 已规范化的 tool_call 列表
        max_parallel: 单批最大并发数

    Returns:
        [(is_safe, [tc, tc, ...]), (is_safe, [tc]), ...]
        is_safe=True 时调用方应 asyncio.gather; False 时应串行执行.
    """
    batches: List[Tuple[bool, List[Dict[str, Any]]]] = []
    for tc in tool_calls:
        meta = get_meta(tc["name"])
        is_safe = meta.concurrency_safe
        if (
            batches
            and batches[-1][0]  # 上一批是 safe
            and is_safe
            and len(batches[-1][1]) < max_parallel
        ):
            batches[-1][1].append(tc)
        else:
            batches.append((is_safe, [tc]))
    return batches


# ============================================================
# 单工具执行 (含截断 + 异常隔离)
# ============================================================
async def _invoke_tool(tool: BaseTool, args: Dict[str, Any]) -> str:
    """统一调用接口: 优先 ainvoke (异步), 回退 invoke (同步)."""
    if hasattr(tool, "ainvoke"):
        result = await tool.ainvoke(args)
    else:
        result = tool.invoke(args)
    # MCP 适配器返回文本块列表。保留换行，避免把工具结果转成带转义符的 Python 表示。
    if isinstance(result, list) and result and all(
        isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str)
        for block in result
    ):
        return "\n".join(block["text"] for block in result)
    return result if isinstance(result, str) else str(result)


async def _safe_invoke_tool(
    tool: BaseTool,
    tool_call: Dict[str, Any],
) -> ToolMessage:
    """异常隔离 + 结果截断 + 熔断保护, 返回标准化 ToolMessage.

    - 熔断开路 → 直接返回跳过提示, 不实际调用 (fail-fast, 防单点卡死拖垮全局)
    - 工具抛错 → record_failure 后转成 "[执行失败: ...]" 字符串, 不让 gather 整批挂掉
    - 结果超长 → 按 ToolMeta.max_result_chars 截断
    """
    check_budget()
    name = tool_call["name"]
    meta = get_meta(name)
    breaker = get_breaker(name)
    started = time.perf_counter()

    if not breaker.before_call():
        content = (
            f"[circuit-open] 工具 {name!r} 近期连续失败已达阈值, "
            f"已熔断跳过约 {breaker.recovery_timeout_sec:.0f} 秒. "
            f"请改用其他工具或稍后重试."
        )
        logger.info(f"[ParallelAgent] tool={name} skipped: circuit OPEN")
        metrics_status = "circuit_open"
        await emit_stream({
            "type": "tool_call",
            "name": name,
            "elapsed_ms": 0,
            "read_only": bool(meta.read_only),
            "result_chars": len(content),
            "status": metrics_status,
        })
        record_tool_call(name, "circuit_open", None)
        return ToolMessage(content=content, tool_call_id=tool_call["id"], name=name)

    try:
        content = await _invoke_tool(tool, tool_call["args"])
    except Exception as exc:
        breaker.record_failure()
        logger.warning(f"[ParallelAgent] tool {name!r} 执行失败: {type(exc).__name__}: {exc}")
        content = f"[执行失败: {type(exc).__name__}: {exc}]"
    else:
        breaker.record_success()
    elapsed_ms = (time.perf_counter() - started) * 1000

    # 结果截断 (cc-haha maxResultSizeChars 同款)
    if meta.max_result_chars and len(content) > meta.max_result_chars:
        truncated_len = len(content)
        content = (
            content[: meta.max_result_chars]
            + f"\n[truncated: original {truncated_len} chars, kept first {meta.max_result_chars}]"
        )
        logger.debug(
            f"[ParallelAgent] tool {name!r} 输出 {truncated_len} 字符, 截断到 {meta.max_result_chars}"
        )

    status = "failed" if content.startswith("[执行失败") else "ok"
    record_tool_call(name, status, elapsed_ms / 1000)

    logger.info(
        f"[ParallelAgent] tool={name} "
        f"safe={meta.concurrency_safe} read_only={meta.read_only} "
        f"elapsed={elapsed_ms:.0f}ms result_chars={len(content)}"
    )
    # 把工具调用事件旁路给 aiops_service, 前端"诊断监控"面板会实时展示.
    # args + result 预览: 供前端流程图节点点击查看输入输出 (超长截断防 SSE 膻肿).
    import json as _json

    try:
        args_preview = _json.dumps(tool_call.get("args") or {}, ensure_ascii=False)[:800]
    except Exception:
        args_preview = str(tool_call.get("args"))[:800]
    await emit_stream({
        "type": "tool_call",
        "name": name,
        "elapsed_ms": int(elapsed_ms),
        "read_only": bool(meta.read_only),
        "result_chars": len(content),
        "status": status,
        "args": args_preview,
        "result_preview": content[:1500],
    })

    return ToolMessage(content=content, tool_call_id=tool_call["id"], name=name)


# ============================================================
# 主入口
# ============================================================
async def run_parallel_agent(
    *,
    llm: BaseChatModel,
    tools: Sequence[BaseTool],
    system_prompt: str,
    inputs: Dict[str, Any],
    max_iters: int = DEFAULT_MAX_ITERS,
    max_parallel: int = DEFAULT_MAX_PARALLEL,
    decisions: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """带 read-only 并行的 ReAct 风格执行器.

    与 langchain.agents.create_agent.ainvoke({"messages": [...]}) 兼容:
      - 输入: {"messages": [...]}  (单条 user message 或多条历史)
      - 输出: {"messages": [...]}  (system + user + 多轮 ai/tool)

    Args:
        llm: 已配置的 BaseChatModel (会在内部 bind_tools)
        tools: 已通过 Harness 过滤的工具集 (allow + ask)
        system_prompt: 系统提示
        inputs: {"messages": [...]} 兼容 create_agent 输入
        max_iters: LLM <-> tool 往返上限
        max_parallel: 单批 gather 并发上限
        decisions: §1 PermissionMode 决策 dict (tool_name -> PermissionDecision).
                   - allow → 直接调用
                   - ask   → MVP 阶段直接转 deny (打印 reason)
                   - deny  → 不应该出现在这里 (Harness 已过滤掉)
                   None → 跳过权限检查 (向后兼容老代码 / 单测)

    Returns:
        {"messages": [完整对话历史]}
    """
    if not tools:
        raise ValueError("[ParallelAgent] tools 不能为空")
    decisions = decisions or {}

    tools_by_name: Dict[str, BaseTool] = {t.name: t for t in tools}
    bound_llm = llm.bind_tools(list(tools))

    # ===== 组装初始 messages =====
    raw_msgs = inputs.get("messages") or []
    messages: List[BaseMessage] = [SystemMessage(content=system_prompt)]
    for m in raw_msgs:
        if isinstance(m, BaseMessage):
            messages.append(m)
        elif isinstance(m, tuple) and len(m) == 2:
            role, content = m
            if role == "user":
                messages.append(HumanMessage(content=content))
            elif role == "system":
                # 已加过 system, 但允许多条
                messages.append(SystemMessage(content=content))
            elif role == "assistant":
                messages.append(AIMessage(content=content))
            else:
                messages.append(HumanMessage(content=str(content)))
        elif isinstance(m, dict):
            role = m.get("role", "user")
            content = m.get("content", "")
            cls = {"system": SystemMessage, "user": HumanMessage, "assistant": AIMessage}.get(
                role, HumanMessage
            )
            messages.append(cls(content=content))
        else:
            messages.append(HumanMessage(content=str(m)))

    # ===== ReAct loop =====
    for round_idx in range(max_iters):
        check_budget()
        # 用 astream 替代 ainvoke, 把 token 经 emit_stream 推给 aiops_service,
        # 让前端在等待期间看到模型正在生成. 工具调用的 tool_calls 也会在
        # accumulated chunk 的最后一帧给出, 和 ainvoke 等价.
        acc: Optional[AIMessage] = None
        try:
            async for chunk in bound_llm.astream(messages):
                acc = chunk if acc is None else (acc + chunk)  # type: ignore[operator]
                text = getattr(chunk, "content", "")
                if isinstance(text, list):
                    text = "".join(
                        c.get("text", "") if isinstance(c, dict) else str(c)
                        for c in text
                    )
                if text:
                    await emit_stream({"type": "step_token", "content": text})
        except Exception:
            # 流式失败, 回退到一次性 ainvoke (保底, 比如 DeepSeek thinking mode 要回传 reasoning_content)
            check_budget()
            acc = await bound_llm.ainvoke(messages)

        ai_msg = acc if isinstance(acc, AIMessage) else AIMessage(
            content=getattr(acc, "content", str(acc))
        )
        messages.append(ai_msg)

        # ===== 真实 token 统计 (DeepSeek/DashScope 都通过 stream_usage=True 在末帧给) =====
        # 失败回退的 ainvoke 也会带 usage_metadata, 一并处理. 拿不到就跳过, 不影响主流程.
        usage_meta = getattr(ai_msg, "usage_metadata", None) or {}
        resp_meta = getattr(ai_msg, "response_metadata", None) or {}
        # DeepSeek 的 prompt_cache_hit_tokens / prompt_cache_miss_tokens 在 raw token_usage 里
        raw_usage = (resp_meta.get("token_usage") if isinstance(resp_meta, dict) else None) or {}
        if usage_meta or raw_usage:
            payload = {
                "type": "usage",
                "round": round_idx + 1,
                "input_tokens": int(usage_meta.get("input_tokens") or raw_usage.get("prompt_tokens") or 0),
                "output_tokens": int(usage_meta.get("output_tokens") or raw_usage.get("completion_tokens") or 0),
                "total_tokens": int(usage_meta.get("total_tokens") or raw_usage.get("total_tokens") or 0),
            }
            # DeepSeek 缓存命中字段, 没有就置 0
            cache_hit = raw_usage.get("prompt_cache_hit_tokens")
            cache_miss = raw_usage.get("prompt_cache_miss_tokens")
            if cache_hit is not None or cache_miss is not None:
                payload["cache_hit_tokens"] = int(cache_hit or 0)
                payload["cache_miss_tokens"] = int(cache_miss or 0)
            model_name = resp_meta.get("model_name") if isinstance(resp_meta, dict) else None
            if model_name:
                payload["model"] = model_name
            await emit_stream(payload)
        else:
            charge_usage({})

        raw_calls = getattr(ai_msg, "tool_calls", None) or []
        normalized = [tc for tc in (_normalize_tool_call(c) for c in raw_calls) if tc]

        if not normalized:
            logger.debug(f"[ParallelAgent] round {round_idx+1}: 无 tool_calls, 退出 loop")
            break

        # ===== 双层防御 =====
        # Layer A: 未注册工具 (Harness 应已过滤, 这里是双保险防 LLM 自由发挥)
        # Layer B: PermissionDecision 检查 (§1 PermissionMode)
        #   - allow → 进入 valid_calls
        #   - ask   → MVP 转 deny + 友好提示
        #   - deny  → 不应该出现, 因为 Harness 不会暴露 deny 工具给 LLM. 但 LLM 可能"猜"工具名
        valid_calls: List[Dict[str, Any]] = []
        invalid_results: List[ToolMessage] = []
        for tc in normalized:
            name = tc["name"]
            if name not in tools_by_name:
                logger.warning(
                    f"[ParallelAgent] LLM 试图调用未授权工具 {name!r}, 拒绝并回填错误"
                )
                invalid_results.append(
                    ToolMessage(
                        content=f"[拒绝] 工具 {name!r} 不在当前 Skill 允许的工具列表中.",
                        tool_call_id=tc["id"],
                        name=name,
                    )
                )
                continue

            d = decisions.get(name)

            # Layer 3 运行时复查: bind 预决策是按工具名的 (参数未知),
            # 有参数级规则的工具在这里拿真实 args 重判.
            # 只重判参数规则本身 (不重跑整个决策栈 — 预决策的 mode 语义保持不变).
            # (延迟 import 防环: permissions → tool_filter → ... 的链条)
            from app.runtime.permissions import _evaluate_param_rules

            param_recheck = _evaluate_param_rules(name, tc.get("args") or {})
            if param_recheck is not None:
                if param_recheck.behavior != "allow":
                    d = param_recheck
                elif d is not None and d.reason_type == "rule_param":
                    # 预决策是「参数规则待定」的 ask, 现在参数合规 → 恢复放行
                    d = param_recheck  # allow

            if d is None or d.behavior == "allow":
                valid_calls.append(tc)
                continue

            if d.behavior == "ask":
                # MVP 阶段: 没有审批通道, 转 deny + 给 LLM 一个明确提示, 让它换工具
                logger.info(
                    f"[ParallelAgent] tool={name} ASK -> deny (MVP) "
                    f"reason_type={d.reason_type}"
                )
                invalid_results.append(
                    ToolMessage(
                        content=(
                            f"[需人工审批 - 暂未支持] 工具 {name!r} 需要管理员确认才能调用. "
                            f"原因: {d.reason}. 请改用其他工具或简化方案."
                        ),
                        tool_call_id=tc["id"],
                        name=name,
                    )
                )
                continue

            # behavior == "deny"
            logger.info(
                f"[ParallelAgent] tool={name} DENY reason_type={d.reason_type} reason={d.reason}"
            )
            invalid_results.append(
                ToolMessage(
                    content=f"[拒绝] {d.reason}",
                    tool_call_id=tc["id"],
                    name=name,
                )
            )

        if invalid_results:
            messages.extend(invalid_results)

        if not valid_calls:
            continue

        # ===== 分批 + 执行 =====
        batches = partition_tool_calls(valid_calls, max_parallel=max_parallel)
        logger.info(
            f"[ParallelAgent] round {round_idx+1}: {len(valid_calls)} tool_calls -> "
            f"{len(batches)} batches, "
            f"safe_batch_sizes={[len(b) for s, b in batches if s]} "
            f"serial={[b[0]['name'] for s, b in batches if not s]}"
        )

        for is_safe, batch in batches:
            if is_safe and len(batch) > 1:
                # 并行
                t0 = time.perf_counter()
                tool_msgs = await asyncio.gather(
                    *(_safe_invoke_tool(tools_by_name[tc["name"]], tc) for tc in batch),
                    return_exceptions=False,  # _safe_invoke_tool 内已捕获
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000
                logger.info(
                    f"[ParallelAgent] parallel batch ({len(batch)}) done in {elapsed_ms:.0f}ms: "
                    f"{[tc['name'] for tc in batch]}"
                )
            else:
                # 串行 (单工具或 unsafe)
                tool_msgs = []
                for tc in batch:
                    tool_msgs.append(await _safe_invoke_tool(tools_by_name[tc["name"]], tc))

            messages.extend(tool_msgs)
    else:
        logger.warning(
            f"[ParallelAgent] 达到 max_iters={max_iters}, 强制退出 loop. "
            f"最后一条 AIMessage 可能仍有 pending tool_calls."
        )

    return {"messages": messages}
