"""诊断、研判与聊天共用的单次运行预算。并行分支继承同一计数器。"""

import asyncio
from contextlib import aclosing
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps

from app.runtime.agent_harness import get_agent_harness


@dataclass
class RunBudget:
    limit: int
    deadline: float | None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    missing_usage: bool = False

    @property
    def exhausted(self) -> bool:
        return (
            self.missing_usage
            or (self.limit > 0 and self.total_tokens >= self.limit)
            or (self.deadline is not None and asyncio.get_running_loop().time() >= self.deadline)
        )

    def usage(self) -> dict[str, int]:
        return dict(input_tokens=self.input_tokens, output_tokens=self.output_tokens,
                    total_tokens=self.total_tokens)


_current: ContextVar[RunBudget | None] = ContextVar("run_budget", default=None)


def check_budget() -> None:
    budget = _current.get()
    if budget and budget.exhausted:
        # 普通 Exception 会被节点的模型降级/重试逻辑吞掉。取消只在本次流的边界转换成错误事件。
        raise asyncio.CancelledError


def charge_usage(usage: dict) -> None:
    budget = _current.get()
    if not budget:
        return
    # 供应商通常在末帧回报用量。收到后同步记账，不能等 SSE 消费者再做决定。
    inputs = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
    outputs = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
    total = int(usage.get("total_tokens") or inputs + outputs)
    budget.input_tokens += inputs
    budget.output_tokens += outputs
    budget.total_tokens += total
    if budget.limit and total <= 0:
        budget.missing_usage = True
    check_budget()


async def invoke_model(model, messages):
    """结构化调用与普通非流式调用也要计入总预算。"""
    check_budget()
    response = await model.ainvoke(messages)
    if _current.get():
        meta = getattr(response, "response_metadata", None) or {}
        charge_usage(getattr(response, "usage_metadata", None) or meta.get("token_usage") or {})
    return response


def budgeted_stream(stream):
    """只在推进生成器时安装上下文和超时，避免取消调用方或污染下一条并发请求。"""
    @wraps(stream)
    async def wrapped(*args, **kwargs):
        harness = get_agent_harness()
        limit, ms = harness.max_total_tokens(), harness.max_total_ms()
        async with aclosing(stream(*args, **kwargs)) as events:
            # 安全域转运维域仍复用外层预算。
            if _current.get() or not (limit or ms):
                async for event in events:
                    yield event
                return

            loop = asyncio.get_running_loop()
            start = loop.time()
            budget = RunBudget(limit, start + ms / 1000 if ms else None)
            while not budget.exhausted:
                token = _current.set(budget)
                timeout = asyncio.timeout_at(budget.deadline)
                try:
                    async with timeout:
                        event = await anext(events)
                except StopAsyncIteration:
                    if not budget.exhausted:
                        return
                    break
                except TimeoutError:
                    if not timeout.expired():
                        raise
                    break
                except asyncio.CancelledError:
                    # 浏览器断开及服务关闭产生的取消必须继续向上传播。
                    if not budget.exhausted or asyncio.current_task().cancelling():
                        raise
                    break
                finally:
                    _current.reset(token)
                if budget.exhausted:
                    break
                if event.get("stage") == "stats":
                    event["data"].update(budget.usage())
                yield event
                if event.get("type") in {"complete", "error"}:
                    return

        data = {**budget.usage(), "total_ms": int((loop.time() - start) * 1000)}
        yield {"type": "progress", "stage": "stats", "message": "本轮统计", "data": data}
        reason = "模型未返回用量，无法继续核算预算" if budget.missing_usage else "本轮已达到运行预算"
        yield {"type": "error", "stage": "budget_exceeded", "message": reason + "，已停止调查",
               "data": data}

    return wrapped
