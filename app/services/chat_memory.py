from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from loguru import logger

from app.config import settings

_redis_client: Any | None = None
_redis_import_failed = False
_redis_connect_failed_logged = False


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _session_digest(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:32]


def _messages_key(session_id: str) -> str:
    return f"rag:chat:{_session_digest(session_id)}:messages"


def _summary_key(session_id: str) -> str:
    return f"rag:chat:{_session_digest(session_id)}:summary"


def _meta_key(session_id: str) -> str:
    return f"rag:chat:{_session_digest(session_id)}:meta"


def _reports_key(session_id: str) -> str:
    return f"rag:chat:{_session_digest(session_id)}:reports"


_DIAGNOSIS_REPORTS_MAX = 5
_DIAGNOSIS_REPORT_MAX_CHARS = 8000


def _sanitize_message(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    role = raw.get("role")
    content = raw.get("content")
    if role not in {"user", "assistant"} or not isinstance(content, str):
        return None
    return {
        "role": role,
        "content": content,
        "ts": raw.get("ts") or "",
        "rewritten_query": raw.get("rewritten_query") or "",
        "sources": raw.get("sources") or [],
    }


async def _get_redis() -> Any | None:
    global _redis_client, _redis_import_failed, _redis_connect_failed_logged
    if not settings.rag_chat_memory_enabled:
        return None
    if _redis_import_failed:
        return None
    if _redis_client is not None:
        return _redis_client
    try:
        from redis.asyncio import Redis
    except Exception as e:
        _redis_import_failed = True
        logger.warning(f"[chat-memory] redis 包不可用, 会话记忆降级关闭: {e}")
        return None
    try:
        client = Redis.from_url(settings.redis_url, decode_responses=True)
        await client.ping()
        _redis_client = client
        logger.info("[chat-memory] Redis 会话记忆已连接")
        return _redis_client
    except Exception as e:
        if not _redis_connect_failed_logged:
            logger.warning(f"[chat-memory] Redis 连接失败, 会话记忆降级关闭: {type(e).__name__}")
            _redis_connect_failed_logged = True
        return None


async def is_available() -> bool:
    return await _get_redis() is not None


async def get_messages(session_id: str) -> list[dict[str, Any]]:
    client = await _get_redis()
    if client is None:
        return []
    try:
        rows = await client.lrange(_messages_key(session_id), 0, -1)
        messages: list[dict[str, Any]] = []
        for row in rows:
            try:
                item = _sanitize_message(json.loads(row))
            except Exception:
                item = None
            if item is not None:
                messages.append(item)
        return messages
    except Exception as e:
        logger.warning(f"[chat-memory] 读取消息失败: {type(e).__name__}")
        return []


async def get_recent_messages(session_id: str, turns: int | None = None) -> list[dict[str, Any]]:
    messages = await get_messages(session_id)
    keep = max(0, (turns or settings.rag_chat_history_turns) * 2)
    if keep <= 0:
        return []
    return messages[-keep:]


async def append_message(
    session_id: str,
    *,
    role: str,
    content: str,
    rewritten_query: str = "",
    sources: list[str] | None = None,
) -> None:
    client = await _get_redis()
    if client is None:
        return
    if role not in {"user", "assistant"}:
        return
    hard_limit = max(settings.rag_chat_max_messages * 4, settings.rag_chat_compact_keep_messages, 20)
    payload = {
        "role": role,
        "content": content[:8000],
        "ts": _now_iso(),
        "rewritten_query": rewritten_query,
        "sources": sources or [],
    }
    try:
        messages_key = _messages_key(session_id)
        summary_key = _summary_key(session_id)
        meta_key = _meta_key(session_id)
        await client.rpush(messages_key, json.dumps(payload, ensure_ascii=False))
        await client.ltrim(messages_key, -hard_limit, -1)
        await client.hset(meta_key, mapping={"session_id": session_id, "updated_at": _now_iso()})
        ttl = max(60, settings.rag_chat_memory_ttl_sec)
        await client.expire(messages_key, ttl)
        await client.expire(summary_key, ttl)
        await client.expire(meta_key, ttl)
    except Exception as e:
        logger.warning(f"[chat-memory] 写入消息失败: {type(e).__name__}")


async def replace_messages(session_id: str, messages: list[dict[str, Any]]) -> None:
    client = await _get_redis()
    if client is None:
        return
    try:
        key = _messages_key(session_id)
        await client.delete(key)
        if messages:
            rows = [json.dumps(m, ensure_ascii=False) for m in messages]
            await client.rpush(key, *rows)
        await client.expire(key, max(60, settings.rag_chat_memory_ttl_sec))
    except Exception as e:
        logger.warning(f"[chat-memory] 替换消息失败: {type(e).__name__}")


async def get_summary(session_id: str) -> str:
    client = await _get_redis()
    if client is None:
        return ""
    try:
        value = await client.get(_summary_key(session_id))
        return value or ""
    except Exception as e:
        logger.warning(f"[chat-memory] 读取摘要失败: {type(e).__name__}")
        return ""


async def set_summary(session_id: str, summary: str) -> None:
    client = await _get_redis()
    if client is None:
        return
    try:
        key = _summary_key(session_id)
        await client.set(key, summary[: settings.rag_chat_summary_max_chars])
        await client.expire(key, max(60, settings.rag_chat_memory_ttl_sec))
    except Exception as e:
        logger.warning(f"[chat-memory] 写入摘要失败: {type(e).__name__}")


async def clear_session(session_id: str) -> bool:
    client = await _get_redis()
    if client is None:
        return False
    try:
        await client.delete(
            _messages_key(session_id), _summary_key(session_id),
            _meta_key(session_id), _reports_key(session_id),
        )
        return True
    except Exception as e:
        logger.warning(f"[chat-memory] 清空会话失败: {type(e).__name__}")
        return False


async def load_session(session_id: str) -> dict[str, Any]:
    summary = await get_summary(session_id)
    messages = await get_messages(session_id)
    recent = messages[-max(0, settings.rag_chat_history_turns * 2):]
    return {"summary": summary, "messages": messages, "recent_messages": recent}


async def append_diagnosis_report(report: str, *, session_id: str | None = None) -> None:
    """只为明确标识的会话缓存报告，旧共享键不读取、不迁移。"""
    if not report or not session_id or session_id == "default":
        return
    client = await _get_redis()
    if client is None:
        return
    payload = {
        "ts": _now_iso(),
        "session_id": session_id or "",
        "report": report[:_DIAGNOSIS_REPORT_MAX_CHARS],
    }
    key = _reports_key(session_id)
    try:
        await client.lpush(key, json.dumps(payload, ensure_ascii=False))
        await client.ltrim(key, 0, _DIAGNOSIS_REPORTS_MAX - 1)
        await client.expire(key, max(60, settings.rag_chat_memory_ttl_sec))
    except Exception as e:
        logger.warning(f"[chat-memory] 诊断报告写入失败: {type(e).__name__}")


async def get_recent_diagnosis_reports(*, session_id: str, limit: int = 3) -> list[dict[str, Any]]:
    """未指定会话时不猜测用户想追问的是哪次诊断。"""
    if not session_id or session_id == "default" or limit < 1:
        return []
    key = _reports_key(session_id)
    client = await _get_redis()
    if client is None:
        return []
    try:
        rows = await client.lrange(key, 0, max(0, limit - 1))
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                item = json.loads(row)
            except Exception:
                continue
            if isinstance(item, dict) and item.get("session_id") == session_id and item.get("report"):
                out.append(item)
        return out
    except Exception as e:
        logger.warning(f"[chat-memory] 诊断报告读取失败: {type(e).__name__}")
        return []
