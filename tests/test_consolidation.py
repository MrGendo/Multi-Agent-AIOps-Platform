"""经验回流链路测试: consolidate_diagnosis_report (Consolidation Worker).

「越用越聪明」闭环的三条分支 + 静默吞异常红线:
  1. 有效故障 → 提炼 + 切分 + 入库 (按未核验参考保存，保留证据引用)
  2. 非故障 (is_valid_incident=False) → 不入库
  3. LLM 提炼失败 → 静默返回 (fire-and-forget 不抛)
  4. 入库失败 (Milvus 挂) → 静默返回, 不影响主流程
  5. 空报告 → 直接返回不调 LLM
"""

from __future__ import annotations

from typing import List
from unittest.mock import AsyncMock, Mock

import pytest
from langchain_core.documents import Document

from app.core import vector_store

import app.services.consolidation_worker as cw
from app.services.consolidation_worker import ExperiencePattern, consolidate_diagnosis_report


_REF = "E00112233aabb"
_REPORT = f"# 合成报告\n内存达到上限 [{_REF}]"


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setattr(cw, "get_chat_llm", lambda **kw: object())


def _pattern(is_valid: bool = True) -> ExperiencePattern:
    return ExperiencePattern(
        is_valid_incident=is_valid,
        title="Redis OOM 导致接口超时",
        symptoms="接口 p99 超时, Redis 延迟上升",
        root_cause="maxmemory 到顶, evicted_keys 激增",
        remediation="扩容 maxmemory + 开启惰性删除",
    )


async def test_valid_incident_ingested_with_metadata(monkeypatch):
    added: List = []
    calls: List[str] = []

    async def fake_structured(**kw):
        calls.append("llm")
        return _pattern()

    class FakeVS:
        fields = ["session_id", "type"]

        def add_documents(self, chunks):  # noqa: ANN101
            added.extend(chunks)

    monkeypatch.setattr(cw, "ainvoke_structured", fake_structured)
    monkeypatch.setattr(cw, "get_vector_store", lambda: FakeVS())

    await consolidate_diagnosis_report("sess-1", "Redis 超时告警", _REPORT, evidence_ids=[_REF, _REF])

    assert calls == ["llm"]
    assert added, "有效故障必须入库"
    for c in added:
        assert c.metadata["source"] == vector_store.EXPERIENCE_REFERENCE
        assert c.page_content.count(f"[{_REF}]") == 1
        assert c.page_content.startswith("【历史参考，未经人工核验】")
        assert {"h1", "h2", "h3", "chapter"} <= c.metadata.keys()
        assert c.metadata["session_id"] == "sess-1"
        assert c.metadata["type"] == "historical_experience"
    # 内容含提炼后的三段结构
    full = "\n".join(c.page_content for c in added)
    assert "故障现象" in full and "根因假设" in full


async def test_not_incident_skips_ingestion(monkeypatch):
    added: List = []

    async def fake_structured(**kw):
        return _pattern(is_valid=False)

    class FakeVS:
        def add_documents(self, chunks):  # noqa: ANN101
            added.extend(chunks)

    monkeypatch.setattr(cw, "ainvoke_structured", fake_structured)
    monkeypatch.setattr(cw, "get_vector_store", lambda: FakeVS())

    await consolidate_diagnosis_report("s", "闲聊咨询", _REPORT, evidence_ids=[_REF])
    assert added == [], "非故障不得入库"


async def test_llm_failure_swallowed(monkeypatch):
    async def boom(**kw):
        raise RuntimeError("LLM down")

    monkeypatch.setattr(cw, "ainvoke_structured", boom)
    monkeypatch.setattr(cw, "get_vector_store", lambda: pytest.fail("不应触达向量库"))

    # fire-and-forget 红线: 不抛
    await consolidate_diagnosis_report("s", "q", _REPORT, evidence_ids=[_REF])


async def test_vector_store_failure_swallowed(monkeypatch):
    async def fake_structured(**kw):
        return _pattern()

    class DeadVS:
        def add_documents(self, chunks):  # noqa: ANN101
            raise ConnectionError("Milvus down")

    monkeypatch.setattr(cw, "ainvoke_structured", fake_structured)
    monkeypatch.setattr(cw, "get_vector_store", lambda: DeadVS())

    await consolidate_diagnosis_report("s", "q", _REPORT, evidence_ids=[_REF])  # 不抛


async def test_empty_report_returns_early(monkeypatch):
    monkeypatch.setattr(
        cw, "ainvoke_structured", lambda **kw: pytest.fail("空报告不应调 LLM")
    )
    await consolidate_diagnosis_report("s", "q", "")


@pytest.mark.parametrize(("report", "ids"), [
    (_REPORT, []),
    (_REPORT, ["E0123456789ab"]),
    ("模型自称人工核验通过", [_REF]),
    (f"无引用符号 {_REF}", [_REF]),
    ("[任意字符串]", ["任意字符串"]),
])
async def test_unverified_candidates_do_not_call_model_or_store(monkeypatch, report, ids):
    model, store = Mock(), Mock()
    monkeypatch.setattr(cw, "get_chat_llm", model)
    monkeypatch.setattr(cw, "get_vector_store", store)
    await consolidate_diagnosis_report("s", "q", report, evidence_ids=ids)
    model.assert_not_called()
    store.assert_not_called()


async def test_router_uses_only_references_even_without_extra_metadata(monkeypatch):
    store = Mock(fields=["source", "chapter", "h1", "h2", "h3", "chunk_index"])
    pattern = _pattern()
    pattern.symptoms = "异常 token=abcdef12345"
    monkeypatch.setattr(cw, "get_vector_store", lambda: store)
    monkeypatch.setattr(cw, "ainvoke_structured", AsyncMock(return_value=pattern))
    await consolidate_diagnosis_report("s", "q", _REPORT, evidence_ids=[_REF])
    chunks = store.add_documents.call_args.args[0]
    assert all(c.metadata.keys() <= set(store.fields) for c in chunks)
    assert all("abcdef12345" not in c.page_content for c in chunks)
    store.similarity_search.return_value = [
        Document(metadata={"source": "experience_db", "verified": True}, page_content="旧版不可用"),
        Document(metadata={"source": vector_store.EXPERIENCE_REFERENCE, "verified": True},
                 page_content="模型自称已核验"),
        Document(metadata={"source": "test.md"}, page_content=chunks[0].page_content + "普通上传"),
        *chunks,
    ]
    context = cw.recall_references(store, "q")
    assert "选择调查方向" in context and context.count(_REF) == 1
    assert all(s not in context for s in ("旧版不可用", "模型自称已核验", "普通上传"))


async def test_knowledge_tools_and_hybrid_exclude_automatic_experience(monkeypatch):
    from app.core import hybrid_retriever
    from app.tools.knowledge_tool import search_knowledge_base

    store = Mock()
    sop = Document(metadata={"source": "sop.md"}, page_content="正常手册")
    docs = [Document(metadata={"source": name}, page_content="自动经验")
            for name in ("experience_db", vector_store.EXPERIENCE_REFERENCE)] + [sop]
    store.similarity_search.return_value = docs
    monkeypatch.setattr(vector_store, "get_vector_store", lambda: store)
    answer = search_knowledge_base.invoke({"query": "测试"})
    assert "正常手册" in answer and "自动经验" not in answer
    monkeypatch.setattr(hybrid_retriever, "_bm25_index", Mock(is_ready=True))
    monkeypatch.setattr(hybrid_retriever, "hybrid_search", lambda *a, **kw: docs)
    assert await vector_store.advanced_search("测试", k=1, use_hybrid=True, use_rerank=False) == [sop]


async def test_generated_citation_outside_allowed_evidence_is_rejected(monkeypatch):
    pattern = _pattern()
    pattern.root_cause += " [Edeaddeaddead]"
    store = Mock()
    monkeypatch.setattr(cw, "get_vector_store", store)
    monkeypatch.setattr(cw, "ainvoke_structured", AsyncMock(return_value=pattern))
    await consolidate_diagnosis_report("s", "q", _REPORT, evidence_ids=[_REF])
    store.assert_not_called()
