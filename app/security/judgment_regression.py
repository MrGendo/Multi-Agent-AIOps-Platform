"""判定回归 (Judgment Regression) — 用历史告警 golden set 量化判定漂移.

动机: 模型升级/prompt 改动后, 研判质量会不会漂移没人知道. 借 CI 回归
思想: 固定一组人工确认的告警，用指定模型重放，统计最终四态判定的严格一致率。

约束: 独立脚本性质 (scripts/judgment_regression.py 调用), 不挂任何
运行时路径, 对现有功能零影响. golden set 存 data/golden_set.jsonl.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from loguru import logger

from app.security.state import VALID_VERDICTS

_GOLDEN_FILE = Path(__file__).resolve().parents[2] / "data" / "golden_set.jsonl"
_HISTORY_FILE = _GOLDEN_FILE.with_name("alert_history.jsonl")


def load_golden_set() -> List[Dict[str, Any]]:
    """读 golden set (data/golden_set.jsonl, 一行一个 {query, verdict, note})."""
    try:
        if not _GOLDEN_FILE.exists():
            return []
        rows = []
        for line in _GOLDEN_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                # 旧版 --build 曾把候选写入正式文件，未明确确认的旧候选也须隔离。
                candidate = str(rec.get("note", "")).startswith("auto-candidate")
                if (
                    rec.get("reviewed", not candidate) is True
                    and isinstance(rec.get("query"), str) and rec["query"].strip()
                    and rec.get("verdict") in VALID_VERDICTS
                ):
                    rows.append(rec)
            except Exception:
                continue
        return rows
    except Exception as exc:
        logger.debug(f"[JudgmentReg] golden set 读取失败: {exc}")
        return []


def build_golden_set_from_history(limit: int = 20) -> List[Dict[str, Any]]:
    """从 alert_history.jsonl 抽取 golden set 候选 (人审后写入 golden_set.jsonl).

    抽取规则: security 域 + 有 verdict + query 长度适中 (太短无研判价值).
    只生成候选文件, 不自动生效 — golden set 必须人审 (回归基线本身错了
    会把系统带回沟里).
    """
    hist = _HISTORY_FILE
    out: List[Dict[str, Any]] = []
    try:
        if not hist.exists():
            return out
        seen_query = set()
        for line in hist.read_text(encoding="utf-8").splitlines():
            if len(out) >= limit:
                break
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if not isinstance(rec, dict) or not isinstance(rec.get("alert"), dict):
                continue
            if rec["alert"].get("kind") != "security":
                continue
            q, v = rec.get("query") or "", rec.get("verdict") or ""
            if rec.get("error") or rec.get("needs_review") or v not in VALID_VERDICTS:
                continue
            if not isinstance(q, str) or len(q.strip()) < 30 or len(q) > 1500 or q in seen_query:
                continue
            seen_query.add(q)
            out.append({"query": q, "verdict": v, "reviewed": False, "note": "auto-candidate-需人审"})
        return out
    except Exception as exc:
        logger.debug(f"[JudgmentReg] 历史抽取失败: {exc}")
        return out


def score_replay(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """对重放结果打分: verdict 一致率 + 翻转清单.

    仅比较有效四态。任一调用失败或标签非法时，该批次不能通过。
    """
    if not results:
        return {"total": 0, "agree": 0, "errors": 0, "agree_rate": 0.0, "grade": "NO_DATA", "flips": []}
    agree = 0
    errors = 0
    flips = []
    for i, r in enumerate(results, 1):
        exp, act = r.get("expected", ""), r.get("actual", "")
        if exp not in VALID_VERDICTS or act not in VALID_VERDICTS or r.get("error"):
            errors += 1
        elif exp == act:
            agree += 1
        else:
            flips.append({"sample": i, "expected": exp, "actual": act})
    rate = agree / len(results)
    verdict = "FAIL" if errors or rate < 0.75 else ("WARN" if rate < 0.9 else "PASS")
    return {
        "total": len(results),
        "agree": agree,
        "errors": errors,
        "agree_rate": round(rate, 3),
        "grade": verdict,
        "flips": flips,
    }
