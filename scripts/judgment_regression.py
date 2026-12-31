#!/usr/bin/env python3
"""判定回归重放脚本 — golden set 重放并报告 verdict 一致率.

用法:
  # 1. 生成 golden set 候选 (从历史研判抽取, 需人审后生效)
  .venv/bin/python scripts/judgment_regression.py --build

  # 2. 人工确认候选，标记 reviewed=true 后移入 data/golden_set.jsonl。
  #    重放会把告警发给指定模型并产生费用，不调用实时情报、调查工具及历史检索。
  .venv/bin/python scripts/judgment_regression.py --replay --model qwen-plus --output replay.json

  # 3. 只算分 (已有重放结果文件)
  .venv/bin/python scripts/judgment_regression.py --score replay.json

输出: 一致率 + 翻转清单 (expected vs actual) + PASS/WARN/FAIL.
纯独立脚本 — 不影响任何运行时路径.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.security.judgment_regression import (  # noqa: E402
    build_golden_set_from_history,
    load_golden_set,
    score_replay,
)
from app.security.state import VALID_VERDICTS

CANDIDATE_PATH = Path(__file__).resolve().parents[1] / "data" / "golden_candidates.jsonl"


async def replay_one(query: str, model: str) -> str:
    """基线已限定安全域，使用安全子图最终判定，包括初筛直接生成的 benign。"""
    from app.security.graph import build_secops_graph

    if not model.strip():
        raise ValueError("重放模型不能为空")
    result = await build_secops_graph().ainvoke({"input": query, "replay_model": model.strip()})
    verdict = result.get("verdict")
    if result.get("error") or result.get("needs_review") or verdict not in VALID_VERDICTS:
        raise RuntimeError("重放降级或缺少已确认的最终判定")
    return verdict


async def run_replay(model: str, output: Path | None = None) -> None:
    golden = load_golden_set()
    if not golden:
        print("无有效基线，请先 --build 生成人审候选，确认后移入 data/golden_set.jsonl")
        return
    results = []
    for i, g in enumerate(golden):
        row = {"model": model, "expected": g["verdict"], "actual": ""}
        try:
            row["actual"] = await replay_one(g["query"], model)
        except Exception as exc:
            # 失败独立统计，不能把模型不可用的保守兜底当作正确命中。
            row["error"] = type(exc).__name__
        results.append(row)
        print(f"[{i+1}/{len(golden)}] expected={g['verdict']} actual={row['actual'] or row['error']}")
    if output:
        output.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"重放明细已保存至 {output}")
    report = score_replay(results)
    print(json.dumps(report, ensure_ascii=False, indent=1))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="从历史生成 golden set 候选")
    ap.add_argument("--replay", action="store_true", help="用指定模型重放已审核样本，会产生模型费用")
    ap.add_argument("--output", type=Path, help="保存重放明细，不包含原始告警")
    ap.add_argument("--score", type=str, default="", help="对结果文件算分")
    ap.add_argument("--model", default="qwen-plus", help="重放通道 (默认廉价 qwen-plus)")
    args = ap.parse_args()

    if args.build:
        rows = build_golden_set_from_history(limit=20)
        if not rows:
            print("历史中无可抽取候选")
            return
        CANDIDATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with CANDIDATE_PATH.open("a", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"已追加 {len(rows)} 条候选到 {CANDIDATE_PATH}，确认后标记 reviewed=true 并移入 data/golden_set.jsonl")
        return

    if args.replay:
        if not args.model.strip():
            ap.error("--model 不能为空")
        asyncio.run(run_replay(args.model.strip(), args.output))
        return

    if args.score:
        results = json.loads(Path(args.score).read_text(encoding="utf-8"))
        print(json.dumps(score_replay(results), ensure_ascii=False, indent=1))
        return

    ap.print_help()


if __name__ == "__main__":
    main()
