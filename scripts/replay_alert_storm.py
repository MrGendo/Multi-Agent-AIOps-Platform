"""离线回放告警风暴。只替换诊断事件源，路由、消费、数据库和监控保持真实。"""

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
from collections import Counter
from contextlib import chdir
from math import ceil
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi import FastAPI
from prometheus_client import REGISTRY
from sqlalchemy import func, select
from sqlalchemy.engine import make_url

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def valid_round(row: dict) -> bool:
    return (
        row["received"] == row["stored"] == row["merged"] + 1
        and row["created"] == row["runs"] == row["executed"] == row["receipts"] == 1
        and row["orphans"] == 0
        and row["status"] == "SUCCESS"
    )


async def replay(requests: int, rounds: int) -> dict:
    from app.api.v1 import runs, webhook
    from app.db import session as db
    from app.db.models import DiagnosticRun
    from app.services import aiops_service, alert_worker

    calls = Counter()
    completed = asyncio.Queue()
    loop = asyncio.get_running_loop()

    async def stream(query, *, session_id, **kwargs):
        calls[session_id] += 1
        yield {"type": "start"}
        yield {"type": "skills_selected", "data": {"skills": ["network", "database"]}}
        yield {"type": "tool_call", "data": {"name": "sample", "status": "ok", "elapsed_ms": 9}}
        yield {"type": "report", "data": {"report": "合成诊断报告"}}
        yield {
            "type": "progress",
            "stage": "stats",
            "data": {
                "input_tokens": 100,
                "output_tokens": 23,
                "total_tokens": 123,
                "tool_calls": 1,
            },
        }
        if "失败样例" in query:
            yield {"type": "error", "stage": "diagnosis_failed"}
            return
        if "审批样例" in query:
            yield {"type": "action_request", "data": {"plan": "仅供回放"}}
        yield {"type": "complete"}

    def on_finish(record):
        loop.call_soon_threadsafe(completed.put_nowait, record["session_id"])

    def metric(reason):
        return REGISTRY.get_sample_value("aiops_alert_admissions_total", {"reason": reason}) or 0

    app = FastAPI()
    for router in (webhook.router, runs.router, runs.alerts_router):
        app.include_router(router, prefix="/api/v1")
    aiops_service.stream_diagnose = stream
    if not await db.init_db():
        raise RuntimeError("回放数据库不可用")
    async with db.get_session() as session:
        if await session.scalar(select(func.count()).select_from(DiagnosticRun)):
            raise RuntimeError("回放需使用独立空库，拒绝消费已有任务")

    results = []
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://replay.test/api/v1/"
    ) as client:

        async def send(key, name="演示高延迟"):
            payload = {"alerts": [{"fingerprint": key, "labels": {"alertname": name}}]}
            start = time.perf_counter()
            res = await client.post("webhook/alertmanager", json=payload)
            res.raise_for_status()
            return res.json()["decisions"][0], (time.perf_counter() - start) * 1000

        async def detail(run_id):
            return (await client.get(f"runs/{run_id}")).json()["data"]

        async with alert_worker.workers(on_finish) as wake:
            app.state.alert_wakeup = wake
            for _ in range(rounds):
                key = uuid4().hex
                rows = await asyncio.gather(*(send(key) for _ in range(requests)))
                decisions, times = zip(*rows)
                delays = sorted(times)
                first = decisions[0]
                finished = await asyncio.wait_for(completed.get(), 15)
                data = (await client.get(f"alerts/{key}")).json()["data"]
                run = await detail(first["run_id"])
                async with db.get_session() as session:
                    orphans = await session.scalar(
                        select(func.count())
                        .select_from(DiagnosticRun)
                        .where(DiagnosticRun.alert_id.is_(None))
                    )
                reasons = Counter(d["reason"] for d in decisions)
                results.append(
                    {
                        "received": requests,
                        "stored": data["alert"]["occurrence_count"],
                        "created": reasons["created"],
                        "merged": reasons["active"] + reasons["window"],
                        "executed": calls[finished],
                        "runs": len(data["runs"]),
                        "orphans": orphans,
                        "receipts": len({(d["run_id"], d["session_id"]) for d in decisions}),
                        "status": run["run"]["status"],
                        "p50_ms": round(delays[ceil(requests * 0.50) - 1], 2),
                        "p95_ms": round(delays[ceil(requests * 0.95) - 1], 2),
                        "consistent": finished == first["session_id"]
                        and run["delivery_count"] == requests
                        and run["run"]["total_tokens"] == 123
                        and len(run["tool_executions"]) == 1,
                    }
                )

        # 停掉消费者后接入两种不同故障，再断开并重连数据库，验证等待任务能被接管。
        extra = await asyncio.gather(send(uuid4().hex, "失败样例"), send(uuid4().hex, "审批样例"))
        await db.close_db()
        if not await db.init_db():
            raise RuntimeError("回放数据库重连失败")
        async with alert_worker.workers(on_finish):
            for _ in extra:
                await asyncio.wait_for(completed.get(), 15)
        statuses = [(await detail(item["run_id"]))["run"]["status"] for item, _ in extra]

    passed = (
        all(valid_round(r) and r["consistent"] for r in results)
        and statuses == ["FAILED", "WAITING_HITL"]
        and sum(calls.values()) == rounds + 2
        and metric("created") == rounds + 2
        and metric("active") + metric("window") == (requests - 1) * rounds
    )
    return {"rounds": results, "restart_statuses": statuses, "passed": passed}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=32)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--postgres", action="store_true", help="使用专用的本地 PostgreSQL 空库")
    args = parser.parse_args()
    if not (1 <= args.requests <= 256 and 1 <= args.rounds <= 20):
        parser.error("每轮 1 至 256 个请求，轮数 1 至 20")
    with tempfile.TemporaryDirectory() as folder, chdir(folder):
        # 不继承应用的 DATABASE_URL 或工作目录的配置文件，避免污染用户的数据库。
        os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///replay.db"
        if args.postgres:
            raw = os.environ.get("ALERT_REPLAY_DATABASE_URL", "")
            if not raw:
                parser.error("请指定 ALERT_REPLAY_DATABASE_URL")
            url = make_url(raw)
            host = url.query.get("host", url.host) or ""
            if (
                url.drivername != "postgresql+asyncpg"
                or not (url.database or "").startswith("aiops_replay_")
                or not (host in ("localhost", "127.0.0.1") or host.startswith("/"))
            ):
                parser.error("只允许本机 aiops_replay_ 前缀的临时 PostgreSQL 库")
            os.environ["DATABASE_URL"] = raw
        os.environ["ALERT_DEDUPE_WINDOW_SEC"] = "900"
        os.environ["AGENT_MAX_CONCURRENCY"] = "2"

        async def run():
            from app.db import session as db

            try:
                return await replay(args.requests, args.rounds)
            finally:
                await db.close_db()

        report = asyncio.run(run())
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
