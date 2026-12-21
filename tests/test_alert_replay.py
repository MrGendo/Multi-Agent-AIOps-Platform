"""回放命令应能在空目录离线执行，不能误用本机业务库。"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_cli_isolated(tmp_path):
    cmd = Path(__file__).resolve().parents[1] / "scripts" / "replay_alert_storm.py"
    result = subprocess.run(
        [sys.executable, str(cmd), "--requests", "8", "--rounds", "2"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=45,
        env={**os.environ, "DATABASE_URL": "sqlite+aiosqlite:///ignored.db"},
    )
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "ignored.db").exists()
    report = json.loads(result.stdout)
    assert report["passed"] and len(report["rounds"]) == 2
    for row in report["rounds"]:
        assert row["received"] == row["stored"] == 8
        assert row["created"] == row["executed"] == 1
        assert row["merged"] == 7 and row["orphans"] == 0


@pytest.mark.parametrize(
    "key,bad",
    [
        ("stored", 31),
        ("executed", 2),
        ("orphans", 1),
        ("status", "FAILED"),
        ("receipts", 2),
        ("created", 2),
        ("merged", 29),
        ("runs", 0),
    ],
)
def test_replay_fails_on_disagreement(key, bad):
    from scripts.replay_alert_storm import valid_round

    row = dict(
        received=32,
        stored=32,
        executed=1,
        orphans=0,
        status="SUCCESS",
        receipts=1,
        created=1,
        merged=31,
        runs=1,
    )
    assert valid_round(row)
    row[key] = bad
    assert not valid_round(row)
