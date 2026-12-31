"""离线验证调用配对、证据可信度及返回给多个专家的脱敏结果。"""

import re
from unittest.mock import AsyncMock, Mock

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from app.agents import executor
from app.agents.evidence import collect_evidence


def _messages(name, args, result):
    call = {"name": name, "id": "t", "args": args}
    return [AIMessage(content="", tool_calls=[call]),
            ToolMessage(content=result, name=name, tool_call_id="t")]


def _collect(name, args, result):
    return collect_evidence(_messages(name, args, result), "network_diagnosis", 2)


def _port(host, port, result):
    return _messages("check_port", {"host": host, "port": port}, f"## Port {host}:{port}\n- {result}")


async def test_executor_keeps_probe_steps_and_observations(monkeypatch):
    remember = Mock()
    monkeypatch.setattr("app.agents.evidence.remember_probe", remember)
    messages = _port("api.example", 443, "**不可达** (连接被拒绝, 端口未监听)")
    messages.append(AIMessage(content="模型猜测 TCP 正常"))
    monkeypatch.setattr(executor, "_get_executor", lambda *a: ("parallel", (None, []), [], {}))
    monkeypatch.setattr(executor, "run_parallel_agent", AsyncMock(return_value={"messages": messages}))
    state = {"selected_skill": "network_diagnosis", "iteration": 2, "plan": ["检测端口"]}
    result = await executor.execute_node(state)
    assert result["probe_steps"] == [("检测端口", "api.example:443 连接被拒绝")]
    row, = result["step_evidence"]
    assert "evidence" not in result
    assert row["status"] == "ok" and row["signal"] == "abnormal"
    assert row["metric"] == "tcp_connectivity"
    assert row["step"] == 3 and row["skill"] == state["selected_skill"]
    assert re.fullmatch("E[0-9a-f]{12}", row["id"])
    assert "api.example" not in str(row) and "模型" not in str(row)
    remember.assert_called_once_with(row["id"], "check_port", {"host": "api.example", "port": 443})


def test_same_target_across_experts_and_distinct_ports():
    result = "可达 (TCP 连接成功)\n- elapsed: 8 ms"
    a, = collect_evidence(_port("API.example", 443, result), "network_diagnosis", 1)
    b, = collect_evidence(_port("api.example", 443, result), "generic_oncall", 3)
    c, = collect_evidence(_port("api.example", 80, result), "generic_oncall", 3)
    assert a["signal"] == "healthy" and a["id"] != b["id"]
    assert a["target"] == b["target"] != c["target"]


def test_http_does_not_inherit_credentials_query_headers_or_body():
    url = "https://example.invalid/private?token=example-value"
    result = (f"## HTTP Check {url}\n- status: 200 OK\n- elapsed: 1 ms\n"
              "- headers: private-data\n- body_preview: HTTP 502\n- status: 500 Bad Gateway")
    row, = _collect("http_check", {"url": url}, [{"type": "text", "text": result}])
    assert row["signal"] == "healthy" and row["summary"] == "HTTP 状态码 200"
    assert all(s not in str(row) for s in ("example", "private", "token", "HTTP 502", "Bad Gateway"))
    abnormal, = _collect("http_check", {"url": url}, result.replace("200 OK", "503 Error"))
    assert abnormal["signal"] == "abnormal" and abnormal["target"] == row["target"]


def test_http_query_selects_distinct_targets_without_exposing_values():
    from app.agents.verification import assess

    observations = []
    for service, code in (("alpha", 200), ("beta", 503)):
        url = f"https://example.invalid/health?service={service}"
        observations.extend(_collect("http_check", {"url": url}, f"## HTTP Check {url}\n- status: {code}"))
    assert observations[0]["target"] != observations[1]["target"]
    assert not assess(observations)["conflicts"]
    assert all(value not in str(observations) for value in ("alpha", "beta", "service="))


def test_resource_snapshot_thresholds_and_masked_mounts():
    text = ("## 本机 CPU / 内存\n\n- CPU 总使用率: 80%\n"
            "- 每核心 CPU: [80]\n- 内存使用率: 85.1%")
    cpu, mem = _collect("get_local_cpu_memory", {}, text)
    assert (cpu["metric"], cpu["signal"]) == ("cpu_percent", "healthy")
    assert (mem["metric"], mem["signal"]) == ("memory_percent", "abnormal")
    assert cpu["target"] == mem["target"] == "local"
    disks = _collect("get_local_disk_usage", {}, "## 本机磁盘使用情况\n"
                     "| private | /tmp | ext4 | 2GB | 3GB | 5GB | 40% |\n"
                     "| private | /home | ext4 | 5GB | 0GB | 5GB | 100% |")
    assert disks[0]["signal"] == "healthy" and disks[1]["signal"] == "abnormal"
    assert disks[0]["target"] != disks[1]["target"] and "/home" not in str(disks)
    assert "private" not in str(disks)


@pytest.mark.parametrize("output,expected", [
    ("## DNS Lookup a.example\n- IPs: ['192.0.2.10']\n- elapsed: 2 ms", "healthy"),
    ("[失败] a.example DNS 解析失败: [Errno -2] Name or service not known", "abnormal"),
])
def test_dns_verified_answers(output, expected):
    row, = _collect("dns_lookup", {"domain": "a.example"}, output)
    assert row["metric"] == "dns_resolution" and row["signal"] == expected
    assert "192.0.2.10" not in str(row)


def test_ping_loss():
    row, = _collect("ping_host", {"host": "a.example"},
                    "## ping a.example (count=4)\n\n4 packets transmitted, 2 received, 50% packet loss")
    assert row["metric"] == "packet_loss" and row["signal"] == "abnormal"


@pytest.mark.parametrize("prefix,status", [
    ("[执行失败: ", "failed"), ("[失败]", "failed"), ("[circuit-open]", "circuit_open"),
    ("[拒绝]", "denied"), ("[需人工审批 - 暂未支持]", "denied"), ("内容未识别", "unknown"),
])
def test_unknown_or_failed_tool_cannot_support_claims(prefix, status, monkeypatch):
    remember = Mock()
    monkeypatch.setattr("app.agents.evidence.remember_probe", remember)
    row, = _collect("check_port", {"host": "a.example", "port": 80}, prefix + "敏感详情")
    assert row["status"] == status and row["signal"] == "unknown"
    assert "敏感详情" not in str(row)
    remember.assert_not_called()


def test_unpaired_mismatched_and_errored_observations_cannot_be_promoted():
    call, out = _port("a.example", 443, "**不可达** (连接被拒绝, 端口未监听)")
    other, _ = _port("b.example", 443, "其他")
    duplicate = AIMessage(content="", tool_calls=call.tool_calls * 2)
    assert not collect_evidence([AIMessage(content=out.content)], "a", 2)
    for records in ([out], [call, out, out], [other, out], [duplicate, out],
                    [call, out.model_copy(update={"status": "error"})]):
        rows = collect_evidence(records, "a", 2)
        assert rows[-1]["signal"] == "unknown"


def test_parallel_results_match_by_id_not_order():
    healthy = "可达 (TCP 连接成功)\n- elapsed: 2 ms"
    first, a = _port("a.example", 80, healthy)
    second, b = _port("b.example", 80, "**不可达** (连接被拒绝, 端口未监听)")
    calls = [*first.tool_calls, {**second.tool_calls[0], "id": "b"}]
    b = b.model_copy(update={"tool_call_id": "b"})
    rows = collect_evidence([AIMessage(content="", tool_calls=calls), b, a], "generic_oncall", 1)
    assert [r["signal"] for r in rows] == ["abnormal", "healthy"]
    assert rows[0]["target"] != rows[1]["target"]
    unpaired = collect_evidence([first, b], "generic_oncall", 1)
    assert unpaired[0]["status"] == "unknown"


async def test_runner_exception_never_becomes_a_healthy_observation(monkeypatch):
    from app.runtime import tool_runner

    call, success = _port("api.example", 80, "可达 (TCP 连接成功)\n- elapsed: 2 ms")
    fail = AsyncMock(side_effect=ValueError(success.content))
    tool = Mock(ainvoke=fail)
    breaker = Mock()
    monkeypatch.setattr(tool_runner, "get_breaker", lambda _: breaker)
    monkeypatch.setattr(tool_runner, "emit_stream", AsyncMock())
    for enabled, status in [(True, "failed"), (False, "circuit_open")]:
        breaker.before_call.return_value = enabled
        breaker.recovery_timeout_sec = 1
        result = await tool_runner._safe_invoke_tool(tool, call.tool_calls[0])
        row, = collect_evidence([call, result], "network_diagnosis", 2)
        assert row["status"] == status and row["signal"] == "unknown"
        assert "api.example" not in str(row)
    fail.assert_awaited_once()


async def test_recheck_omits_parameters_and_output_from_stream(monkeypatch):
    from app.runtime import tool_runner

    call, success = _port("api.example", 80, "可达 (TCP 连接成功)\n- elapsed: 2 ms")
    tool = Mock(ainvoke=AsyncMock(side_effect=[success.content, ValueError("异常详情")]))
    emit = AsyncMock()
    log = Mock()
    monkeypatch.setattr(tool_runner, "get_breaker", lambda _: Mock())
    monkeypatch.setattr(tool_runner, "emit_stream", emit)
    monkeypatch.setattr(tool_runner, "logger", log)
    for expected in ["healthy", "unknown"]:
        result = await tool_runner._safe_invoke_tool(tool, call.tool_calls[0], hide_details=True)
        row, = collect_evidence([call, result], "network_diagnosis", 2)
        assert row["signal"] == expected and "异常详情" not in result.content
        event = emit.await_args.args[0]
        assert "args" not in event and "result_preview" not in event
        assert "api.example" not in str(event) and "异常详情" not in str(event)
    assert "异常详情" not in str(log.mock_calls)


def test_overview_shares_host_metrics_without_disclosing_machine_details(monkeypatch):
    remember = Mock()
    monkeypatch.setattr("app.agents.evidence.remember_probe", remember)
    result = ("## 本机系统概览\n\n- 系统: 私有系统信息\n- CPU 使用率: 81.2%\n"
              "- 内存使用率: 85% (8.5GB / 10GB)\n- Swap 使用率: 90% (9GB / 10GB)\n"
              "## 磁盘\n- CPU 使用率: 0%")
    rows = _collect("get_local_system_overview", {}, result)
    assert [(r["target"], r["metric"], r["signal"]) for r in rows] == [
        ("local", "cpu_percent", "abnormal"), ("local", "memory_percent", "healthy")]
    assert "私有系统信息" not in str(rows) and "8.5GB" not in str(rows)
    remember.assert_not_called()


@pytest.mark.parametrize("status,running,signal", [
    ("running", True, "healthy"), ("paused", True, "abnormal"), ("exited", False, "abnormal"),
    ("restarting", True, "abnormal"), ("created", False, "abnormal"), ("dead", False, "abnormal"),
    ("exited", True, "unknown"), ("running", False, "unknown"), ("other", False, "unknown"),
])
def test_container_state_ignores_commands_and_errors(status, running, signal, monkeypatch):
    remember = Mock()
    monkeypatch.setattr("app.agents.evidence.remember_probe", remember)
    result = (f"## 容器 demo-svc 详细信息\n- 状态: {status} (running={running})\n"
              "- 命令: 私有参数\n- 错误信息: 容器崩溃\n- 状态: running (running=True)")
    row, = _collect("docker_inspect", {"name": "demo-svc"}, result)
    assert row["signal"] == signal
    if signal != "unknown":
        assert row["metric"] == "container_state" and row["target"].startswith("container-")
    assert all(word not in str(row) for word in ["demo-svc", "私有参数", "崩溃"])
    mismatch, = _collect("docker_inspect", {"name": "other-svc"}, result)
    assert mismatch["signal"] == "unknown"
    remember.assert_not_called()
