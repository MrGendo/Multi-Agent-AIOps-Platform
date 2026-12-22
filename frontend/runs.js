// 只有用户主动提供回执才查单次运行，不在首页预取其他告警。
const runForm = document.getElementById("run-form");
const runIdInput = document.getElementById("run-id");
const runResult = document.getElementById("run-result");
const runStates = {
    QUEUED: ["等待领取", "已入队，无需重复投递。稍后再次查询。"],
    RUNNING: ["处理中", "可能仍在等待诊断额度，稍后再次查询。"],
    WAITING_HITL: ["待人工核查", "未执行修复。回执不含建议正文，请人工核对原始告警和监控。"],
    SUCCESS: ["已生成报告", "诊断已结束，服务状态仍需通过监控确认。"],
    FAILED: ["诊断失败", "先核对日志和工具状态，确认没有重复操作风险再重试。"],
};

runIdInput.addEventListener("input", () => runResult.replaceChildren());
runForm.addEventListener("submit", async event => {
    event.preventDefault();
    const id = runIdInput.value.trim();
    if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(id)) {
        runResult.textContent = "请填写完整的后台运行编号（run_id），不是会话编号。";
        return;
    }

    const button = document.getElementById("run-submit");
    if (button.disabled) return;
    button.disabled = true;
    runIdInput.readOnly = true;
    runResult.textContent = "正在核对运行记录";
    try {
        const resp = await fetch(API + "/runs/" + id.toLowerCase(), {
            cache: "no-store", signal: AbortSignal.timeout(10000),
        });
        if (!resp.ok) throw new Error("查询失败，请稍后重试");
        const { code, data } = await resp.json();
        if (code === "NOT_FOUND") throw new Error("未找到该运行，请核对回执和环境");
        if (code !== "SUCCESS" || !data?.run) throw new Error("记录暂不可用，请检查持久化服务");
        const { run, delivery_count, queue_ms, experts, tool_executions } = data;
        const [label, hint] = runStates[run.status] || ["状态未知", "请核对服务版本"];
        const title = document.createElement("strong");
        title.textContent = label;
        title.className = "run-state " + run.status.toLowerCase();
        runResult.replaceChildren(title, " " + hint);
        const metrics = document.createElement("dl");
        const ms = n => n == null ? "未记录" : n + " ms";
        const closed = !["QUEUED", "RUNNING"].includes(run.status);
        const failed = tool_executions?.filter(t => t.status !== "ok").length;
        const values = {
            "投递次数": delivery_count ?? "未记录",
            "排队时间": ms(queue_ms),
            "诊断耗时": closed ? ms(run.duration_ms) : "待结算",
            "工具调用": closed ? (run.tool_calls ?? "未记录") : "待结算",
            "上报 Token": closed ? (run.total_tokens ?? "未记录") : "待结算",
            "参与专家": experts?.join("、") || (closed ? "未记录" : "待结算"),
        };
        for (const [name, value] of Object.entries(values)) {
            const item = document.createElement("div");
            const term = document.createElement("dt");
            const detail = document.createElement("dd");
            term.textContent = name;
            detail.textContent = value;
            item.append(term, detail);
            metrics.appendChild(item);
        }
        runResult.appendChild(metrics);
        if (failed) runResult.append("有 " + failed + " 次工具调用失败或被熔断，请人工核对证据。");
    } catch (e) {
        runResult.textContent = e.name === "TimeoutError" ? "查询超时，请重试" : e.message;
    } finally {
        button.disabled = false;
        runIdInput.readOnly = false;
    }
});
