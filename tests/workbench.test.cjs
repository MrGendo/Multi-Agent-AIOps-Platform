// 使用临时浏览器和合成回包，禁止请求离开测试页面。无需模型、知识库或真实告警。
const { test, before, after, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { join } = require("node:path");
const { chromium } = require("playwright-core");

let browser, page, errors;
const text = id => page.locator("#" + id).innerText();
const click = id => page.locator("#" + id).click();
const tab = name => page.locator('[data-tab="' + name + '"]').click();
const ready = id => page.locator("#" + id + ":enabled").waitFor({ state: "attached" });
const event = (type, data = {}) => ({ type, data });
const report = event("report", { report: "订单延迟 < 2 秒" });
const plan = event("action_request", { plan: "建议检查工作进程", simulation: true });
const waiting = event("complete", { outcome: "waiting_approval" });
const done = event("complete");
const failure = { type: "error", message: "依赖服务暂不可用" };
const stream = (...items) => items.map(item =>
    "event: message\r\ndata: " + JSON.stringify(item) + "\r\n\r\n").join("");
const reply = body => ({ contentType: "text/event-stream", body });
const stub = (endpoint, ...items) => page.route("**/api/v1/" + endpoint,
    route => route.fulfill(reply(stream(...items))));

before(async () => {
    browser = await chromium.launch(process.env.CHROME_PATH
        ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" });
});
after(() => browser.close());
beforeEach(async () => {
    page = await browser.newPage();
    page.setDefaultTimeout(2500);
    errors = [];
    page.on("pageerror", err => errors.push(err.message));
    await page.route("**/*", route => {
        const { origin, pathname } = new URL(route.request().url());
        if (origin !== "http://workbench.test") return route.abort();
        if (pathname.startsWith("/api/v1/")) {
            return route.fulfill({ json: { code: "SUCCESS", data: {}, items: [] } });
        }
        const file = pathname === "/" ? "index.html" : pathname.slice(1);
        return route.fulfill({ path: join(__dirname, "../frontend", file) });
    });
    await page.goto("http://workbench.test/");
});
afterEach(async () => {
    await page.close();
    assert.deepEqual(errors, []);
});

test("处置规划出错，已生成的诊断报告仍可阅读", async () => {
    await stub("aiops/diagnose", report, failure);
    await page.fill("#aiops-query", "本地合成演练");
    await click("aiops-start");
    await ready("aiops-start");
    assert.match(await text("aiops-status"), /失败/);
    assert.match(await text("aiops-report"), /订单延迟/);
    assert.match(await text("aiops-report"), /依赖服务/);
});

test("诊断不完整时保留报告并提示人工复核", async () => {
    await stub("aiops/diagnose", report, event("complete", { outcome: "partial" }));
    await page.fill("#aiops-query", "部分数据缺失");
    await click("aiops-start");
    await ready("aiops-start");
    assert.equal(await text("aiops-status"), "诊断不完整，请人工复核");
    assert.match(await text("aiops-report"), /订单延迟/);
    assert.equal(await page.locator(".hitl-actions button").count(), 0);
});

test("流提前结束，报告和审批状态都不能被确认", async () => {
    await stub("aiops/diagnose", report, plan);
    await page.fill("#aiops-query", "本地合成演练");
    await click("aiops-start");
    await ready("aiops-start");
    assert.match(await text("aiops-status"), /中断|失败/);
    assert.equal(await page.locator(".btn-approve:enabled").count(), 0);
});

for (const [name, frames] of [
    ["缺少待审批结果", [report, plan, done]],
    ["未确认模拟模式", [report, event("action_request", { plan: "待核实的操作" }), waiting]],
]) {
    test(name + "时保持审批禁用", async () => {
        await stub("aiops/diagnose", ...frames);
        await page.fill("#aiops-query", "合成告警");
        await click("aiops-start");
        await ready("aiops-start");
        assert.match(await text("aiops-status"), /失败/);
        assert.equal(await page.locator(".hitl-actions button:enabled").count(), 0);
    });
}

test("后端明确审批未受理时可以使用原编号重试", async () => {
    const ids = [];
    const replies = [
        stream(report, plan, waiting),
        stream({ ...failure, stage: "concurrency_limited" }),
        stream(report, event("complete", { outcome: "declined" })),
    ];
    await page.route("**/aiops/diagnose", route => {
        ids.push(route.request().postDataJSON().session_id);
        return route.fulfill(reply(replies.shift()));
    });
    await page.fill("#aiops-query", "合成告警");
    await click("aiops-start");
    await page.locator(".btn-deny").click();
    await ready("aiops-start");
    assert.match(await text("aiops-status"), /未受理/);
    await page.locator(".btn-deny").click();
    await ready("aiops-start");
    assert.match(await text("aiops-status"), /已拒绝/);
    assert.ok(ids[0] && ids.length === 3 && new Set(ids).size === 1);
});

for (const [approved, outcome, status] of [[true, "simulated", /模拟/], [false, "declined", /拒绝/]]) {
    test("待审批不会被完成事件覆盖，选择" + (approved ? "模拟" : "拒绝"), async () => {
        const requests = [];
        await page.route("**/aiops/diagnose", route => {
            requests.push(route.request().postDataJSON());
            const frames = requests.length === 1 ? [report, plan, waiting]
                : [report, event("complete", { outcome })];
            return route.fulfill(reply(stream(...frames)));
        });
        await page.fill("#aiops-query", "本地合成演练");
        await click("aiops-start");
        await ready("aiops-start");
        assert.match(await text("aiops-status"), /待.*审/);
        assert.match(await text("aiops-report"), /模拟/);
        await page.locator(approved ? ".btn-approve" : ".btn-deny").click();
        await ready("aiops-start");
        assert.equal(requests[1].session_id, requests[0].session_id);
        assert.equal(requests[1].action_approved, approved);
        assert.match(await text("aiops-status"), status);
        assert.doesNotMatch(await text("aiops-status"), /已修复|执行完毕/);
    });
}

test("跨域移交带入原文，保留审批按钮且不自动研判", async () => {
    await stub("aiops/diagnose", report, event("cross_domain_hint"), plan, waiting);
    await page.fill("#aiops-query", "本地合成演练");
    await click("aiops-start");
    await ready("aiops-start");
    await page.locator(".cdh-go").click();
    assert.match(await page.inputValue("#secops-query"), /订单延迟 < 2 秒/);
    assert.equal(await text("secops-status"), "未开始");
});

test("单条研判失败不能显示完成", async () => {
    await tab("secops");
    await stub("secops/triage", failure);
    await page.fill("#secops-query", "合成告警");
    await click("secops-start");
    await ready("secops-start");
    assert.match(await text("secops-status"), /失败/);
    assert.equal(await page.isVisible("#secops-disposition"), false);
});

test("截图研判解析标准换行，切回单条仍有原报告和置信度", async () => {
    await tab("secops");
    assert.equal(await page.inputValue("#secops-query"), "");
    await stub("secops/triage/image", event("start", { session_id: "img-test" }),
        event("report", { report: "需复核的事件", confidence: 0.73, verdict: "suspicious" }),
        event("complete", { verdict: "suspicious" }));
    await page.setInputFiles("#secops-img-input", {
        name: "test.png", mimeType: "image/png", buffer: Buffer.from("离线占位"),
    });
    await page.waitForSelector("#secops-report:not(.hidden)");
    await click("secops-mode-email");
    await click("secops-mode-single");
    assert.ok(await page.isVisible("#secops-report"));
    assert.match(await text("secops-confidence"), /73%/);
    await page.route("**/img-test/disposition", r => r.fulfill({ json: { recorded: true, session_id: "img-test" } }));
    await page.locator("#secops-disposition button").first().click();
    await page.getByText(/已登记/).waitFor();
});

test("补证仅变更严重度时，文字和图片均同步响应模式并保留审计提示", async () => {
    await tab("secops");
    const initial = { verdict: "suspicious", severity: "LOW", response_mode: "observe",
        confidence: 0.55, needs_review: true, critic_status: "unavailable" };
    await stub("secops/triage", event("start", { session_id: "sample" }),
        { ...event("critic", initial), stage: "critic_unavailable" },
        event("report", { ...initial, report: "初步报告" }),
        event("complete", { ...initial, dialogue_session_id: "dlg-sample" }));
    await page.fill("#secops-query", "合成告警");
    await click("secops-start");
    await ready("secops-start");
    assert.match(await text("secops-status"), /审计未完成，需要人工复核/);
    assert.doesNotMatch(await text("secops-findings"), /审计通过/);
    assert.match(await text("secops-mode"), /LOW.*仅观察/);
    const updated = { verdict: "suspicious", severity_changed: true,
        severity: "HIGH", response_mode: "human_approval", confidence: 0.9, reply: "已补证" };
    await page.route("**/secops/dialogue/dlg-sample", r => r.fulfill({ json: updated }));
    await page.fill("#secops-dlg-input", "补充证据");
    await click("secops-dlg-send");
    await page.locator("#secops-mode").getByText(/HIGH.*需人工审批/).waitFor();
    assert.match(await text("secops-dlg-messages"), /判定更新.*需人工审批/);
    await page.route("**/dlg-sample/image", r => r.fulfill({ json: {
        ...updated, severity: "MEDIUM", response_mode: "recommend", extraction: "截图文字",
    } }));
    await page.setInputFiles("#secops-dlg-img-input", {
        name: "test.png", mimeType: "image/png", buffer: Buffer.from("离线占位"),
    });
    await page.locator("#secops-mode").getByText(/MEDIUM.*建议处置/).waitFor();
    assert.match(await text("secops-dlg-messages"), /截图文字/);
    assert.match(await text("secops-status"), /人工复核/);
});

test("处置回执丢失后重试复用编号，提交中禁止重复操作，改判使用新编号", async () => {
    await tab("secops");
    await stub("secops/triage", event("start", { session_id: "sample" }),
        event("report", { report: "合成报告" }), done);
    await page.fill("#secops-query", "合成告警");
    await click("secops-start");
    await ready("secops-start");
    const attempts = [];
    let release;
    const paused = new Promise(resolve => { release = resolve; });
    await page.route("**/sample/disposition", async route => {
        const body = route.request().postDataJSON();
        attempts.push(body);
        if (attempts.length === 1) {
            await paused;
            return route.abort();
        }
        return route.fulfill({ json: { session_id: "sample", recorded: true, request_id: body.request_id,
            disposition: { action: body.action } } });
    });
    const buttons = page.locator("#secops-disposition button");
    await buttons.first().click();
    assert.equal(await page.locator("#secops-disposition button:enabled").count(), 0);
    release();
    await page.getByText(/登记结果未确认/).waitFor();
    await buttons.first().click();
    await page.getByText(/已登记: 已处置/).waitFor();
    await buttons.nth(1).click();
    await page.getByText(/已登记: 误报/).waitFor();
    assert.equal(attempts.length, 3);
    assert.ok(attempts[0].request_id);
    assert.deepEqual(attempts[0], attempts[1]);
    assert.notEqual(attempts[0].request_id, attempts[2].request_id);
});

test("关联研判用真实扁平事件追加第二条并生成报告，可另开事件", async () => {
    await tab("secops");
    await click("secops-mode-corr");
    const ids = [];
    await page.route("**/secops/correlation", route => {
        ids.push(route.request().postDataJSON().cid);
        return route.fulfill(reply(stream({ type: "corr_cid", cid: "corr-test" },
            { type: "corr_assistant", cid: "corr-test", answer: { summary: "同一来源" } }, done)));
    });
    for (const raw of ["事件甲", "事件乙"]) {
        await page.fill("#secops-corr-input", raw);
        await click("secops-corr-send");
        await ready("secops-corr-send");
    }
    assert.deepEqual(ids, ["", "corr-test"]);
    assert.match(await text("secops-corr-messages"), /同一来源/);
    await page.route("**/corr-test/report", r => r.fulfill({ json: { conclusion: "继续观察" } }));
    await click("secops-corr-report-btn");
    await page.getByText("继续观察", { exact: true }).waitFor();
    assert.ok(await page.isDisabled("#secops-corr-send"));
    await click("secops-corr-new");
    assert.ok(await page.isEnabled("#secops-corr-send"));
    assert.ok(await page.isHidden("#secops-corr-report"));
});

test("邮件报告中途断开，缺少终止事件提示失败", async () => {
    await tab("secops");
    await click("secops-mode-email");
    await page.route("**/email/triage", r => r.fulfill(reply(
        'event: report\r\ndata: {"result":{"classification":"suspicious"}}\r\n\r\n')));
    await page.fill("#email-raw", "样本邮件");
    await click("email-start");
    await ready("email-start");
    assert.match(await text("email-status"), /中断|失败/);
});

test("聊天首字前报错，保留错误提示", async () => {
    await tab("chat");
    await stub("chat/stream", failure);
    await page.fill("#chat-input", "查询手册");
    await click("chat-send");
    await ready("chat-send");
    assert.match(await text("chat-messages"), /依赖服务暂不可用/);
});

test("知识库故障不能提示用户重新上传", async () => {
    await page.route("**/api/v1/documents", r => r.fulfill({
        status: 503, json: { code: "DEGRADED", message: "索引暂不可用" },
    }));
    await tab("documents");
    await page.locator("#docs-list").getByText(/不可用|失败|暂无文档/).waitFor();
    assert.match(await text("docs-list"), /不可用|失败/);
});

test("凭回执查后台运行，区分待核查和未知编号", async () => {
    const id = "21a77b8b-2b17-4979-afe9-710a977ef141";
    await page.route("**/api/v1/runs/*", r => r.fulfill({ json: r.request().url().endsWith(id)
        ? { code: "SUCCESS", data: { run: { status: "WAITING_HITL", duration_ms: 182,
            tool_calls: 1, total_tokens: 123 }, experts: ["network"], delivery_count: 32, queue_ms: 0 } }
        : { code: "NOT_FOUND", data: null } }));
    await click("run-lookup-toggle");
    await page.fill("#run-id", id);
    await click("run-submit");
    await page.locator("#run-result").getByText(/待.*核查/).first().waitFor();
    assert.match(await text("run-result"), /32/);
    assert.match(await text("run-result"), /network/);
    assert.match(await text("run-result"), /0 ms/);
    await page.fill("#run-id", id.replace("2", "3"));
    await click("run-submit");
    await page.locator("#run-result").getByText(/未找到/).waitFor();
    assert.doesNotMatch(await text("run-result"), /network/);
});

test("逐字节分片含中文、BOM、注释、CRLF 和多行数据", async () => {
    const items = await page.evaluate(async () => {
        const input = '\ufeff: ping\r\nevent: report\r\ndata: {"msg":\r\ndata: "中文"}\r\n\r\nevent: complete\rdata: {}\r\r';
        const body = new ReadableStream({
            start(controller) {
                for (const b of new TextEncoder().encode(input)) controller.enqueue(Uint8Array.of(b));
                controller.close();
            },
        });
        const received = [];
        await consumeSSE(new Response(body), ev => received.push(ev));
        return received;
    });
    assert.deepEqual(items, [{ msg: "中文", type: "report" }, { type: "complete" }]);
});

test("审批缺少本轮报告，即使有终止事件也不能复用上一份结果", async () => {
    let count = 0;
    await page.route("**/aiops/diagnose", r => r.fulfill(reply(++count === 1
        ? stream(report, plan, waiting) : stream(event("complete", { outcome: "simulated" })))));
    await page.fill("#aiops-query", "审批演练");
    await click("aiops-start");
    await page.locator(".btn-approve").click();
    await ready("aiops-start");
    assert.match(await text("aiops-status"), /未确认/);
    assert.match(await text("aiops-report"), /订单延迟/);
    assert.equal(await page.locator(".hitl-actions button:enabled").count(), 0);
});

test("切换诊断前确认聊天草稿，取消时保留原文", async () => {
    await tab("chat");
    await page.fill("#chat-input", "另一事件草稿");
    await tab("aiops");
    await stub("aiops/diagnose", report, done);
    await page.fill("#aiops-query", "诊断");
    await click("aiops-start");
    const follow = page.getByText("在聊天中追问", { exact: true });
    page.once("dialog", d => d.dismiss());
    await follow.click();
    assert.equal(await page.inputValue("#chat-input"), "另一事件草稿");
    page.once("dialog", d => d.accept());
    await follow.click();
    assert.equal(await page.inputValue("#chat-input"), "");
    assert.ok(await page.isVisible("#chat-input"));
});

test("关联收录后断流仍可出报告，切换会话不带入草稿", async () => {
    await tab("secops");
    await click("secops-mode-corr");
    await stub("secops/correlation", { type: "corr_alert_added", cid: "corr-x", alert_index: 0 });
    await page.fill("#secops-corr-input", "首条告警");
    await click("secops-corr-send");
    await ready("secops-corr-send");
    assert.ok(await page.isEnabled("#secops-corr-report-btn"));
    assert.match(await text("secops-corr-status"), /已保存.*无需重发/);
    await page.fill("#secops-corr-input", "补充证据");
    page.once("dialog", d => d.dismiss());
    await click("secops-corr-new");
    assert.equal(await page.inputValue("#secops-corr-input"), "补充证据");
    page.once("dialog", d => d.accept());
    await click("secops-corr-new");
    assert.equal(await page.inputValue("#secops-corr-input"), "");
    assert.ok(await page.isDisabled("#secops-corr-report-btn"));
});

test("聊天追问使用本次诊断编号，首个问题正常返回", async () => {
    const ids = [];
    for (const path of ["aiops/diagnose", "chat/stream"]) {
        await page.route("**/" + path, r => {
            ids.push(r.request().postDataJSON().session_id);
            return r.fulfill(reply(path.startsWith("chat")
                ? stream({ type: "token", content: "这是本次追问" }, event("end"))
                : stream(report, done)));
        });
    }
    assert.equal(await page.inputValue("#aiops-query"), "");
    await page.fill("#aiops-query", "合成诊断");
    await click("aiops-start");
    await page.getByText("在聊天中追问", { exact: true }).click();
    await page.fill("#chat-input", "影响范围是什么");
    await click("chat-send");
    await ready("chat-send");
    assert.match(await text("chat-messages"), /这是本次追问/);
    assert.ok(ids[0] && ids[0] === ids[1]);
});

test("切换到历史会话不沿用刚完成的报告、置信度和登记按钮", async () => {
    await tab("secops");
    await stub("secops/triage", event("start", { session_id: "new" }),
        event("report", { report: "新报告", confidence: 0.83, verdict: "suspicious" }), done);
    await page.fill("#secops-query", "新事件");
    await click("secops-start");
    await ready("secops-start");
    assert.ok(await page.isVisible("#secops-disposition"));
    await page.route("**/secops/dialogue?*", r => r.fulfill({ json: {
        items: [{ session_id: "dlg-old", alert_text: "旧事件", turns: 1 }],
    } }));
    await page.route("**/secops/dialogue/dlg-old", r => r.fulfill({ json: {
        report: "先前报告", confidence: 0.49, verdict: "suspicious",
        severity: "CRITICAL", response_mode: "human_approval",
    } }));
    await click("secops-history-refresh");
    await page.locator(".history-item").click();
    await page.locator("#secops-report").getByText("先前报告").waitFor();
    assert.doesNotMatch(await text("secops-report"), /新报告/);
    assert.match(await text("secops-confidence"), /49%/);
    assert.match(await text("secops-mode"), /CRITICAL.*需人工审批/);
    assert.ok(await page.isHidden("#secops-disposition"));
});

test("关联报告格式错误时隐藏处置入口，修正后可重试", async () => {
    await tab("secops");
    await click("secops-mode-corr");
    await stub("secops/correlation", { type: "corr_assistant", cid: "corr-bad", answer: { summary: "已收录" } }, done);
    const indices = ["0", [1], [0]];
    await page.route("**/corr-bad/report", r => r.fulfill({ json: {
        conclusion: "检查来源", correlations: [{ alerts_involved: indices.shift(), link: "同一来源" }],
    } }));
    await page.fill("#secops-corr-input", "演练告警");
    await click("secops-corr-send");
    for (let i = 0; i < 2; i++) {
        await click("secops-corr-report-btn");
        await ready("secops-corr-report-btn");
        assert.ok(await page.isHidden("#secops-corr-report-actions"));
        assert.match(await text("secops-corr-status"), /可重试/);
    }
    await click("secops-corr-report-btn");
    await page.locator("#secops-corr-report-actions").waitFor();
    assert.match(await text("secops-corr-report"), /同一来源/);
});

test("关联报告首次失败可以原会话重试", async () => {
    await tab("secops");
    await click("secops-mode-corr");
    await stub("secops/correlation", { type: "corr_assistant", cid: "corr-1", answer: { summary: "合成结果" } }, done);
    let count = 0;
    await page.route("**/corr-1/report", r => r.fulfill({ json:
        ++count === 1 ? { llm_failed: true } : { conclusion: "第二次成功" } }));
    await page.fill("#secops-corr-input", "演练事件");
    await click("secops-corr-send");
    await click("secops-corr-report-btn");
    await ready("secops-corr-report-btn");
    assert.match(await text("secops-corr-status"), /重试/);
    await click("secops-corr-report-btn");
    await page.getByText("第二次成功", { exact: true }).waitFor();
    assert.equal(count, 2);
});

for (const hasReport of [true, false]) {
    test("邮件命名事件" + (hasReport ? "展示判定" : "无报告不得显示成功"), async () => {
        await tab("secops");
        await click("secops-mode-email");
        const body = (hasReport
            ? 'event: report\ndata: {"result":{"classification":"suspicious","confidence":0.62}}\n\n' : "")
            + "event: complete\ndata: {}\n\n";
        await page.route("**/email/triage", r => r.fulfill(reply(body)));
        await page.fill("#email-raw", "样本邮件");
        await click("email-start");
        await ready("email-start");
        assert.match(await text("email-status"), hasReport ? /完成/ : /失败/);
        if (hasReport) assert.match(await text("email-confidence"), /62%/);
    });
}

test("回执区分已出报告、工具失败及持久化离线，错误时不保留上次数值", async () => {
    let count = 0;
    await page.route("**/api/v1/runs/*", r => r.fulfill({ json: ++count === 1
        ? { code: "SUCCESS", data: { run: { status: "SUCCESS", duration_ms: 832 },
            tool_executions: [{ status: "failed" }] } } : { code: "DEGRADED" } }));
    await click("run-lookup-toggle");
    await page.fill("#run-id", "21a77b8b-2b17-4979-afe9-710a977ef141");
    await click("run-submit");
    await ready("run-submit");
    assert.match(await text("run-result"), /已生成报告/);
    assert.match(await text("run-result"), /工具调用失败/);
    await click("run-submit");
    await ready("run-submit");
    assert.match(await text("run-result"), /暂不可用/);
    assert.doesNotMatch(await text("run-result"), /832/);
});

test("知识库离线时仍可回答，但要提示核对依据", async () => {
    await tab("chat");
    await stub("chat/stream", { type: "progress", stage: "retrieve_degraded", label: "知识库检索降级" },
        { type: "token", content: "仅供参考" }, event("end"));
    await page.fill("#chat-input", "查看操作手册");
    await click("chat-send");
    await ready("chat-send");
    assert.match(await text("chat-messages"), /部分检索服务不可用/);
    assert.doesNotMatch(await text("chat-messages"), /检索流程完成/);
});

test("用户停止正在等待的诊断，恢复入口且不显示成功", { timeout: 10000 }, async () => {
    const { promise: received, resolve } = Promise.withResolvers();
    await page.route("**/aiops/diagnose", resolve);
    await page.fill("#aiops-query", "中止演练");
    await click("aiops-start");
    const pending = await received;
    await click("aiops-stop");
    await ready("aiops-start");
    assert.match(await text("aiops-status"), /已停止/);
    await pending.abort();
});

test("窄屏可见六个工作区，不需要整页左右滚动", async () => {
    await page.setViewportSize({ width: 360, height: 800 });
    for (const name of ["aiops", "single", "corr", "email", "chat", "documents"]) {
        if (["single", "corr", "email"].includes(name)) {
            await tab("secops");
            await click("secops-mode-" + name);
        } else {
            await tab(name);
        }
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 360, name);
    }
});

const evidenceReport = event("report", { ...report.data, analysis: {
    status: "conflicted",
    hypotheses: [
        { title: "连接中断", support: ["E1"], against: ["E2"], status: "contested", next_check: "核对端口" },
        { title: "队列积压", support: [], against: [], status: "unverified" },
    ],
    evidence: [
        { id: "E1", skill: "network", step: 1, tool: "check_port", target: "a",
            status: "ok", signal: "abnormal", summary: "连接被拒绝" },
        { id: "E2", skill: "network", step: 2, tool: "check_port", target: "a",
            status: "ok", signal: "healthy", summary: "连接已建立" },
    ],
    conflicts: [{ ids: ["E1", "E2"], resolved: false }],
    follow_up: { status: "performed", skill: "network" },
} });

test("诊断按后端顺序列出假设，支持键盘跳到本轮反证和冲突观测", async () => {
    await stub("aiops/diagnose", evidenceReport, event("complete", { outcome: "partial" }));
    await page.fill("#aiops-query", "合成诊断");
    await click("aiops-start");
    await ready("aiops-start");
    const panel = page.locator(".diagnosis-analysis");
    assert.match(await panel.innerText(), /存在冲突/);
    assert.equal(await panel.locator(".observation:visible").count(), 0);
    await panel.locator("summary").click();
    assert.match(await panel.innerText(), /已补查 · network/);
    assert.match(await panel.innerText(), /核对端口/);
    assert.deepEqual(await panel.locator("h3").allTextContents(), ["1. 连接中断 · 有争议", "2. 队列积压 · 待验证"]);
    await panel.getByRole("button", { name: "查看反证 E2" }).press("Enter");
    assert.match(await panel.locator(".observation:focus").innerText(), /连接已建立/);
    await panel.getByRole("button", { name: "查看未解决冲突 E1" }).click();
    assert.match(await panel.locator(".observation:focus").innerText(), /连接被拒绝/);
});

test("空证据报告标记为证据不足，不生成可点击的假设引用", async () => {
    await stub("aiops/diagnose", event("report", { ...report.data, analysis: {
        status: "insufficient", evidence: [], hypotheses: [], conflicts: [],
        follow_up: { status: "not_needed" },
    } }), done);
    await page.fill("#aiops-query", "观测未返回");
    await click("aiops-start");
    await ready("aiops-start");
    const panel = page.locator(".diagnosis-analysis");
    assert.match(await panel.innerText(), /证据不足/);
    await panel.locator("summary").click();
    assert.match(await panel.innerText(), /补充现场观测/);
    assert.equal(await panel.locator("button").count(), 0);
});

test("窄屏下转义不可信证据，换行长文本，下一次诊断失败时清除旧证据", async () => {
    await page.setViewportSize({ width: 360, height: 800 });
    const unsafe = '<img src=x onerror="throw Error(1)">';
    const first = event("report", { ...report.data, analysis: {
        status: "insufficient",
        hypotheses: [{ title: unsafe, support: ["unknown", "E3"] }],
        evidence: [{ id: "E3", summary: unsafe, target: "a".repeat(300), status: "failed" }],
        follow_up: { status: "failed" },
    } });
    const replies = [stream(first, failure), stream(failure)];
    await page.route("**/aiops/diagnose", route => route.fulfill(reply(replies.shift())));
    await page.fill("#aiops-query", "合成诊断");
    await click("aiops-start");
    await ready("aiops-start");
    const panel = page.locator(".diagnosis-analysis");
    await panel.locator("summary").click();
    assert.match(await panel.innerText(), /补查失败/);
    assert.match(await panel.innerText(), /引用未匹配/);
    assert.ok((await panel.innerText()).includes(unsafe));
    assert.equal(await panel.locator("img").count(), 0);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 360);
    await click("aiops-start");
    await ready("aiops-start");
    assert.equal(await panel.count(), 0);
    assert.match(await text("aiops-status"), /失败/);
});

test("审批结果不丢失原证据，下一轮无分析字段时兼容旧报告", async () => {
    const replies = [stream(evidenceReport, plan, waiting),
        stream(report, event("complete", { outcome: "declined" })), stream(report, done)];
    await page.route("**/aiops/diagnose", route => route.fulfill(reply(replies.shift())));
    await page.fill("#aiops-query", "合成诊断");
    await click("aiops-start");
    await page.locator(".diagnosis-analysis summary").click();
    await page.locator(".btn-deny").click();
    await ready("aiops-start");
    assert.match(await text("aiops-status"), /已拒绝/);
    assert.equal(await page.locator(".observation:visible").count(), 2);
    await click("aiops-start");
    await ready("aiops-start");
    assert.equal(await page.locator(".diagnosis-analysis").count(), 0);
    assert.match(await text("aiops-report"), /订单延迟/);
});
