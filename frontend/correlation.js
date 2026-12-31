// ============================================================
// 关联研判 (Correlation Chat) — 聊天式累积告警 → 关联报告
// 事件: corr_alert_added / corr_tool_call / corr_assistant / corr_report / corr_error
// ============================================================
let corrCid = null;            // 当前关联会话 id
let corrTurns = 0;             // 已确认收录的告警数，回答断流后也能生成报告
let corrReportMd = "";         // 最近报告的 markdown 源 (导出/复制用)

// 只切换外层容器。已显示的报告和进行中的输出都留在各自的工作区。
function switchSecopsMode(mode) {
    for (const name of ["single", "corr", "email"]) {
        const active = name === mode;
        const chip = document.getElementById("secops-mode-" + name);
        chip.classList.toggle("on", active);
        chip.setAttribute("aria-pressed", String(active));
        document.getElementById("secops-" + name + "-wrap").classList.toggle("hidden", !active);
    }
}
document.getElementById("secops-mode-single").addEventListener("click", () => switchSecopsMode("single"));
document.getElementById("secops-mode-corr").addEventListener("click", () => switchSecopsMode("corr"));
document.getElementById("secops-mode-email").addEventListener("click", () => switchSecopsMode("email"));

// --- 聊天流渲染 ---
function corrAppend(html, cls = "msg msg-ai") {
    const msgs = document.getElementById("secops-corr-messages");
    if (!msgs) return;
    const ph = msgs.querySelector(".placeholder");
    if (ph) ph.remove();
    const div = document.createElement("div");
    div.className = cls;
    div.innerHTML = `<div class="msg-content">${html}</div>`;
    msgs.appendChild(div);
    msgs.scrollTop = msgs.scrollHeight;
    return div;
}

function corrToolCard(name, args, result) {
    return `<details class="corr-tool"><summary><span class="f-tag tag-scout">工具</span> ${escapeHtml(name)} <span class="t-dim">${escapeHtml(String(args).slice(0, 90))}</span></summary><pre class="corr-tool-result">${escapeHtml(String(result || "(无)"))}</pre></details>`;
}

// --- 发送一轮 (SSE 流式消费) ---
async function sendCorrMsg() {
    const input = document.getElementById("secops-corr-input");
    const text = input.value.trim();
    if (!text || document.getElementById("secops-corr-send").disabled) return;
    input.value = "";
    corrAppend(escapeHtml(text).replace(/\n/g, "<br>"), "msg msg-user");

    const statusEl = document.getElementById("secops-corr-status");
    statusEl.textContent = "关联分析中…";
    setCorrBusy(true);
    const t0 = performance.now();
    let answered = false, degraded = false, recorded = false;

    try {
        const resp = await fetch(`${API}/secops/correlation`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ cid: corrCid || "", message: text }),
        });
        await consumeSSE(resp, ev => {
            // 线上协议把 cid 与 answer 放在顶层，兼容早期嵌套事件。
            const t = ev.type, d = ev.data || ev;
            if (d.cid) corrCid = d.cid; // 任意事件带 cid 即兜底持有
            if (t === "corr_alert_added") {
                if (!corrCid || !Number.isInteger(d.alert_index) || d.alert_index < 0) {
                    throw new Error("收录确认不完整，请核对会话");
                }
                recorded = true;
                corrTurns = Math.max(corrTurns, d.alert_index + 1);
                corrAppend(`<span class="f-tag tag-triage">收录</span> 第 ${d.alert_index + 1} 条告警已入会话 <span class="t-dim">${escapeHtml(String(d.raw || "").slice(0, 120))}</span>`, "msg msg-sys");
            } else if (t === "corr_tool_call") {
                corrAppend(corrToolCard(d.name, JSON.stringify(d.args || {}), d.result), "msg msg-tool");
            } else if (t === "corr_assistant") {
                answered = true;
                const a = d.answer || d; // 模块层嵌套 {answer}, API 层平铺 — 两边都兼容
                degraded = Boolean(a.llm_failed);
                const pts = (a.correlation_points || []).map((p) => `<li>${escapeHtml(p)}</li>`).join("");
                const hints = (a.next_hints || []).map((h) => `<li>${escapeHtml(h)}</li>`).join("");
                corrAppend(
                    `${escapeHtml(a.summary || "")}` +
                    (pts ? `<div class="corr-pts"><span class="t-dim">本轮关联点:</span><ul>${pts}</ul></div>` : "") +
                    (hints ? `<div class="corr-pts"><span class="t-dim">建议下一步:</span><ul>${hints}</ul></div>` : ""),
                );
                const cost = document.getElementById("secops-corr-cost");
                cost.classList.remove("hidden");
                cost.textContent = "本轮耗时 " + ((performance.now() - t0) / 1000).toFixed(1) + " 秒";
            }
        });
        if (!answered || !corrCid) throw new Error("未收到关联结果，请核对后重试");
        if (!recorded) corrTurns++; // 兼容只返回研判答案的旧接口
        statusEl.textContent = degraded ? "告警已保存，研判暂不可用" : "可继续补充告警，或生成关联报告";
    } catch (e) {
        if (e.code === "session_not_found") {
            corrCid = null;
            corrTurns = 0;
            statusEl.textContent = "会话已删除，后续输入将创建新会话";
            corrAppend(escapeHtml(statusEl.textContent), "msg msg-sys");
        } else if (recorded) {
            statusEl.textContent = "告警已保存，研判未完成。无需重发，可生成报告";
            corrAppend(escapeHtml(statusEl.textContent), "msg msg-sys");
        } else {
            corrAppend("本轮未完成，" + escapeHtml(e.message), "msg msg-sys");
            statusEl.textContent = "研判未完成";
        }
    } finally {
        setCorrBusy(false);
    }
}

function setCorrBusy(busy) {
    const locked = busy || Boolean(corrReportMd);
    document.getElementById("secops-corr-send").disabled = locked;
    document.getElementById("secops-corr-input").disabled = locked;
    document.getElementById("secops-corr-report-btn").disabled = locked || !corrTurns;
    document.getElementById("secops-corr-new").disabled = busy || !corrCid;
}

document.getElementById("secops-corr-new").addEventListener("click", () => {
    const input = document.getElementById("secops-corr-input");
    if (input.value.trim() && !confirm("新会话会清空尚未发送的告警，继续吗？")) return;
    input.value = "";
    corrCid = null;
    corrReportMd = "";
    corrTurns = 0;
    for (const id of ["report", "report-actions", "cost"]) {
        document.getElementById("secops-corr-" + id).classList.add("hidden");
    }
    setText("secops-corr-messages", "");
    resetDisposition("secops-corr-disp-result");
    setText("secops-corr-status", "新会话，等待第一条告警");
    setCorrBusy(false);
    input.focus();
});

// --- 生成关联报告 ---
async function generateCorrReport() {
    if (!corrCid || !corrTurns) return;
    const statusEl = document.getElementById("secops-corr-status");
    setCorrBusy(true);
    statusEl.textContent = "汇总攻击链生成关联报告…";
    corrAppend("<span class=\"f-tag tag-analyst\">报告</span> 正在汇总会话内全部告警与调查发现…", "msg msg-sys");
    try {
        const resp = await fetch(`${API}/secops/correlation/${encodeURIComponent(corrCid)}/report`, {
            method: "POST",
            headers: { "Accept": "application/json" },
        });
        const data = await resp.json();
        if (!resp.ok || data.error || data.llm_failed) {
            throw new Error(data.message || data.detail || "报告未生成，可在本会话重试");
        }
        renderCorrReport(data.report || data);
        statusEl.textContent = "本会话已结案，新增告警请开新会话";
        corrAppend("<span class=\"f-tag tag-analyst\">报告</span> 关联报告已生成, 见下方报告区", "msg msg-sys");
    } catch (e) {
        corrAppend(`生成失败: ${escapeHtml(e.message)}`, "msg msg-sys");
        statusEl.textContent = "报告未生成，可重试";
    } finally {
        setCorrBusy(false);
    }
}

// --- 报告渲染 (attack_chain 时间线 + correlations 卡片) ---
function renderCorrReport(r) {
    const el = document.getElementById("secops-corr-report");
    const actions = document.getElementById("secops-corr-report-actions");
    // 兼容旧服务。报告引用无效时不显示结案和处置入口。
    for (const c of r.correlations ?? []) {
        const ids = c?.alerts_involved;
        if (!Array.isArray(ids) || !ids.length || typeof c.link !== "string" ||
            ids.some(n => !Number.isInteger(n) || n < 0 || n >= corrTurns)) {
            throw new Error("报告引用的告警无效，请重新生成");
        }
    }
    const chain = (r.attack_chain || []).map((s, i) => `<li><span class="chain-step">${i + 1}</span> ${escapeHtml(s)}</li>`).join("");
    const corrs = (r.correlations || []).map((c) => `<div class="corr-card"><div class="corr-card-title">告警 ${((c.alerts_involved || []).map((n) => n + 1).join(" ↔ "))} — ${escapeHtml(c.link || "")}</div></div>`).join("");
    const evs = (r.key_evidence || []).map((e) => `<li>${escapeHtml(e)}</li>`).join("");
    const acts = (r.response_actions || []).map((a) => `<li>${escapeHtml(a)}</li>`).join("");
    const mitre = (r.mitre || []).map((m) => `<span class="mitre-chip">${escapeHtml(m)}</span>`).join(" ");
    el.innerHTML = `
        <h3>关联研判报告 <span class="verdict-badge">${escapeHtml(VERDICT_LABEL[r.verdict]?.text || r.verdict || "?")}</span> <span class="t-dim">${escapeHtml(r.severity || "")} · 置信度 ${typeof r.confidence === "number" ? (r.confidence * 100).toFixed(0) + "%" : "—"}</span></h3>
        ${chain ? `<div class="corr-section"><h4>攻击链</h4><ol class="chain-list">${chain}</ol></div>` : ""}
        ${corrs ? `<div class="corr-section"><h4>告警关联</h4>${corrs}</div>` : ""}
        ${mitre ? `<div class="corr-section"><h4>MITRE ATT&CK</h4>${mitre}</div>` : ""}
        ${evs ? `<div class="corr-section"><h4>关键证据</h4><ul>${evs}</ul></div>` : ""}
        ${acts ? `<div class="corr-section"><h4>处置建议</h4><ul>${acts}</ul></div>` : ""}
        ${r.conclusion ? `<div class="corr-section"><h4>结论</h4><p>${escapeHtml(r.conclusion)}</p></div>` : ""}
    `;
    // markdown 源 (复制/导出)
    corrReportMd = [
        `# 关联研判报告 (${corrCid})`, "",
        `- 判定: ${r.verdict} · ${r.severity} · 置信度 ${r.confidence}`, "",
        r.attack_chain?.length ? `## 攻击链\n${r.attack_chain.map((s, i) => `${i + 1}. ${s}`).join("\n")}\n` : "",
        r.correlations?.length ? `## 告警关联\n${r.correlations.map((c) => `- 告警 ${(c.alerts_involved || []).map((n) => n + 1).join("↔")}: ${c.link}`).join("\n")}\n` : "",
        r.mitre?.length ? `## MITRE\n${r.mitre.join(", ")}\n` : "",
        r.key_evidence?.length ? `## 关键证据\n${r.key_evidence.map((e) => `- ${e}`).join("\n")}\n` : "",
        r.response_actions?.length ? `## 处置建议\n${r.response_actions.map((a) => `- ${a}`).join("\n")}\n` : "",
        r.conclusion ? `## 结论\n${r.conclusion}\n` : "",
    ].join("\n");
    el.classList.remove("hidden");
    actions.classList.remove("hidden");
}

// --- 复制 / 导出 .md ---
document.getElementById("secops-corr-copy").addEventListener("click", async () => {
    if (!corrReportMd) return;
    try {
        await navigator.clipboard.writeText(corrReportMd);
        document.getElementById("secops-corr-disp-result").textContent = "已复制到剪贴板";
        setTimeout(() => (document.getElementById("secops-corr-disp-result").textContent = ""), 2500);
    } catch { /* 剪贴板不可用时静默 */ }
});
document.getElementById("secops-corr-export").addEventListener("click", () => {
    if (!corrReportMd) return;
    const blob = new Blob([corrReportMd], { type: "text/markdown;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `secops-correlation-${corrCid || "report"}.md`;
    a.click();
    URL.revokeObjectURL(a.href);
});

// --- 发送按钮/回车 ---
document.getElementById("secops-corr-send").addEventListener("click", sendCorrMsg);
document.getElementById("secops-corr-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) sendCorrMsg();
});
document.getElementById("secops-corr-report-btn").addEventListener("click", generateCorrReport);

// ============================================================
// 处置登记 (单条研判 + 关联报告共用)
// ============================================================
// 处置动作 → 后端枚举 (resolved/false_positive/deferred)
const DISP_ACTION_MAP = { "已处置": "resolved", "误报": "false_positive", "搁置": "deferred" };
const registrations = new WeakMap();

function resetDisposition(resultId) {
    const el = document.getElementById(resultId);
    registrations.delete(el);
    el.textContent = "";
    el.parentElement.querySelectorAll(".disp-btn").forEach(btn => btn.disabled = false);
}

async function submitDisposition(action, resultEl, target) {
    const currentId = () => target === "corr" ? corrCid : lastSecopsSessionId;
    const sid = currentId();
    if (!sid) return;
    // 超时或部分成功时，重复点击同一动作沿用原编号。切换结论才是新的登记。
    const previous = registrations.get(resultEl);
    if (previous?.busy) return;
    const id = previous?.sid === sid && previous.action === action ? previous.id : newSessionId("disp");
    const registration = { sid, action, id, busy: true };
    registrations.set(resultEl, registration);
    const buttons = resultEl.parentElement.querySelectorAll(".disp-btn");
    buttons.forEach(btn => btn.disabled = true);
    resultEl.textContent = "登记中…";
    try {
        const body = { action: DISP_ACTION_MAP[action] || action, note: "", request_id: id };
        const url = target === "corr"
            ? `${API}/secops/correlation/${encodeURIComponent(sid)}/disposition`
            : `${API}/secops/${encodeURIComponent(sid)}/disposition`;
        const resp = await fetch(url, {
            method: "POST",
            signal: AbortSignal.timeout(15000),
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
        if (!data.recorded || data.session_id !== sid || (data.request_id && data.request_id !== id)
            || (data.disposition && data.disposition.action !== body.action)) {
            throw new Error("未收到对应操作的登记确认，请重试原操作");
        }
        if (sid === currentId()) resultEl.textContent = `已登记: ${action}`;
    } catch (e) {
        if (sid === currentId()) {
            resultEl.textContent = ["TimeoutError", "TypeError"].includes(e.name)
                ? "登记结果未确认，请重试原操作" : e.message;
        }
    } finally {
        if (registrations.get(resultEl) === registration) {
            registration.busy = false;
            buttons.forEach(btn => btn.disabled = false);
        }
    }
}

// 单条研判报告区三按钮
document.querySelectorAll("#secops-disposition .disp-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
        submitDisposition(btn.dataset.action, document.getElementById("secops-disp-result"), "single");
    });
});
// 关联报告区三按钮
document.querySelectorAll(".corr-disp").forEach((btn) => {
    btn.addEventListener("click", () => {
        submitDisposition(btn.dataset.action, document.getElementById("secops-corr-disp-result"), "corr");
    });
});

// ============================================================
// 历史研判记录管理 (防堆积): 统计弹层 + 策略化清理 + 单条删除
// ============================================================
function fmtKB(bytes) {
    if (!bytes) return "0 B";
    return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + " MB" : (bytes / 1024).toFixed(0) + " KB";
}

async function loadHistoryStats() {
    const el = document.getElementById("secops-hm-stats");
    try {
        const resp = await fetch(`${API}/secops/history/stats`);
        const s = await resp.json();
        const rows = [
            ["研判历史 (jsonl)", s.history],
            ["研判对话会话", s.dialogue],
            ["关联研判会话", s.correlation],
        ].map(([name, st]) => {
            const oldest = st.oldest_ts ? new Date(st.oldest_ts * 1000).toLocaleDateString("zh-CN") : "—";
            return `<div class="hm-stat-row"><span>${name}</span><span>${st.count} 条 · ${fmtKB(st.size_bytes)} · 最早 ${oldest}</span></div>`;
        }).join("");
        el.innerHTML = rows;
    } catch (e) {
        el.innerHTML = `统计加载失败: ${escapeHtml(e.message)}`;
    }
}

document.getElementById("secops-history-mgmt").addEventListener("click", () => {
    document.getElementById("secops-history-mgmt-modal").classList.remove("hidden");
    loadHistoryStats();
});
document.getElementById("secops-hm-close").addEventListener("click", () => {
    document.getElementById("secops-history-mgmt-modal").classList.add("hidden");
    loadSecopsHistory(); // 关闭时刷新列表 (可能有删除)
});

document.getElementById("secops-hm-run").addEventListener("click", async () => {
    const targets = [];
    if (document.getElementById("secops-hm-t-dialogue").checked) targets.push("dialogue");
    if (document.getElementById("secops-hm-t-correlation").checked) targets.push("correlation");
    if (document.getElementById("secops-hm-t-history").checked) targets.push("history");
    const resultEl = document.getElementById("secops-hm-result");
    if (!targets.length) { resultEl.textContent = "请至少选择一个类别"; return; }
    const keepDays = parseInt(document.getElementById("secops-hm-keep-days").value) || 0;
    const keepLast = parseInt(document.getElementById("secops-hm-keep-last").value) || 0;
    if (!confirm(`确认清理? 将保留最近 ${keepDays || "∞"} 天且最近 ${keepLast || "∞"} 条 (勾选保护时已处置登记记录不删). 此操作不可恢复.`)) return;
    resultEl.textContent = "清理中…";
    try {
        const resp = await fetch(`${API}/secops/history/purge`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                targets,
                keep_days: keepDays,
                keep_last: keepLast,
                keep_disposition: document.getElementById("secops-hm-keep-disp").checked,
            }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
        const d = data.deleted || {};
        resultEl.textContent = `已清理 — 对话 ${d.dialogue || 0} · 关联 ${d.correlation || 0} · 历史 ${d.history || 0} 条`;
        loadHistoryStats();
    } catch (e) {
        resultEl.textContent = `清理失败: ${e.message}`;
    }
});

// 单条删除 (历史会话列表 hover 出现的 ×)
async function deleteHistorySession(sid) {
    if (!confirm(`删除会话 ${sid}? 不可恢复.`)) return;
    const isDlg = !sid.startsWith("corr-");
    const url = isDlg ? `${API}/secops/dialogue/${encodeURIComponent(sid)}` : `${API}/secops/correlation/${encodeURIComponent(sid)}`;
    try {
        const resp = await fetch(url, { method: "DELETE" });
        if (!resp.ok && resp.status !== 404) {
            const data = await resp.json().catch(() => ({}));
            throw new Error(data.detail || `HTTP ${resp.status}`);
        }
        historyRequest++;
        if (sid === currentDialogueId) {
            resetSecopsResult();
            setText("secops-status", "会话已删除");
        }
        loadSecopsHistory();
    } catch (e) {
        alert(`删除失败: ${e.message}`);
    }
}
