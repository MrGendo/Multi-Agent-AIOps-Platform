// ============================================================
// Multi-Agent AIOps Platform - Frontend Logic
// ============================================================

const API = "/api/v1";

// 局域网通过 HTTP 访问时可能没有 randomUUID，但仍支持 getRandomValues。
function newSessionId(prefix) {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    return prefix + "-" + Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

// ---------- 主题切换 (亮/暗) ----------
const THEME_KEY = "aiops_theme";
function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
    // 按钮状态同步: 亮色 = 按下 (当前显示月亮, 点击切回暗色)
    const btn = document.getElementById("theme-toggle");
    if (btn) btn.setAttribute("aria-pressed", String(theme === "light"));
}
(function initTheme() {
    const saved = localStorage.getItem(THEME_KEY) || "dark";
    applyTheme(saved);
    const btn = document.getElementById("theme-toggle");
    if (btn) btn.addEventListener("click", () => {
        applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
    });
})();

// ---------- Tab 切换 ----------
document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("tab-active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
        btn.classList.add("tab-active");
        const tab = btn.dataset.tab;
        document.getElementById(`tab-${tab}`).classList.remove("hidden");
        if (tab === "documents") loadDocs();
    });
});

// ---------- 健康检查 ----------
async function checkHealth() {
    try {
        const r = await fetch(`${API}/health/ready`);
        const data = await r.json();
        const health = r.ok ? data.data : data.data?.detail;
        const ready = health?.status === "ready";
        const mcpOk = health?.dependencies?.mcp?.status === "ok";
        const dot = document.getElementById("health-dot");
        const text = document.getElementById("health-text");
        if (ready && mcpOk) {
            dot.className = "w-3 h-3 rounded-full bg-green-400";
            text.textContent = `就绪 · MCP ${data.data.dependencies.mcp.tools_count} 工具`;
        } else if (ready) {
            dot.className = "w-3 h-3 rounded-full bg-yellow-400";
            text.textContent = "就绪 · MCP 未连";
        } else {
            dot.className = "w-3 h-3 rounded-full bg-red-500";
            text.textContent = health?.dependencies?.milvus?.status === "down" ? "知识库离线" : "服务未就绪";
        }
    } catch (e) {
        document.getElementById("health-dot").className = "w-3 h-3 rounded-full bg-red-500";
        document.getElementById("health-text").textContent = "服务不可达";
    }
}
checkHealth();
setInterval(checkHealth, 15000);

// ============================================================
// Skill 列表 (页面加载时拉一次, 点击卡片开抽屉看完整 Playbook)
// ============================================================
// 风险徽章配色已迁到 CSS 变量 (.risk-pill.low/medium/high), JS 只留文案
const RISK_BADGE = {
    low:    { label: "低风险" },
    medium: { label: "中风险" },
    high:   { label: "高风险" },
};

async function loadSkills() {
    const listEl = document.getElementById("skill-list");
    const countEl = document.getElementById("skill-count");
    try {
        const r = await fetch(`${API}/skills`);
        const data = await r.json();
        if (data?.code !== "SUCCESS") throw new Error(data?.message || "加载 Skill 失败");
        const skills = data?.data?.skills || [];
        countEl.textContent = `· ${skills.length} 个`;

        if (skills.length === 0) {
            listEl.innerHTML = '<span class="text-slate-400 italic col-span-full">暂无 Skill 注册</span>';
            return;
        }

        listEl.innerHTML = "";
        // 兜底专家置顶, 其余按注册序稳定排列 (registry 是字典序, generic_oncall 会沉到中间)
        const ordered = [...skills].sort((a, b) => {
            const ga = a.name === "generic_oncall" ? 1 : 0, gb = b.name === "generic_oncall" ? 1 : 0;
            return gb - ga;
        });
        ordered.forEach((s) => {
            const card = document.createElement("div");
            card.className = "skill-card";
            card.dataset.skillName = s.name;
            card.title = `${s.display_name || s.name} · 点击查看 Playbook`;
            card.tabIndex = 0;
            card.setAttribute("role", "button");
            card.setAttribute("aria-label", `查看 ${s.display_name || s.name} Playbook`);
            const badge = RISK_BADGE[s.risk_level] || { label: s.risk_level || "未知风险" };
            card.innerHTML = `
                <div class="sk-name truncate font-semibold">${escapeHtml(s.display_name)}</div>
                <div class="sk-id truncate">${escapeHtml(s.name)}</div>
                <div class="sk-meta">
                    <span class="risk-pill ${escapeHtml(s.risk_level || "low")}">${escapeHtml(badge.label)}</span>
                    <span class="sk-tools">${(s.allowed_tools || []).length} 工具</span>
                </div>
            `;
            card.addEventListener("click", () => openSkillDrawer(s, card));
            card.addEventListener("keydown", (e) => {
                if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    openSkillDrawer(s, card);
                }
            });
            listEl.appendChild(card);
        });
    } catch (e) {
        listEl.innerHTML = `<span class="text-red-500 col-span-full">加载失败: ${escapeHtml(e.message)}</span>`;
    }
}
loadSkills();

// ============================================================
// Skill 详情抽屉 (右侧滑入, 完整渲染 playbook Markdown)
// ============================================================
const drawerEl = document.getElementById("skill-drawer");
const drawerOverlayEl = document.getElementById("drawer-overlay");
const drawerCloseEl = document.getElementById("drawer-close");
const drawerBodyEl = document.getElementById("drawer-body");
let drawerReturnEl = null; // 关闭后焦点归还的触发卡片
let drawerReqSeq = 0;     // 递增序号: 丢弃切换/关闭后才回来的过期响应

function setDrawerOpen(open) {
    drawerEl.classList.toggle("open", open);
    drawerOverlayEl.classList.toggle("open", open);
}

function closeSkillDrawer() {
    if (!drawerEl.classList.contains("open")) return;
    setDrawerOpen(false);
    const el = drawerReturnEl;
    drawerReturnEl = null;
    drawerReqSeq += 1; // 使在途请求作废
    if (el && document.contains(el)) el.focus();
}

drawerCloseEl.addEventListener("click", closeSkillDrawer);
drawerOverlayEl.addEventListener("click", closeSkillDrawer);
document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeSkillDrawer();
});

async function openSkillDrawer(skill, fromEl) {
    drawerReturnEl = fromEl || null;
    // 头部与元信息来自列表数据, 先就位; playbook 再异步加载
    document.getElementById("drawer-title").textContent = skill.display_name || skill.name;
    document.getElementById("drawer-sub").textContent = skill.name;
    const badge = RISK_BADGE[skill.risk_level] || { label: skill.risk_level || "未知风险" };
    const riskEl = document.getElementById("drawer-risk");
    riskEl.textContent = badge.label;
    riskEl.className = `risk-pill ${escapeHtml(skill.risk_level || "low")}`;

    const chipsEl = document.getElementById("drawer-triggers");
    chipsEl.innerHTML = "";
    (skill.triggers || []).forEach((t) => {
        const chip = document.createElement("span");
        chip.className = "chip";
        chip.textContent = t;
        chipsEl.appendChild(chip);
    });

    const toolsEl = document.getElementById("drawer-tools");
    toolsEl.innerHTML = "";
    (skill.allowed_tools || []).forEach((t) => {
        const item = document.createElement("span");
        item.className = "tool-item";
        item.textContent = t;
        toolsEl.appendChild(item);
    });

    setDrawerOpen(true);
    drawerCloseEl.focus();
    loadPlaybook(skill.name);
}

async function loadPlaybook(name) {
    const seq = drawerReqSeq;
    drawerBodyEl.innerHTML = '<div class="drawer-skel"><div class="skel-bar"></div><div class="skel-bar"></div></div>';
    try {
        const r = await fetch(`${API}/skills/${encodeURIComponent(name)}`);
        const data = await r.json();
        if (data?.code !== "SUCCESS") throw new Error(data?.message || "加载失败");
        if (seq !== drawerReqSeq) return; // 已切换/关闭, 丢弃
        drawerBodyEl.innerHTML = renderMarkdown(data?.data?.playbook || "");
    } catch (e) {
        if (seq !== drawerReqSeq) return;
        drawerBodyEl.innerHTML = `
            <div class="drawer-error">
                <span>Playbook 加载失败: ${escapeHtml(e.message)}</span>
                <button type="button" class="btn-ghost drawer-retry">重试</button>
            </div>`;
        drawerBodyEl.querySelector(".drawer-retry").addEventListener("click", () => loadPlaybook(name));
    }
}

function highlightSkill(skillName, reason, append = false) {
    if (!append) {
        // 清除旧的高亮
        document.querySelectorAll(".skill-card.skill-active").forEach((el) => el.classList.remove("skill-active"));
    }

    const card = document.querySelector(`.skill-card[data-skill-name="${CSS.escape(skillName || "")}"]`);
    const banner = document.getElementById("skill-selected-banner");
    const nameEl = document.getElementById("skill-selected-name");
    const reasonEl = document.getElementById("skill-reason");

    if (card) {
        card.classList.add("skill-active");
        card.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
        const displayName = card.querySelector(".font-semibold")?.textContent || skillName;
        if (append && nameEl.textContent && nameEl.textContent !== "(未知)") {
            if (!nameEl.textContent.includes(displayName)) {
                nameEl.textContent += " + " + displayName;
            }
        } else {
            nameEl.textContent = displayName;
        }
    } else if (!append) {
        nameEl.textContent = skillName || "(未知)";
    }
    banner.classList.remove("hidden");

    reasonEl.textContent = "";
    reasonEl.classList.add("hidden");
}

function clearSkillHighlight() {
    document.querySelectorAll(".skill-card.skill-active").forEach((el) => el.classList.remove("skill-active"));
    document.getElementById("skill-selected-banner").classList.add("hidden");
    document.getElementById("skill-reason").classList.add("hidden");
}

// ============================================================
// AIOps 诊断
// ============================================================
let aiopsAbortController = null;

// 窗口宽度变化时重渲染 DAG (画布尺寸是 JS 算的固定像素, 跨断点缩放后需重算)
let traceResizeTimer = null;
window.addEventListener("resize", () => {
    if (!aiopsTrace.steps.length) return;
    clearTimeout(traceResizeTimer);
    traceResizeTimer = setTimeout(renderTrace, 200);
});
let currentSessionId = "";
let currentReport = "";
let lastSecopsSessionId = "";

// ---- Agent 执行轨迹收集 (流程图数据源) ----
const aiopsTrace = {
    steps: [],          // {key, iter, skill, step, tools: [{name, args, result, elapsed, status}], preview}
    plans: new Map(),   // skill → plan[]: 多专家时按专家累积, 后到者不再覆盖前者
    current: null,      // 正在执行的步骤
    multiExpert: false, // skills_selected 标记: 并行多专家时步骤卡显示专家徽章
    reset() { this.steps = []; this.plans = new Map(); this.current = null; this.multiExpert = false; },
    // 多专家并行时各分支 iteration 都从 1 重数, 条目键必须用 (skill, iteration) 复合键,
    // 否则专家 A 的第 1 步会和专家 B 的第 1 步撞进同一条目 (工具也全堆到一张卡)
    keyOf(skill, iter) { return (skill || "-") + ":" + (iter || 0); },
    ensureStep(skill, iter, stepName) {
        const key = this.keyOf(skill, iter);
        let s = this.steps.find((x) => x.key === key);
        if (!s) { s = { key, iter: iter || 0, skill: skill || "", step: stepName || "", tools: [], preview: "" }; this.steps.push(s); }
        if (stepName && !s.step) s.step = stepName;
        this.current = s;
        return s;
    },
    addTool(ev) {
        const s = ev.skill && ev.iteration
            ? this.ensureStep(ev.skill, ev.iteration, "")
            : this.current || this.ensureStep(ev.skill, 0, "");
        s.tools.push({
            name: ev.name, args: ev.args || "", result: ev.result_preview || "",
            elapsed: ev.elapsed_ms, status: ev.status,
        });
    },
};

// 专家短名: network_diagnosis → network, 用于泳道标签 / 步骤徽章 / 计划分组标题
function shortSkill(s) {
    return (s || "").replace(/_diagnosis$/, "").split("_")[0] || "?";
}

// 计划面板渲染: 单计划保持无前缀现状; 多专家时按 "专家短名 · N 步" 分组, 后到者不再覆盖
function renderPlanPanel(planEl) {
    if (!planEl) return;
    planEl.innerHTML = "";
    const mkRow = (i, step) => {
        const div = document.createElement("div");
        div.className = "plan-row";
        div.innerHTML = `<span class="plan-num">${i + 1}</span><span>${escapeHtml(step)}</span>`;
        return div;
    };
    if (aiopsTrace.plans.size <= 1) {
        const rows = (aiopsTrace.plans.values().next().value) || [];
        rows.forEach((step, i) => planEl.appendChild(mkRow(i, step)));
        return;
    }
    aiopsTrace.plans.forEach((rows, skill) => {
        const head = document.createElement("div");
        head.className = "plan-group-title";
        head.textContent = `${skill ? shortSkill(skill) : "未分组"} · ${rows.length} 步`;
        planEl.appendChild(head);
        rows.forEach((step, i) => planEl.appendChild(mkRow(i, step)));
    });
}

function renderTrace() {
    const wrap = document.getElementById("aiops-trace");
    const tl = document.getElementById("trace-timeline");
    if (!wrap || !tl) return;
    if (!aiopsTrace.steps.length) { wrap.classList.add("hidden"); return; }
    tl.innerHTML = "";

    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    // ---- 布局常量 (与 styles.css 中节点尺寸保持一致) ----
    const STEP_W = 190, STEP_H = 40;                       // 步骤节点
    const TOOL_W = 150, TOOL_H = 28, TOOL_GAP = 6;         // 工具子节点
    const PILL_W = 84, PILL_H = 36;                        // 开始/报告 胶囊
    const PLAN_W = 170, PLAN_H = 48;                       // Planner 节点
    const ORCH_W = 150, ORCH_H = 44;                       // 编排 (选派专家) 节点
    const EXPERT_W = 130, EXPERT_H = 36;                   // 专家节点 (多专家扇出)
    const COL_GAP = 70, TOOL_COL_GAP = 46, ROW_GAP = 14;   // 列距 / 步骤纵距
    const LANE_V_GAP = 56, LANE_TOP = 26;                  // 泳道垂直间距 / 泳道顶部标签区高

    // 0. 拆出编排伪步骤: skills_selected 写入的 iter=0 无工具条目只是选派专家,
    //    独立渲染在 开始 与各泳道 之间; iter=0 但带工具的是真实执行, 仍按普通步骤布局
    const orchStep = aiopsTrace.steps.find((s) => s.iter === 0 && !s.tools.length) || null;

    // 1. 按专家归属分泳道 (保持出现顺序); skill 为空 (单专家/未归属事件) 归 "-" 泳道。
    //    多专家并行时每专家一条泳道垂直堆叠, 所有专家节点共用同一 x 列
    //    (紧跟 Orchestrator 右侧垂直扇出, 与架构图语义一致), 泳道内是 Planner → 步骤纵列 → 工具子列
    const lanes = [];
    aiopsTrace.steps.forEach((s) => {
        if (s === orchStep) return;
        const id = s.skill || "-";
        let lane = lanes.find((l) => l.id === id);
        if (!lane) { lane = { id, skill: s.skill || "", steps: [] }; lanes.push(lane); }
        lane.steps.push(s);
    });
    // 单专家 (只有一组泳道, 无论是否带 skill 归属) 不画泳道标签/专家节点,
    // 渲染结果与单链现状一致; 多专家才切换泳道布局
    const multi = lanes.length > 1;

    // 2. 泳道内容块: 每个步骤占一个"块", 块高 = max(步骤节点高, 工具栈高)
    lanes.forEach((lane) => {
        lane.hasLabel = multi && !!lane.skill;
        lane.hasExpert = !!lane.skill;   // 有归属的泳道在 Planner 前多一个专家节点
        lane.blocks = lane.steps.map((s) => {
            const toolsH = s.tools.length ? TOOL_H * s.tools.length + TOOL_GAP * (s.tools.length - 1) : 0;
            return { step: s, h: Math.max(STEP_H, toolsH + 6) };
        });
        lane.contentH = lane.blocks.reduce((n, b) => n + b.h, 0)
            + (lane.blocks.length > 1 ? ROW_GAP * (lane.blocks.length - 1) : 0);
    });
    // 泳道垂直堆叠: 各泳道自上而下排布, 中轴各自对齐自己内容的中点;
    // 枢纽节点 (开始/编排/报告) 对齐画布中线, 专家节点从编排垂直扇出
    let yAcc = multi ? LANE_TOP : 0;
    lanes.forEach((lane) => {
        lane.top = yAcc;
        lane.midY = lane.top + lane.contentH / 2;
        yAcc += lane.contentH + LANE_V_GAP;
    });
    const canvasH = lanes.length
        ? Math.max(PILL_H, PLAN_H, yAcc - LANE_V_GAP)
        : Math.max(PILL_H, PLAN_H);
    const midY = canvasH / 2;

    // 3. 横向列 (所有泳道共用): 开始 → 编排 → 专家列(垂直扇出) → Planner → 步骤 → 工具子列 → 报告
    const xStart = 0;
    const xOrch = xStart + PILL_W + COL_GAP;               // 编排列, 仅 orchStep 存在时占用
    const xExpert = orchStep ? xOrch + ORCH_W + COL_GAP : xStart + PILL_W + COL_GAP;  // 专家列: 全部专家节点同 x, 紧跟编排
    const anyExpert = lanes.some((l) => l.hasExpert);
    const xPlan = xExpert + (anyExpert ? EXPERT_W + COL_GAP : 0);
    const xStep = xPlan + PLAN_W + COL_GAP;
    const xTool = xStep + STEP_W + TOOL_COL_GAP;
    const hasTools = lanes.some((l) => l.blocks.some((b) => b.step.tools.length));
    // 退化场景: 无执行步骤 (泳道为空) 时不画 Planner, 报告紧跟选派专家
    const xEnd = lanes.length
        ? (hasTools ? xTool + TOOL_W : xStep + STEP_W) + COL_GAP
        : xOrch + ORCH_W + COL_GAP;
    const canvasW = xEnd + PILL_W;

    // 4. 画布 + 连线层 (SVG 垫在节点下方)
    const canvas = document.createElement("div");
    canvas.className = "trace-canvas";
    canvas.style.width = `${canvasW}px`;
    canvas.style.height = `${canvasH}px`;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "trace-svg");
    svg.setAttribute("width", String(canvasW));
    svg.setAttribute("height", String(canvasH));
    canvas.appendChild(svg);
    tl.appendChild(canvas);

    const edgePaths = [];
    const bez = (x1, y1, x2, y2) =>
        `M ${x1} ${y1} C ${x1 + 32} ${y1}, ${x2 - 32} ${y2}, ${x2} ${y2}`;
    const nodes = [];
    const addNode = (el, x, y, w, h) => {
        el.style.left = `${x}px`; el.style.top = `${y}px`;
        el.style.width = `${w}px`; el.style.height = `${h}px`;
        canvas.appendChild(el);
        nodes.push(el);
    };
    const mk = (cls, html) => {
        const el = document.createElement("div");
        el.className = cls;
        el.innerHTML = html;
        return el;
    };

    // 5. 开始 / 编排枢纽: 编排节点纵向居中于画布, 多专家时只标路数 (专家名在各泳道节点上)
    addNode(mk("dag-node dag-start", "开始"), xStart, midY - PILL_H / 2, PILL_W, PILL_H);
    if (orchStep) {
        // 去掉 "Orchestrator 选派专家:" 前缀只留专家名; 无该前缀时整段原文展示
        const names = orchStep.step.replace(/^Orchestrator 选派专家:\s*/, "") || "选派专家";
        const orchEl = mk("dag-node dag-orch",
            `<div class="dag-orch-label">Orchestrator</div>
             <div class="dag-orch-names">${multi ? `${lanes.length} 路专家并行` : escapeHtml(names)}</div>`);
        orchEl.title = orchStep.step;  // 名单超宽截断后靠 title 看全文
        addNode(orchEl, xOrch, midY - ORCH_H / 2, ORCH_W, ORCH_H);
        edgePaths.push(bez(xStart + PILL_W, midY, xOrch, midY));
    }

    // 6. 泳道渲染: 标签 + 专家节点(公共列, 从编排垂直扇出) + Planner + 步骤纵列 + 工具子列
    lanes.forEach((lane) => {
        if (lane.hasLabel) {
            const lbl = mk("dag-lane-label", escapeHtml(shortSkill(lane.skill)));
            lbl.title = lane.skill;  // 短名截断后靠 title 看全名
            lbl.style.left = `${xPlan}px`; lbl.style.top = `${Math.max(2, lane.top - 20)}px`;
            canvas.appendChild(lbl);
        }
        if (lane.hasExpert) {
            const ex = mk("dag-node dag-expert", escapeHtml(lane.skill));
            ex.title = lane.skill;  // 超宽截断后靠 title 看全文
            addNode(ex, xExpert, lane.midY - EXPERT_H / 2, EXPERT_W, EXPERT_H);
            // 扇出: 编排右缘 → 本泳道专家节点 (两条专家连线都从同一个编排节点出发)
            edgePaths.push(bez(orchStep ? xOrch + ORCH_W : xStart + PILL_W, midY, xExpert, lane.midY));
        }

        const laneTools = lane.blocks.reduce((n, b) => n + b.step.tools.length, 0);
        addNode(
            mk("dag-node dag-planner",
                `<div class="dag-planner-title">Planner</div>
                 <div class="dag-planner-sub">计划 ${lane.blocks.length} 步 · ${laneTools} 工具</div>`),
            xPlan, lane.midY - PLAN_H / 2, PLAN_W, PLAN_H
        );
        if (lane.hasExpert) {
            edgePaths.push(bez(xExpert + EXPERT_W, lane.midY, xPlan, lane.midY));
        } else {
            // 无专家节点 (单链/未归属): 编排或开始直连 Planner
            edgePaths.push(bez(orchStep ? xOrch + ORCH_W : xStart + PILL_W, midY, xPlan, lane.midY));
        }

        let yCur = lane.top;
        lane.blocks.forEach((b) => {
            const s = b.step;
            const cy = yCur + STEP_H / 2;
            const title = s.step || `步骤 ${s.iter}`;
            const stepEl = mk("dag-node dag-step",
                `<span class="dag-step-num">${escapeHtml(String(s.iter))}</span>
                 <span class="dag-step-title">${escapeHtml(title)}</span>`);
            stepEl.title = title;  // 超宽截断后靠 title 看全文
            addNode(stepEl, xStep, yCur, STEP_W, STEP_H);
            edgePaths.push(bez(xPlan + PLAN_W, lane.midY, xStep, cy));

            // 工具子节点: 首个与步骤节点顶对齐, 之后向下紧凑堆叠
            let ty = yCur + 6;
            let srcX = xStep + STEP_W, srcY = cy;   // 无工具的步骤直接从自身右侧汇入报告
            s.tools.forEach((t, ti) => {
                const tcy = ty + TOOL_H / 2;
                const btn = document.createElement("button");
                btn.className = `trace-tool ${t.status === "ok" ? "ok" : "fail"}`;
                btn.dataset.traceKey = s.key;  // 复合键, 点击时回查 aiopsTrace.steps 对应条目
                btn.dataset.tool = String(ti);
                btn.innerHTML = `
                    <span class="trace-tool-icon">${t.status === "ok" ? "✓" : "✗"}</span>
                    <span class="trace-tool-name">${escapeHtml(t.name)}</span>
                    <span class="trace-tool-ms">${t.elapsed != null ? t.elapsed + "ms" : ""}</span>`;
                addNode(btn, xTool, ty, TOOL_W, TOOL_H);
                edgePaths.push(bez(xStep + STEP_W, cy, xTool, tcy));
                srcX = xTool + TOOL_W; srcY = tcy;
                ty += TOOL_H + TOOL_GAP;
            });
            edgePaths.push(bez(srcX, srcY, xEnd, midY));
            yCur += b.h + ROW_GAP;
        });
    });

    // 7. 报告节点 (退化场景下由选派专家直接汇入, 不经过 Planner)
    addNode(mk("dag-node dag-end", "报告"), xEnd, midY - PILL_H / 2, PILL_W, PILL_H);
    if (orchStep && !lanes.length) edgePaths.push(bez(xOrch + ORCH_W, midY, xEnd, midY));

    // 8. 连线: 节点入场后描线 (stroke-dashoffset 过渡), reduced-motion 时跳过由 CSS 兜底
    edgePaths.forEach((d, i) => {
        const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
        p.setAttribute("d", d);
        svg.appendChild(p);
        if (reduced) return;
        const len = p.getTotalLength();
        p.style.strokeDasharray = String(len);
        p.style.strokeDashoffset = String(len);
        p.getBoundingClientRect();  // 强制回流, 让初始 dashoffset 先生效再触发过渡
        p.style.transition = `stroke-dashoffset .3s var(--ease-out) ${120 + i * 15}ms`;
        p.style.strokeDashoffset = "0";
    });

    // 9. 节点入场错峰: 每个节点延迟 40ms (动画本体在 CSS dagNodeIn)
    if (!reduced) nodes.forEach((el, i) => { el.style.animationDelay = `${i * 40}ms`; });

    // 10. 工具节点点击 → 画布下方展开 输入/输出 详情 (同时只开一个, 再点同一个收起)
    let openedKey = "";
    canvas.addEventListener("click", (e) => {
        const btn = e.target.closest(".trace-tool");
        if (!btn) return;
        const step = aiopsTrace.steps.find((x) => x.key === btn.dataset.traceKey);
        const tool = step && step.tools[Number(btn.dataset.tool)];
        if (!tool) return;
        const key = `${btn.dataset.traceKey}:${btn.dataset.tool}`;
        let detail = tl.querySelector(".trace-detail");
        if (detail && openedKey === key) { detail.remove(); openedKey = ""; return; }
        if (!detail) {
            detail = document.createElement("div");
            detail.className = "trace-detail";
            tl.appendChild(detail);
        }
        detail.innerHTML = `
            <div class="trace-detail-block"><div class="trace-detail-label">输入</div><pre>${escapeHtml(tool.args || "(无)")}</pre></div>
            <div class="trace-detail-block"><div class="trace-detail-label">输出</div><pre>${escapeHtml(tool.result || "(无)")}</pre></div>`;
        openedKey = key;
    });

    // 11. 画布超宽横向滚动 (trace-wrap overflow-x:auto), 跟随到最右侧的最新泳道
    wrap.scrollLeft = wrap.scrollWidth;

    wrap.classList.remove("hidden");
}

document.getElementById("aiops-start").addEventListener("click", () => startAiops());
document.getElementById("secops-start").addEventListener("click", () => startSecops());
document.getElementById("secops-stop").addEventListener("click", () => {
    if (secopsAbortController) secopsAbortController.abort();
});
document.getElementById("secops-dlg-send").addEventListener("click", sendDialogueMsg);
document.getElementById("secops-dlg-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) sendDialogueMsg();
});
document.getElementById("secops-dlg-collapse").addEventListener("click", () => {
    // 只折叠 UI: 会话保留在服务端, 不结束不沉淀, 可从历史列表重新打开
    document.getElementById("secops-dialogue-wrap").classList.add("hidden");
});
document.getElementById("secops-dlg-close").addEventListener("click", closeDialogueSession);
document.getElementById("secops-history-refresh").addEventListener("click", loadSecopsHistory);
loadSecopsHistory();
document.getElementById("aiops-stop").addEventListener("click", () => {
    if (aiopsAbortController) aiopsAbortController.abort();
});

// 监控面板状态
const aiopsMonitor = {
    startTs: 0,
    timer: null,
    toolCount: 0,
    toolFail: 0,
    tokenCount: 0,           // 字符流粗估 (流过来即累加)
    realInputTokens: 0,      // LLM usage 真实 input
    realOutputTokens: 0,     // LLM usage 真实 output
    realTotalTokens: 0,
    cacheHitTokens: 0,       // DeepSeek 才有
    cacheMissTokens: 0,
    hasRealUsage: false,
    reset() {
        this.startTs = Date.now();
        this.toolCount = 0;
        this.toolFail = 0;
        this.tokenCount = 0;
        this.realInputTokens = 0;
        this.realOutputTokens = 0;
        this.realTotalTokens = 0;
        this.cacheHitTokens = 0;
        this.cacheMissTokens = 0;
        this.hasRealUsage = false;
        setText("mon-step", "—");
        setText("mon-step-label", "Orchestrator 评估中...");
        setText("mon-elapsed", "0.0s");
        setText("mon-tools", "0");
        setText("mon-tools-fail", "失败 0");
        setText("mon-tokens", "0");
        setText("mon-tokens-detail", "输入 0 · 输出 0");
        setText("mon-tokens-badge", "~估算");
        setText("mon-stream-hint", "等待中");
        document.getElementById("mon-stream").innerHTML =
            '<span class="text-slate-400 italic">诊断开始后, 模型生成的文本会实时显示在此...</span>';
        document.getElementById("mon-tool-feed").innerHTML =
            '<span class="text-slate-400 italic px-2">暂无工具调用</span>';
        if (this.timer) clearInterval(this.timer);
        this.timer = setInterval(() => {
            const s = ((Date.now() - this.startTs) / 1000).toFixed(1);
            setText("mon-elapsed", `${s}s`);
        }, 100);
    },
    stop() {
        if (this.timer) {
            clearInterval(this.timer);
            this.timer = null;
        }
    },
};

function setText(id, v) {
    const el = document.getElementById(id);
    if (el) el.textContent = v;
}

function renderDiagnosisAnalysis(analysis) {
    if (!analysis || !Array.isArray(analysis.evidence)) return null;
    const panel = document.createElement("details");
    panel.className = "diagnosis-analysis";
    const add = (parent, tag, text) => {
        const node = document.createElement(tag);
        node.textContent = text;
        parent.appendChild(node);
        return node;
    };
    const grid = document.createElement("div");
    grid.className = "analysis-grid";
    const findings = add(grid, "div", "");
    const rows = add(grid, "div", "");
    const entries = new Map();
    for (const item of analysis.evidence) {
        if (!item?.id || typeof item.id !== "string" || entries.has(item.id)) continue;
        const row = add(rows, "div", "");
        row.className = "observation";
        row.tabIndex = -1;
        entries.set(item.id, row);
        const state = item.status === "ok"
            ? ({ abnormal: "观测异常", healthy: "观测正常" })[item.signal] || "未定性"
            : ({ failed: "工具失败", circuit_open: "熔断跳过", denied: "未授权" })[item.status] || "状态未知";
        add(row, "code", item.id);
        add(row, "strong", state);
        add(row, "span", item.summary);
        const step = Number.isInteger(item.step) ? `第 ${item.step} 步` : "";
        add(row, "small", [item.skill, step, item.tool, item.target].filter(Boolean).join(" · "));
    }

    // 引用仅在本次报告内解析，不将模型返回的编号当作选择器、链接或 HTML。
    function references(parent, label, ids) {
        if (!Array.isArray(ids) || !ids.length) return;
        const line = add(parent, "div", label);
        line.className = "observation-refs";
        for (const id of new Set(ids)) {
            const target = entries.get(id);
            if (!target) {
                add(line, "span", "引用未匹配");
                continue;
            }
            const button = add(line, "button", id);
            button.type = "button";
            button.setAttribute("aria-label", `查看${label} ${id}`);
            button.onclick = () => {
                target.focus({ preventScroll: true });
                target.scrollIntoView({ block: "center" });
            };
        }
    }

    const status = analysis.status === "conflicted" ? "存在冲突，需复核"
        : analysis.status === "supported" && entries.size ? "有证据支持，待验证" : "证据不足";
    const summary = add(panel, "summary", `根因假设与证据 · ${entries.size} 条观测`);
    add(summary, "strong", status);
    const follow = analysis.follow_up;
    const note = { performed: "已补查", failed: "补查失败", unavailable: "无法补查" }[follow?.status];
    if (note) add(findings, "p", [note, follow.skill].filter(Boolean).join(" · "));
    if (Array.isArray(analysis.conflicts)) {
        for (const item of analysis.conflicts) {
            references(findings, item?.resolved ? "已复核冲突" : "未解决冲突", item?.ids);
        }
    }

    // 沿用后端按证据强度给出的顺序，支持证据不等于已确认根因。
    const hypotheses = Array.isArray(analysis.hypotheses) ? analysis.hypotheses.filter(h => h?.title) : [];
    if (!hypotheses.length) add(findings, "p", "暂无可排序的根因假设，请补充现场观测。");
    hypotheses.forEach((h, i) => {
        const row = add(findings, "div", "");
        const label = h.status === "contested" ? "有争议" : h.status === "supported" ? "有支持证据" : "待验证";
        add(row, "h3", `${i + 1}. ${h.title} · ${label}`);
        references(row, "支持证据", h.support);
        references(row, "反证", h.against);
        if (h.next_check) add(row, "p", "建议核查 · " + h.next_check);
    });
    if (!entries.size) rows.remove();
    panel.appendChild(grid);
    return panel;
}

function showAiopsReport() {
    document.getElementById("aiops-monitor").classList.add("hidden");
    const rep = document.getElementById("aiops-report");
    rep.classList.remove("hidden");
    setText("aiops-right-title", "本次手动诊断报告");
}

function showAiopsMonitor() {
    document.getElementById("aiops-monitor").classList.remove("hidden");
    document.getElementById("aiops-report").classList.add("hidden");
    setText("aiops-right-title", "本次手动诊断");
}

// ============================================================
// SecOps 安全研判 tab
// ============================================================
let secopsAbortController = null;

const VERDICT_LABEL = {
    benign: { text: "良性 / 误报", cls: "v-benign" },
    suspicious: { text: "可疑", cls: "v-suspicious" },
    malicious: { text: "恶意", cls: "v-malicious" },
    inconclusive: { text: "证据不足", cls: "v-inconclusive" },
};
const MODE_LABEL = {
    observe: "仅观察",
    recommend: "建议处置",
    human_approval: "需人工审批",
};

function secopsStage(name, state) {
    const el = document.querySelector(`#secops-pipeline .secops-stage[data-stage="${name}"]`);
    if (!el) return;
    el.classList.remove("st-active", "st-done", "st-skip");
    if (state) el.classList.add(`st-${state}`);
}

function secopsFinding(html) {
    const el = document.getElementById("secops-findings");
    if (!el) return;
    const row = document.createElement("div");
    row.className = "finding-row";
    row.innerHTML = html;
    el.appendChild(row);
    el.scrollTop = el.scrollHeight;
}

function renderSecopsIocs(iocs) {
    const el = document.getElementById("secops-iocs");
    if (!el) return;
    const parts = [];
    for (const [kind, values] of Object.entries(iocs || {})) {
        if (Array.isArray(values) && values.length) {
            parts.push(`<div class="ioc-line"><span class="ioc-kind">${escapeHtml(kind)}</span> ${values.map(escapeHtml).join(" · ")}</div>`);
        }
    }
    el.innerHTML = parts.join("") || '<div class="t-dim">（无）</div>';
}

function setSecopsVerdict(verdict, confidence) {
    const el = document.getElementById("secops-verdict");
    const confEl = document.getElementById("secops-confidence");
    if (!el) return;
    const meta = VERDICT_LABEL[verdict];
    if (meta) {
        el.textContent = meta.text;
        el.className = `secops-verdict ${meta.cls}`;
    } else if (verdict) {
        el.textContent = verdict;
        el.className = "secops-verdict";
    }
    if (confEl && confidence != null) {
        confEl.textContent = (typeof confidence === "number")
            ? `置信度 ${(confidence * 100).toFixed(0)}%` : "";
    }
}

function setSecopsMode({ severity, response_mode: mode }) {
    if (!mode) return;
    const el = document.getElementById("secops-mode");
    el.textContent = [severity, MODE_LABEL[mode] || mode].filter(Boolean).join(" · ");
    el.className = `secops-mode m-${mode}`;
}

function reviewNotice(data) {
    if (!data.needs_review) return "";
    return data.critic_status === "rejected" ? "审计未通过，需要人工复核" : "审计未完成，需要人工复核";
}

function handleSecopsEvent(ev) {
    const t = ev.type;
    const d = ev.data || {};
    const statusEl = document.getElementById("secops-status");

    if (t === "start") {
        lastSecopsSessionId = d.session_id || "";
        statusEl.textContent = "域分类中…";
    } else if (t === "domain_classified") {
        const isSec = d.domain === "security";
        statusEl.textContent = isSec ? "安全域 · 研判中…" : "运维域 · 转投诊断…";
        secopsFinding(`<span class="f-tag tag-domain">分流</span> ${isSec
            ? `判定为<b>安全事件</b> → SecOps 研判流水 <span class="t-dim">(${escapeHtml(d.reason || "")})</span>`
            : `判定为<b>运维事件</b> → 自动转投 AIOps 诊断 <span class="t-dim">(${escapeHtml(d.reason || "")})</span>`}`);
    } else if (t === "triage") {
        secopsStage("triage", "done");
        statusEl.textContent = "取证中…";
        secopsStage("scout", "active");
        secopsFinding(`<span class="f-tag tag-triage">Triage</span> ${escapeHtml(d.alert_type || "unknown")} · 初判 <b>${escapeHtml(d.severity || "?")}</b> <span class="t-dim">${escapeHtml(d.reason || "")}</span>`);
    } else if (t === "scout" || t === "scout_step") {
        secopsStage("scout", "done");
        statusEl.textContent = "研判分析中…";
        secopsStage("analyst", "active");
        const iocs = d.iocs || {};
        const counts = ["ips", "hashes", "domains", "cves"].map((k) => `${(iocs[k] || []).length} ${k}`).join(" · ");
        secopsFinding(`<span class="f-tag tag-scout">Scout</span> IOC: ${counts} · 异常分 <b>${d.anomaly_score ?? "—"}</b>${d.intel_snippets ? "" : ""}`);
        renderSecopsIocs(iocs);
    } else if (t === "investigator") {
        // 调查子代理 (决策/执行分离): Analyst 卡保持 active, 透出目标与压缩发现
        secopsStage("analyst", "active");
        statusEl.textContent = "子代理定向调查中…";
        const objText = escapeHtml((d.objective || "").slice(0, 160));
        const findings = (d.findings || []).map((f) => escapeHtml(String(f).slice(0, 400))).join("<br>");
        secopsFinding(`<span class="f-tag tag-scout">子代理</span> Analyst 下达调查目标: <b>${objText}</b>${findings ? `<br><span class="t-dim">调查发现:</span><br>${findings}` : ""}`);
    } else if (t === "analyst") {
        secopsStage("analyst", "done");
        statusEl.textContent = "审计中…";
        secopsStage("critic", "active");
        setSecopsVerdict(d.verdict, d.confidence);
        secopsFinding(`<span class="f-tag tag-analyst">Analyst</span> 判定 <b>${escapeHtml(VERDICT_LABEL[d.verdict]?.text || d.verdict || "?")}</b> · 置信度 ${typeof d.confidence === "number" ? (d.confidence * 100).toFixed(0) + "%" : "—"} <span class="t-dim">${escapeHtml((d.assessment || "").slice(0, 120))}…</span>`);
    } else if (t === "critic") {
        secopsStage("critic", ev.stage === "critic_rejected" ? "active" : "done");
        if (ev.stage === "critic_unavailable" || d.critic_status === "unavailable") {
            secopsFinding('<span class="f-tag tag-critic">Critic</span> 审计未完成，需要人工复核');
            statusEl.textContent = "审计未完成，需要人工复核";
        } else if (ev.stage === "critic_rejected") {
            secopsFinding(`<span class="f-tag tag-critic">Critic</span> <b>驳回</b>: 证据与结论不匹配, 要求重研判 <span class="t-dim">${escapeHtml(d.feedback || "")}</span>`);
            secopsStage("analyst", "active");
        } else {
            secopsFinding(`<span class="f-tag tag-critic">Critic</span> 审计通过`);
            statusEl.textContent = "生成报告…";
            secopsStage("reporter", "active");
        }
    } else if (t === "report") {
        secopsStage("reporter", "done");
        statusEl.textContent = reviewNotice(d) || "报告已生成，等待确认";
        const repEl = document.getElementById("secops-report");
        repEl.classList.remove("hidden");
        // 剥掉后端追加的两个纯文字段 (攻击链/漏洞解读), 用结构化字段渲染可视化卡片, 避免重复
        repEl.innerHTML = renderMarkdown(stripSecopsVizSections(d.report || ""));
        renderSecopsAttackChain(d.attack_chain);
        renderSecopsVulnExplains(d.vuln_explains);
        if (d.verdict) setSecopsVerdict(d.verdict, d.confidence);
        setSecopsMode(d);
    } else if (t === "action_request") {
        secopsFinding(`<span class="f-tag tag-domain">运维建议，未执行</span> ${escapeHtml(d.plan || "")}`);
    } else if (t === "followup_guidance") {
        const gEl = document.getElementById("secops-guidance");
        const gBody = document.getElementById("secops-guidance-body");
        if (gEl && gBody && d.guidance_md) {
            gBody.innerHTML = renderMarkdown(d.guidance_md);
            gEl.classList.remove("hidden");
        }
    } else if (t === "complete") {
        const hasReport = Boolean(document.getElementById("secops-report").textContent.trim());
        if (!hasReport) throw new Error("未收到有效研判报告");
        if (d.outcome) {
            statusEl.textContent = d.outcome === "partial" ? "诊断不完整，请人工复核"
                : d.outcome === "waiting_approval" ? "运维建议待核查，未执行" : "已转运维诊断";
            return;
        }
        statusEl.textContent = reviewNotice(d) || (d.has_guidance ? "待补充证据" : "研判完成");
        setSecopsMode(d);
        if (lastSecopsSessionId) document.getElementById("secops-disposition").classList.remove("hidden");
        if (d.verdict) setSecopsVerdict(d.verdict, d.confidence);
        // 对话会话: 打开研判对话区
        if (d.dialogue_session_id) {
            currentDialogueId = d.dialogue_session_id;
            const wrap = document.getElementById("secops-dialogue-wrap");
            wrap.classList.remove("hidden");
            const msgs = document.getElementById("secops-dlg-messages");
            msgs.innerHTML = "";
            appendDialogueMsg("assistant",
                "研判完成。你可以直接粘贴取证材料（日志片段 / WAF 记录 / 情报查询结果）"
                + (d.has_guidance ? "，或按上方「取证建议」到对应设备取证后贴回" : "")
                + "，我会基于新证据更新判定。");
        }
        // 域分类跳过初筛 (skip) 时补齐阶段显示
        ["scout", "analyst", "critic", "reporter"].forEach((s) => {
            const el = document.querySelector(`#secops-pipeline .secops-stage[data-stage="${s}"]`);
            if (el && !el.classList.contains("st-done")) el.classList.add("st-skip");
        });
    }

    // MITRE chips (analyst/report 数据里可能带)
    if (d.mitre_techniques && d.mitre_techniques.length) {
        const el = document.getElementById("secops-mitre");
        if (el) el.innerHTML = d.mitre_techniques.map((m) => `<span class="chip mono">${escapeHtml(m)}</span>`).join("");
    }
}

// ============================================================
// SecOps report 扩展字段: 攻击链路图 / 漏洞通俗解读
// ============================================================

// 后端在 report Markdown 尾部追加的两个纯文字段 (供对话/沉淀/导出用),
// 前端渲染前剥掉改用结构化字段可视化, 避免同一内容显示两遍。
// 规则: 从段标题行起到下一个 "## " 头或文本末尾; 逐段剥离, 其余内容一字不动;
// 旧版本报告无这些段时零影响。
const SECOPS_VIZ_SECTION_TITLES = ["## 攻击链路推演", "## 漏洞原理解读（通俗版）"];

function stripSecopsVizSections(md) {
    if (!md) return md;
    let out = md;
    let stripped = false;
    for (const title of SECOPS_VIZ_SECTION_TITLES) {
        const start = out.indexOf(title);
        if (start === -1) continue;
        stripped = true;
        // 找该段结束: 下一个行首 "## " 头, 或文本末尾
        const nextHead = out.indexOf("\n## ", start + title.length);
        const end = nextHead === -1 ? out.length : nextHead + 1; // +1 保留换行, 下段头从行首起
        out = out.slice(0, start) + out.slice(end);
    }
    // 只有真的剥过段时才收敛尾部空行 (段前空行残留), 旧版报告零影响
    if (stripped) out = out.replace(/\n{2,}$/, "\n");
    return out;
}

// 攻击链角色徽章文案 (配色走 CSS 语义类, 不在 JS 写色值)
const ATTACK_ROLE_LABEL = { attacker: "攻击者", pivot: "跳板", target: "目标" };

function renderSecopsAttackChain(chain) {
    const panel = document.getElementById("secops-attack-chain");
    const body = document.getElementById("secops-attack-chain-body");
    if (!panel || !body) return;
    body.innerHTML = "";
    if (!Array.isArray(chain) || !chain.length) {
        panel.classList.add("hidden");
        return;
    }
    const nodes = chain.map((n) => {
        const role = ATTACK_ROLE_LABEL[n.role] || escapeHtml(n.role || "");
        const evidence = n.evidence
            ? `<div class="ac-evidence">${escapeHtml(n.evidence)}</div>` : "";
        const mitre = n.mitre
            ? `<span class="chip mono ac-mitre">${escapeHtml(n.mitre)}</span>` : "";
        return `<div class="ac-node" data-role="${escapeHtml(n.role || "")}">
            <div class="ac-role r-${escapeHtml(n.role || "")}">${role}</div>
            <div class="ac-actor">${escapeHtml(n.actor || "")}</div>
            <div class="ac-action">${escapeHtml(n.action || "")}</div>
            ${evidence}
            ${mitre ? `<div class="ac-mitre-row">${mitre}</div>` : ""}
        </div>`;
    });
    // 节点间箭头分隔 (CSS 绘制, 克制风格)
    body.innerHTML = nodes.join(`<div class="ac-arrow" aria-hidden="true"><span class="ac-arrow-line"></span><span class="ac-arrow-head"></span></div>`);
    panel.classList.remove("hidden");
}

function renderSecopsVulnExplains(explains) {
    const panel = document.getElementById("secops-vuln-explains");
    const body = document.getElementById("secops-vuln-explains-body");
    if (!panel || !body) return;
    body.innerHTML = "";
    if (!Array.isArray(explains) || !explains.length) {
        panel.classList.add("hidden");
        return;
    }
    body.innerHTML = explains.map((v) => {
        // 通常修复: 空列表则整块不显
        const fixes = (Array.isArray(v.remediation) ? v.remediation : [])
            .filter((r) => r).map((r) => `<li>${escapeHtml(r)}</li>`).join("");
        return `<div class="vuln-card">
            <div class="vuln-name">${escapeHtml(v.vuln || "")}</div>
            <div class="vuln-block">
                <div class="vuln-block-title">原理</div>
                <p class="vuln-principle">${escapeHtml(v.principle || "")}</p>
            </div>
            ${fixes ? `<div class="vuln-block">
                <div class="vuln-block-title">通常修复</div>
                <ul class="vuln-fixes">${fixes}</ul>
            </div>` : ""}
        </div>`;
    }).join("");
    panel.classList.remove("hidden");
}

// ============================================================
// SecOps 研判对话 (多轮)
// ============================================================
let currentDialogueId = null;
let historyRequest = 0;

function appendDialogueMsg(role, content, extra = "") {
    const msgs = document.getElementById("secops-dlg-messages");
    if (!msgs) return;
    const div = document.createElement("div");
    div.className = `msg msg-${role === "user" ? "user" : "ai"}`;
    div.innerHTML = `<div class="msg-content">${escapeHtml(content).replace(/\n/g, "<br>")}${extra}</div>`;
    msgs.appendChild(div);
    msgs.scrollTop = msgs.scrollHeight;
}

function applyDialogueUpdate(data) {
    if (data.llm_failed) return "";
    setSecopsVerdict(data.verdict, data.confidence);
    setSecopsMode(data);
    if (!data.verdict_changed && !data.severity_changed) return "";
    const label = [VERDICT_LABEL[data.verdict]?.text || data.verdict, data.severity,
        MODE_LABEL[data.response_mode], `置信度 ${(data.confidence * 100).toFixed(0)}%`];
    return `<div class="dlg-verdict-changed">判定更新：${escapeHtml(label.filter(Boolean).join(" · "))}</div>`;
}

async function sendDialogueMsg() {
    const input = document.getElementById("secops-dlg-input");
    const text = input.value.trim();
    if (!text || !currentDialogueId) return;
    input.value = "";
    appendDialogueMsg("user", text);
    const statusEl = document.getElementById("secops-dlg-status");
    statusEl.textContent = "研判中…";

    const sid = currentDialogueId;
    try {
        const resp = await fetch(`${API}/secops/dialogue/${encodeURIComponent(sid)}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ message: text }),
        });
        const data = await resp.json();
        if (sid !== currentDialogueId) return;
        if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
        const badge = applyDialogueUpdate(data);
        const ev = (data.evidence_used || []).length
            ? `<div class="dlg-evidence">引用证据: ${data.evidence_used.map(escapeHtml).join(" · ")}</div>` : "";
        const next = (data.next_steps || []).length && data.needs_more_evidence
            ? `<div class="dlg-next">下一步: ${data.next_steps.map(escapeHtml).join("；")}</div>` : "";
        appendDialogueMsg("assistant", data.reply, badge + ev + next);
        statusEl.textContent = data.llm_failed ? "已收录，研判不可用" : "就绪";
    } catch (e) {
        if (sid !== currentDialogueId) return;
        appendDialogueMsg("assistant", `发送失败: ${e.message}`);
        statusEl.textContent = "失败";
    }
}

async function closeDialogueSession() {
    if (!currentDialogueId) return;
    if (!confirm("结束对话并把补充证据与最终判定沉淀为研判经验?")) return;
    const sid = currentDialogueId;
    try {
        const resp = await fetch(`${API}/secops/dialogue/${encodeURIComponent(sid)}/close`, { method: "POST" });
        const data = await resp.json();
        if (sid !== currentDialogueId) return;
        if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
        const msg = data.consolidated
            ? "已沉淀为研判经验, 同类告警下次研判将自动参考。"
            : `未沉淀 (${data.reason || "无补充证据"})。`;
        appendDialogueMsg("assistant", `会话结束。${msg}`);
        loadSecopsHistory();
    } catch (e) {
        if (sid !== currentDialogueId) return;
        appendDialogueMsg("assistant", `结束失败: ${e.message}`);
    }
}

async function loadSecopsHistory() {
    const list = document.getElementById("secops-history-list");
    if (!list) return;
    try {
        const resp = await fetch(`${API}/secops/dialogue?limit=20`);
        const data = await resp.json();
        if (!resp.ok || !Array.isArray(data.items)) throw new Error("暂时无法查询历史，请重试");
        const items = data.items;
        if (!items.length) {
            list.innerHTML = '<span class="placeholder">暂无历史会话</span>';
            return;
        }
        list.innerHTML = items.map((it) => {
            const v = VERDICT_LABEL[it.verdict]?.text || it.verdict || "—";
            const time = new Date((it.updated_at || 0) * 1000).toLocaleString("zh-CN", { hour12: false });
            return `<div class="history-item" data-sid="${escapeHtml(it.session_id)}">
                <span class="h-verdict">${escapeHtml(v)}</span>
                <span class="h-alert truncate">${escapeHtml(it.alert_text || "")}</span>
                <span class="h-meta">${it.turns} 轮 · ${escapeHtml(time)}</span>
                <button class="link-btn h-del" data-sid="${escapeHtml(it.session_id)}" title="删除此会话">×</button>
            </div>`;
        }).join("");
        list.querySelectorAll(".history-item").forEach((el) => {
            el.addEventListener("click", () => openHistoryDialogue(el.dataset.sid));
        });
        list.querySelectorAll(".h-del").forEach((btn) => {
            btn.addEventListener("click", (e) => { e.stopPropagation(); deleteHistorySession(btn.dataset.sid); });
        });
    } catch (e) {
        list.innerHTML = `<span class="placeholder">加载失败: ${escapeHtml(e.message)}</span>`;
    }
}

async function openHistoryDialogue(sid) {
    if (secopsAbortController) return alert("请先等待当前研判结束，或停止研判");
    const request = ++historyRequest;
    try {
        const resp = await fetch(`${API}/secops/dialogue/${encodeURIComponent(sid)}`);
        const data = await resp.json();
        if (request !== historyRequest) return;
        if (!resp.ok) throw new Error(data.detail || "load failed");
        switchSecopsMode("single");
        resetSecopsResult();
        currentDialogueId = sid;
        setText("secops-status", "历史研判");
        if (data.report) {
            const report = document.getElementById("secops-report");
            report.innerHTML = renderMarkdown(data.report);
            report.classList.remove("hidden");
        }
        renderSecopsIocs(data.iocs || {});
        document.getElementById("secops-dialogue-wrap").classList.remove("hidden");
        const msgs = document.getElementById("secops-dlg-messages");
        msgs.innerHTML = "";
        appendDialogueMsg("assistant", `历史会话恢复。当前判定：${VERDICT_LABEL[data.verdict]?.text || data.verdict}\n告警：${data.alert_text?.slice(0, 200)}`);
        (data.turns || []).forEach((t) => appendDialogueMsg(t.role, t.content));
        setSecopsVerdict(data.verdict, data.confidence ?? "");
        setSecopsMode(data);
        document.getElementById("secops-dialogue-wrap").scrollIntoView({ behavior: "smooth" });
    } catch (e) {
        if (request === historyRequest) alert(`打开会话失败: ${e.message}`);
    }
}

// ============================================================
// SecOps 图片证据 (取证截图 -> 视觉转写 -> 研判)
// ============================================================
function fileToB64(file) {
    return new Promise((res, rej) => {
        const r = new FileReader();
        r.onload = () => res(r.result.split(",")[1]);  // 去 data: 前缀
        r.onerror = rej;
        r.readAsDataURL(file);
    });
}

async function handleDialogueImage(file) {
    if (!currentDialogueId) return alert("请先开始一次研判 (或从历史打开会话)");
    const statusEl = document.getElementById("secops-dlg-status");
    statusEl.textContent = "图片转写中…";
    appendDialogueMsg("user", `📷 [上传取证截图: ${file.name}]`);
    const sid = currentDialogueId;
    try {
        const b64 = await fileToB64(file);
        if (sid !== currentDialogueId) return;
        const note = document.getElementById("secops-dlg-input").value.trim();
        const resp = await fetch(`${API}/secops/dialogue/${encodeURIComponent(sid)}/image`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ image_b64: b64, mime: file.type || "image/png", note, message: "" }),
        });
        const data = await resp.json();
        if (sid !== currentDialogueId) return;
        if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
        const badge = applyDialogueUpdate(data);
        appendDialogueMsg("assistant",
            `图片证据已提取：\n${(data.extraction || "").slice(0, 300)}\n${data.reply || ""}`, badge);
        statusEl.textContent = data.llm_failed ? "已收录，研判不可用" : "就绪";
    } catch (e) {
        if (sid !== currentDialogueId) return;
        appendDialogueMsg("assistant", `图片处理失败: ${e.message}`);
        statusEl.textContent = "失败";
    }
}

document.getElementById("secops-dlg-img-input").addEventListener("change", (e) => {
    const f = e.target.files[0];
    if (f) handleDialogueImage(f);
    e.target.value = "";
});
document.getElementById("secops-img-input").addEventListener("change", (e) => {
    const f = e.target.files[0];
    if (f) startSecops(f);
    e.target.value = "";
});

function resetSecopsResult() {
    historyRequest++;
    document.getElementById("secops-dlg-input").value = "";
    document.getElementById("secops-dlg-messages").replaceChildren();
    setText("secops-dlg-status", "就绪");
    const findingsEl = document.getElementById("secops-findings");
    const repEl = document.getElementById("secops-report");
    lastSecopsSessionId = "";
    currentDialogueId = null;
    resetDisposition("secops-disp-result");
    for (const id of ["secops-dialogue-wrap", "secops-guidance", "secops-disposition"]) {
        document.getElementById(id).classList.add("hidden");
    }
    findingsEl.innerHTML = "";
    repEl.innerHTML = "";
    repEl.classList.add("hidden");
    // 攻击链/漏洞解读面板同步清空隐藏
    ["secops-attack-chain", "secops-vuln-explains"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) {
            const b = el.querySelector("[id$=\"-body\"]");
            if (b) b.innerHTML = "";
            el.classList.add("hidden");
        }
    });
    document.querySelectorAll("#secops-pipeline .secops-stage").forEach((el) => el.classList.remove("st-active", "st-done", "st-skip"));
    setSecopsVerdict("", 0);
    document.getElementById("secops-verdict").textContent = "—";
    document.getElementById("secops-verdict").className = "secops-verdict";
    document.getElementById("secops-confidence").textContent = "等待研判";
    document.getElementById("secops-mode").textContent = "—";
    document.getElementById("secops-mode").className = "secops-mode";
    document.getElementById("secops-mitre").innerHTML = "";
    document.getElementById("secops-iocs").innerHTML = "";
}

async function startSecops(file) {
    const query = document.getElementById("secops-query").value.trim();
    if (!file && !query) return alert("请输入安全告警内容");
    if (secopsAbortController) return;

    const statusEl = document.getElementById("secops-status");
    resetSecopsResult();
    secopsStage("triage", "active");
    statusEl.textContent = file ? "图片转写中…" : "研判启动…";
    document.getElementById("secops-img-input").disabled = true;

    document.getElementById("secops-start").disabled = true;
    document.getElementById("secops-stop").disabled = false;

    secopsAbortController = new AbortController();
    try {
        const payload = file
            ? { image_b64: await fileToB64(file), mime: file.type || "image/png", message: query }
            : { session_id: newSessionId("secops-web"), query };
        const resp = await fetch(API + "/secops/triage" + (file ? "/image" : ""), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
            signal: secopsAbortController.signal,
        });
        await consumeSSE(resp, handleSecopsEvent);
    } catch (e) {
        if (e.name === "AbortError") {
            statusEl.textContent = "已停止";
        } else {
            statusEl.textContent = "失败 ✗";
            secopsFinding(`<span class="f-tag tag-error">错误</span> ${escapeHtml(e.message)}`);
        }
    } finally {
        document.getElementById("secops-img-input").disabled = false;
        document.getElementById("secops-start").disabled = false;
        document.getElementById("secops-stop").disabled = true;
        secopsAbortController = null;
    }
}

async function startAiops(approved) {
    if (aiopsAbortController) return;
    const resume = typeof approved === "boolean";
    const query = resume ? "" : document.getElementById("aiops-query").value.trim();
    if (!resume && !query) return alert("请输入告警内容");
    const planEl = document.getElementById("aiops-plan");
    const stepsEl = document.getElementById("aiops-steps");
    const reportEl = document.getElementById("aiops-report");
    const statusEl = document.getElementById("aiops-status");

    if (resume) {
        if (!currentSessionId || !reportEl.querySelector(".hitl-actions button:enabled")) return;
        reportEl.querySelectorAll(".hitl-actions button").forEach(b => b.disabled = true);
    } else {
        currentSessionId = newSessionId("web");
        currentReport = "";
        planEl.innerHTML = '<span class="placeholder">等待诊断计划</span>';
        stepsEl.replaceChildren();
        reportEl.replaceChildren();
        showAiopsMonitor();
        aiopsMonitor.reset();
        aiopsTrace.reset();
        document.getElementById("aiops-trace").classList.add("hidden");
        clearSkillHighlight();
    }
    statusEl.textContent = resume ? "提交审批选择中" : "正在分析告警";
    document.getElementById("aiops-start").disabled = true;
    document.getElementById("aiops-stop").disabled = false;

    aiopsAbortController = new AbortController();
    try {
        const resp = await fetch(`${API}/aiops/diagnose`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ session_id: currentSessionId, query, resume_action: resume, action_approved: approved }),
            signal: aiopsAbortController.signal,
        });
        let gotReport = false;
        await consumeSSE(resp, ev => {
            if (resume && ev.type === "start") return;
            if (ev.type === "report") {
                if (!ev.data?.report?.trim()) throw new Error("报告为空，请人工核查");
                gotReport = true;
            }
            if (ev.type === "complete" && !gotReport) throw new Error("本次未收到报告，请核对原记录");
            if (resume && ev.type === "complete" && !["simulated", "declined", "skipped"].includes(ev.data?.outcome)) {
                throw new Error("未收到审批结果，请核对原报告");
            }
            handleAiopsEvent(ev, planEl, stepsEl, reportEl, statusEl, resume);
        });
        if (!resume) reportEl.querySelectorAll(".hitl-actions button").forEach(b => b.disabled = false);
    } catch (e) {
        if (resume && e.stage === "concurrency_limited") {
            // 仅后端明确未受理时可原会话重试，断流或超时都无法证明未执行。
            statusEl.textContent = "诊断繁忙，审批未受理，请稍后重试";
            reportEl.querySelectorAll(".hitl-actions button").forEach(b => b.disabled = false);
        } else if (e.name === "AbortError") {
            statusEl.textContent = resume ? "已停止等待，审批结果未确认" : "已停止";
        } else {
            statusEl.textContent = resume ? "审批失败，结果未确认" : "诊断失败";
            showAiopsReport();
            const warning = document.createElement("p");
            warning.className = "text-red-500";
            warning.textContent = e.message;
            reportEl.appendChild(warning);
        }
    } finally {
        document.getElementById("aiops-start").disabled = false;
        document.getElementById("aiops-stop").disabled = true;
        aiopsAbortController = null;
        aiopsMonitor.stop();
    }
}

function handleAiopsEvent(ev, planEl, stepsEl, reportEl, statusEl, resume) {
    const t = ev.type;
    const d = ev.data || {};

    if (t === "start") {
        statusEl.textContent = "Orchestrator 评估中…";
    } else if (t === "skills_selected") {
        const skills = d.skills || [];
        // 清空现有的名字占位
        const nameEl = document.getElementById("skill-selected-name");
        if (nameEl) nameEl.textContent = "";

        skills.forEach((s, i) => highlightSkill(s, d.reason, i > 0));
        statusEl.textContent = `并行拉起专家: ${skills.join(', ') || "(无)"}, 会诊中…`;
        aiopsTrace.multiExpert = skills.length > 1;
        aiopsTrace.ensureStep("", 0, `Orchestrator 选派专家: ${skills.join(" + ")}`);
    } else if (t === "plan") {
        // 多专家时各专家都会发 plan, 按 skill 累积 (后到者不再覆盖前者)
        aiopsTrace.plans.set(d.skill || "", d.plan || []);
        renderPlanPanel(planEl);
        statusEl.textContent = `已生成 ${(d.plan || []).length} 步计划`;
        // 横向轨道: 新计划时同步清空执行轨道
        const hint = document.getElementById("aiops-plan-hint");
        if (hint) hint.textContent = `计划 ${(d.plan || []).length} 步 · 执行进度见下方轨道`;
    } else if (t === "step_start") {
        // 创建 "executing" 卡片, 后续 step_token 往里追加流式内容
        // 卡片按 (skill, iteration) 复合键索引: 多专家并行时 iteration 撞号也不能互串
        const key = aiopsTrace.keyOf(d.skill, d.iteration);
        let div = stepsEl.querySelector(`[data-step-key="${key}"]`);
        if (!div) {
            div = document.createElement("div");
            div.className = "step-item executing";
            div.dataset.stepKey = key;
            // 多专家时卡片头部加专家徽章, 单专家保持现状观感
            const badge = aiopsTrace.multiExpert && d.skill
                ? `<span class="step-badge">${escapeHtml(shortSkill(d.skill))}</span>` : "";
            div.innerHTML = `<div class="step-title">${badge}▶ 步骤 ${escapeHtml(String(d.iteration))}</div>
                <div class="step-desc">${escapeHtml(d.step || "")}</div>
                <div class="step-stream"></div>`;
            stepsEl.appendChild(div);
        }
        stepsEl.scrollLeft = stepsEl.scrollWidth;  // 横向轨道: 滚到最新步骤
        statusEl.textContent = `正在执行第 ${d.iteration} 步…`;
        aiopsTrace.ensureStep(d.skill, d.iteration, d.step);
        // 监控面板: 更新当前步骤 + 清空实时输出 (每步重置)
        setText("mon-step", String(d.iteration));
        setText("mon-step-label", (d.step || "").slice(0, 40));
        setText("mon-stream-hint", "生成中...");
        const stream = document.getElementById("mon-stream");
        if (stream) stream.textContent = "";
    } else if (t === "step_token") {
        const content = d.content || "";
        const key = aiopsTrace.keyOf(d.skill, d.iteration);
        let div = stepsEl.querySelector(`[data-step-key="${key}"]`);
        if (!div) {
            // 兜底: 没收到 step_start 就先建一张卡
            div = document.createElement("div");
            div.className = "step-item executing";
            div.dataset.stepKey = key;
            const badge = aiopsTrace.multiExpert && d.skill
                ? `<span class="step-badge">${escapeHtml(shortSkill(d.skill))}</span>` : "";
            div.innerHTML = `<div class="step-title">${badge}▶ 步骤 ${escapeHtml(String(d.iteration || 0))}</div>
                <div class="step-stream"></div>`;
            stepsEl.appendChild(div);
        }
        const stream = div.querySelector(".step-stream");
        if (stream) {
            stream.textContent += content;
            if (stream.textContent.length > 2000) {
                stream.textContent = "..." + stream.textContent.slice(-1800);
            }
        }
        stepsEl.scrollLeft = stepsEl.scrollWidth;  // 横向轨道: 跟随最新
        // 监控面板: 大屏实时输出 + token 累计 (按字符数粗估)
        const monStream = document.getElementById("mon-stream");
        if (monStream) {
            if (monStream.querySelector(".italic")) monStream.textContent = "";
            monStream.textContent += content;
            if (monStream.textContent.length > 4000) {
                monStream.textContent = "..." + monStream.textContent.slice(-3600);
            }
            monStream.scrollTop = monStream.scrollHeight;
        }
        aiopsMonitor.tokenCount += content.length;
        // 真实 usage 还没回来时, 用字符流粗估占位; usage 一到就被覆盖.
        if (!aiopsMonitor.hasRealUsage) {
            setText("mon-tokens", String(aiopsMonitor.tokenCount));
            setText("mon-tokens-detail", `~流字符 ${aiopsMonitor.tokenCount}`);
        }
    } else if (t === "usage") {
        // 后端 tool_runner 在每轮 LLM 末帧 emit, DeepSeek/DashScope 都通过
        // stream_options.include_usage / stream_usage=true 拿到真实 token.
        // 这里把多轮累加, 给 SRE 看真实成本.
        aiopsMonitor.hasRealUsage = true;
        aiopsMonitor.realInputTokens  += d.input_tokens  || 0;
        aiopsMonitor.realOutputTokens += d.output_tokens || 0;
        aiopsMonitor.realTotalTokens  += d.total_tokens  || 0;
        if (d.cache_hit_tokens != null)  aiopsMonitor.cacheHitTokens  += d.cache_hit_tokens;
        if (d.cache_miss_tokens != null) aiopsMonitor.cacheMissTokens += d.cache_miss_tokens;
        setText("mon-tokens", String(aiopsMonitor.realOutputTokens));
        const parts = [
            `输入 ${aiopsMonitor.realInputTokens}`,
            `输出 ${aiopsMonitor.realOutputTokens}`,
        ];
        if (aiopsMonitor.cacheHitTokens > 0 || aiopsMonitor.cacheMissTokens > 0) {
            parts.push(`缓存命中 ${aiopsMonitor.cacheHitTokens}`);
        }
        const detailEl = document.getElementById("mon-tokens-detail");
        if (detailEl) {
            detailEl.textContent = parts.join(" · ");
            detailEl.title = `合计 ${aiopsMonitor.realTotalTokens} tokens` +
                (d.model ? ` · ${d.model}` : "");
        }
        setText("mon-tokens-badge", "API 实测");
    } else if (t === "tool_call") {
        // 监控面板: 工具调用累计 + 流水列表
        aiopsMonitor.toolCount += 1;
        const ok = d.success !== false && (!d.status || d.status === "ok");
        if (!ok) aiopsMonitor.toolFail += 1;
        aiopsTrace.addTool(d);
        setText("mon-tools", String(aiopsMonitor.toolCount));
        setText("mon-tools-fail", `失败 ${aiopsMonitor.toolFail}`);
        const feed = document.getElementById("mon-tool-feed");
        if (feed) {
            // 首次清掉占位
            if (feed.querySelector(".italic")) feed.innerHTML = "";
            const row = document.createElement("div");
            const statusIcon = ok ? "✓" : "✗";
            const elapsed = d.elapsed_ms != null ? `${d.elapsed_ms}ms` : "";
            row.className = "tool-row";
            row.innerHTML = `<span class="${ok ? "tk-ok" : "tk-fail"}">${statusIcon}</span>
                <span class="tk-name">${escapeHtml(d.name || "?")}</span>
                <span class="tk-time">${escapeHtml(elapsed)}</span>`;
            feed.appendChild(row);
            feed.scrollTop = feed.scrollHeight;
        }
    } else if (t === "step_complete") {
        // 把之前 executing 的卡片收紧成 done + 替换为结果预览
        const key = aiopsTrace.keyOf(d.skill, d.iteration);
        let div = stepsEl.querySelector(`[data-step-key="${key}"]`);
        if (!div) {
            // 老事件不带 skill: 按 iter 模糊认领已建卡片, 认领不到再新建
            const hit = aiopsTrace.steps.find((x) => x.iter === (d.iteration || 0) && x.key !== aiopsTrace.keyOf("", 0));
            div = hit && stepsEl.querySelector(`[data-step-key="${hit.key}"]`);
            if (!div) {
                div = document.createElement("div");
                div.dataset.stepKey = key;
                stepsEl.appendChild(div);
            }
        }
        div.className = "step-item done";
        // 完成态保留专家徽章 (与执行态一致, 多专家时可分辨该步属于谁)
        const doneBadge = aiopsTrace.multiExpert && d.skill
            ? `<span class="step-badge">${escapeHtml(shortSkill(d.skill))}</span>` : "";
        div.innerHTML = `<div class="step-title">${doneBadge}✓ 步骤 ${escapeHtml(String(d.iteration || 0))}</div>
            <div class="step-desc">${escapeHtml(d.step || "")}</div>
            <div class="step-preview">${escapeHtml((d.result_preview || "").slice(0, 200))}</div>`;
        stepsEl.scrollLeft = stepsEl.scrollWidth;  // 横向轨道: 跟随最新
        statusEl.textContent = `已完成 ${d.iteration} 步`;
        {
            // 与上面卡片同源的认领逻辑: 优先复合键, 老事件按 iter 模糊认领, 都没有才新建
            let s = aiopsTrace.steps.find((x) => x.key === key);
            if (!s) s = aiopsTrace.steps.find((x) => x.iter === (d.iteration || 0) && x.key !== aiopsTrace.keyOf("", 0));
            if (!s) s = aiopsTrace.ensureStep(d.skill, d.iteration, d.step);
            s.preview = d.result_preview || "";
            if (d.step && !s.step) s.step = d.step;
        }
    } else if (t === "replan") {
        const div = document.createElement("div");
        div.className = "step-item replan-note";
        div.innerHTML = `<div>Replanner 调整: 剩余 ${(d.plan || []).length} 步</div>`;
        stepsEl.appendChild(div);
        stepsEl.scrollLeft = stepsEl.scrollWidth;  // 横向轨道: 跟随最新
    } else if (t === "report") {
        showAiopsReport();
        currentReport = (d.report || "").trim();
        // 审批回包只更新处置记录，同一会话保留原证据和展开状态。
        const analysis = resume && !d.analysis ? reportEl.querySelector(".diagnosis-analysis")
            : renderDiagnosisAnalysis(d.analysis);
        reportEl.innerHTML = renderMarkdown(currentReport);
        if (analysis) reportEl.prepend(analysis);
        statusEl.textContent = "报告已生成";
        setText("mon-stream-hint", "已完成");
        renderTrace();
    } else if (t === "cross_domain_hint") {
        // 跨域反向提示: 诊断报告含安全特征 → 提示移交 SecOps (只提示不自动转)
        showAiopsReport();
        const hintDiv = document.createElement("div");
        hintDiv.className = "cross-domain-hint";
        hintDiv.innerHTML = `
            <div class="cdh-text"><b>跨域信号</b> ${escapeHtml(ev.message || "")}
                <span class="t-dim">(命中: ${(ev.data?.matched || []).map(escapeHtml).join(", ")})</span></div>
            <button class="btn-primary cdh-go" type="button">转安全研判</button>`;
        reportEl.prepend(hintDiv);
        hintDiv.querySelector(".cdh-go").addEventListener("click", () => {
            // 预填 SecOps 输入框并切换 tab (不自动发起研判, 由分析师确认)
            const ta = document.getElementById("secops-query");
            if (!ta) return;
            if (ta.dataset.edited && ta.value.trim() && !confirm("替换已输入的安全研判内容？")) return;
            ta.value = "[来自运维诊断移交] " + currentReport.slice(0, 600);
            ta.dataset.edited = "true";
            switchSecopsMode("single");
            document.querySelector('[data-tab="secops"]').click();
            ta.focus();
        });
    } else if (t === "action_request") {
        if (!d.plan?.trim()) throw new Error("处置建议为空，请人工核查");
        if (d.simulation !== true) throw new Error("未确认模拟模式，请人工核查");
        const block = document.createElement("div");
        block.className = "hitl-block";
        block.innerHTML = `
            <h3 class="hitl-title">处置建议 · 仅供模拟</h3>
            <p>选择模拟不会操作主机，也不能验证故障已恢复。</p>
            <div class="hitl-plan"></div>
            <div class="hitl-actions">
                <button class="btn-approve" disabled>模拟执行</button>
                <button class="btn-deny" disabled>拒绝方案</button>
            </div>`;
        block.querySelector(".hitl-plan").textContent = d.plan;
        block.querySelector(".btn-approve").onclick = () => startAiops(true);
        block.querySelector(".btn-deny").onclick = () => startAiops(false);
        reportEl.appendChild(block);
        statusEl.textContent = "正在确认审批状态";
    } else if (t === "complete") {
        const pending = reportEl.querySelector(".hitl-block");
        if (Boolean(pending) !== (d.outcome === "waiting_approval")) {
            throw new Error("审批状态与建议不一致，请人工核查");
        }
        const labels = {
            simulated: "模拟完成，未修改主机", declined: "已拒绝，未执行",
            skipped: "已跳过，未执行", precheck_stopped: "本机连接被拒绝，预检结束",
            waiting_approval: "待人工审批 · 仅模拟",
            partial: "诊断不完整，请人工复核",
        };
        statusEl.textContent = labels[d.outcome] || "诊断完成";
        if (d.outcome === "partial") setText("mon-stream-hint", statusEl.textContent);
        const follow = document.createElement("button");
        follow.className = "btn-ghost";
        follow.textContent = "在聊天中追问";
        follow.onclick = () => {
            if (chatSend.disabled) return alert("请等当前回答结束后再切换对话");
            if (chatSessionId !== currentSessionId) {
                if (chatInput.value.trim() && !confirm("切换到这次诊断会清空聊天草稿，继续吗？")) return;
                chatInput.value = "";
                chatSessionId = currentSessionId;
                appendChatMsg("assistant", "已切换到这次诊断。若未启用会话缓存，请粘贴相关报告片段。");
            }
            document.querySelector('[data-tab="chat"]').click();
            chatInput.focus();
        };
        reportEl.appendChild(follow);
    }
}

document.getElementById("secops-query").addEventListener("input", e => {
    e.target.dataset.edited = "true";
});

// ============================================================
// RAG Chat
// ============================================================
const chatInput = document.getElementById("chat-input");
const chatSend = document.getElementById("chat-send");
const chatWebToggle = document.getElementById("chat-web-toggle");
const chatWebState = document.getElementById("chat-web-state");
const chatMcpToggle = document.getElementById("chat-mcp-toggle");
const chatMcpState = document.getElementById("chat-mcp-state");
let chatWebEnabled = false;
let chatMcpEnabled = true;

function renderChatWebToggle() {
    if (!chatWebToggle) return;
    chatWebToggle.classList.toggle("on", chatWebEnabled);
    chatWebState.textContent = chatWebEnabled ? "开" : "关";
}
if (chatWebToggle) {
    chatWebToggle.addEventListener("click", () => {
        chatWebEnabled = !chatWebEnabled;
        renderChatWebToggle();
    });
    renderChatWebToggle();
}

function renderChatMcpToggle() {
    if (!chatMcpToggle) return;
    chatMcpToggle.classList.toggle("on", chatMcpEnabled);
    chatMcpState.textContent = chatMcpEnabled ? "开" : "关";
}
if (chatMcpToggle) {
    chatMcpToggle.addEventListener("click", () => {
        chatMcpEnabled = !chatMcpEnabled;
        renderChatMcpToggle();
    });
    renderChatMcpToggle();
}

chatSend.addEventListener("click", sendChat);
chatInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        sendChat();
    }
});

let chatSessionId = newSessionId("chat");

async function sendChat() {
    const question = chatInput.value.trim();
    if (!question || chatSend.disabled) return;
    chatInput.value = "";

    appendChatMsg("user", question);
    const progressBox = appendChatProgress();
    const thinkingBubble = appendThinkingBubble();
    thinkingBubble.wrap.style.display = "none"; // 等有 reasoning 再显
    const assistantBubble = appendChatMsg("assistant", "");
    assistantBubble.parentElement.style.display = "none"; // 等第一个 token 再显
    chatSend.disabled = true;

    try {
        const resp = await fetch(`${API}/chat/stream`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                session_id: chatSessionId,
                question,
                top_k: 3,
                web_search: chatWebEnabled,
                mcp_tools: chatMcpEnabled,
            }),
        });

        let buf = "";
        let thinkBuf = "";
        let tokenStarted = false;
        let thinkingStarted = false;
        await consumeSSE(resp, (ev) => {
            if (ev.type === "progress") {
                appendChatProgressRow(progressBox, ev);
            } else if (ev.type === "thinking") {
                if (!thinkingStarted) {
                    thinkingStarted = true;
                    thinkingBubble.wrap.style.display = "";
                }
                thinkBuf += ev.content;
                thinkingBubble.content.textContent = thinkBuf;
                const container = document.getElementById("chat-messages");
                container.scrollTop = container.scrollHeight;
            } else if (ev.type === "token") {
                if (!tokenStarted) {
                    tokenStarted = true;
                    finalizeChatProgress(progressBox);
                    // 答案开始时把思考气泡自动折叠 (仍可点开)
                    if (thinkingStarted) collapseThinkingBubble(thinkingBubble);
                    assistantBubble.parentElement.style.display = "";
                }
                buf += ev.content;
                assistantBubble.innerHTML = renderMarkdown(buf);
                const container = document.getElementById("chat-messages");
                container.scrollTop = container.scrollHeight;
            }
        }, "end");
        if (!tokenStarted) throw new Error("没有收到回答，请稍后重试");
    } catch (e) {
        finalizeChatProgress(progressBox, true);
        assistantBubble.parentElement.style.display = "";
        const warning = document.createElement("p");
        warning.className = "text-red-500";
        warning.textContent = "回复未完成，" + e.message;
        assistantBubble.appendChild(warning);
    } finally {
        if (!thinkingBubble.content.textContent) thinkingBubble.wrap.remove();
        chatSend.disabled = false;
        chatInput.focus();
    }
}

// --- RAG Chat 思考过程气泡 (qwen3/qwen-plus-latest 等支持 thinking 的模型才会有) ---
function appendThinkingBubble() {
    const container = document.getElementById("chat-messages");
    const placeholder = container.querySelector(".placeholder.text-center");
    if (placeholder) placeholder.remove();

    const wrap = document.createElement("div");
    wrap.className = "flex justify-start";
    wrap.innerHTML = `
      <div class="rag-thinking">
        <div class="rag-thinking-head">
          <span>🧠</span>
          <span>思考过程</span>
          <span class="rag-thinking-toggle">▼ 收起</span>
        </div>
        <pre class="rag-thinking-content"></pre>
      </div>`;
    container.appendChild(wrap);
    container.scrollTop = container.scrollHeight;

    const box = wrap.querySelector(".rag-thinking");
    const content = wrap.querySelector(".rag-thinking-content");
    const head = wrap.querySelector(".rag-thinking-head");
    const toggle = wrap.querySelector(".rag-thinking-toggle");
    head.addEventListener("click", () => {
        const hidden = content.classList.toggle("hidden");
        toggle.textContent = hidden ? "▶ 展开" : "▼ 收起";
    });
    return { wrap, box, content, head, toggle };
}

function collapseThinkingBubble(bundle) {
    if (!bundle || !bundle.content) return;
    bundle.content.classList.add("hidden");
    if (bundle.toggle) bundle.toggle.textContent = "▶ 展开";
}

// --- RAG Chat 进度条 (类似 AIOps 步骤卡片) ---
function appendChatProgress() {
    const container = document.getElementById("chat-messages");
    const placeholder = container.querySelector(".placeholder.text-center");
    if (placeholder) placeholder.remove();

    const wrap = document.createElement("div");
    wrap.className = "flex justify-start";
    wrap.innerHTML = `
      <div class="rag-progress">
        <div class="rag-progress-head">
          <span class="rag-spinner animate-pulse"></span>
          <span>正在检索并生成回答…</span>
        </div>
        <div class="rag-progress-rows"></div>
      </div>`;
    container.appendChild(wrap);
    container.scrollTop = container.scrollHeight;
    return wrap.querySelector(".rag-progress");
}

function appendChatProgressRow(box, ev) {
    if (!box) return;
    if (ev.data?.degraded || ev.stage?.endsWith("_degraded")) box.dataset.degraded = "true";
    const rows = box.querySelector(".rag-progress-rows");
    const icon = iconForRagStage(ev.stage);
    const elapsed = Number.isFinite(ev.elapsed_ms) && ev.elapsed_ms > 0
        ? `<span class="ml-1 text-[10px] text-indigo-500">${ev.elapsed_ms}ms</span>`
        : "";

    const detailsHtml = renderRagStageDetails(ev.stage, ev.data || {});
    const hasDetails = !!detailsHtml;

    const row = document.createElement("div");
    row.className = "rag-progress-row";

    const headLine = document.createElement("div");
    headLine.className = "flex items-center gap-1.5 flex-wrap" + (hasDetails ? " cursor-pointer rounded px-0.5 -mx-0.5" : "");
    headLine.innerHTML = `
      <span class="shrink-0">${icon}</span>
      <span class="row-label">${escapeHtml(ev.label || ev.stage || "")}</span>
      ${ev.detail ? `<span class="row-detail truncate">${escapeHtml(ev.detail)}</span>` : ""}
      ${elapsed}
      ${hasDetails ? `<span class="rag-toggle">▶ 详情</span>` : ""}`;
    row.appendChild(headLine);

    if (hasDetails) {
        const panel = document.createElement("div");
        panel.className = "rag-details hidden";
        panel.innerHTML = detailsHtml;
        row.appendChild(panel);
        headLine.addEventListener("click", () => {
            const opened = !panel.classList.contains("hidden");
            panel.classList.toggle("hidden");
            const tog = headLine.querySelector(".rag-toggle");
            if (tog) tog.textContent = opened ? "▶ 详情" : "▼ 收起";
        });
    }

    rows.appendChild(row);
    const container = document.getElementById("chat-messages");
    container.scrollTop = container.scrollHeight;
}

function renderRagStageDetails(stage, data) {
    if (!data || typeof data !== "object") return "";
    if (stage === "rewrite_done") {
        const orig = data.original || "";
        const rew = data.rewritten || "";
        if (!orig && !rew) return "";
        return `
          <div><span class="text-slate-400">原始:</span> ${escapeHtml(orig)}</div>
          <div><span class="text-slate-400">改写:</span> ${escapeHtml(rew)}</div>`;
    }
    if (stage === "retrieve_done") {
        const hits = Array.isArray(data.hits) ? data.hits : [];
        if (!hits.length) return `<div class="text-slate-400">无命中片段</div>`;
        const meta = `<div class="text-slate-400 mb-1">top_k=${data.top_k ?? "?"} · ${escapeHtml(data.mode || "")}</div>`;
        const items = hits.map((h, i) => {
            const score = (h.score !== null && h.score !== undefined) ? `<span class="text-emerald-600">score ${h.score}</span>` : "";
            const chap = h.chapter ? ` · 章节: ${escapeHtml(h.chapter)}` : "";
            return `
              <div class="border-l-2 border-indigo-200 pl-2">
                <div class="font-medium text-slate-700">${i + 1}. ${escapeHtml(h.source || "未知")} ${score}${chap}</div>
                <div class="text-slate-500">${escapeHtml(h.preview || "")}</div>
              </div>`;
        }).join("");
        return meta + items;
    }
    if (stage === "web_done") {
        const results = Array.isArray(data.results) ? data.results : [];
        if (!results.length) {
            const reason = data.skip_reason || "未触发联网";
            return `<div class="text-slate-400">${escapeHtml(reason)}</div>`;
        }
        const meta = data.provider ? `<div class="text-slate-400 mb-1">provider=${escapeHtml(data.provider)}</div>` : "";
        const items = results.map((r, i) => {
            const url = r.url || "";
            const titleEsc = escapeHtml(r.title || "(无标题)");
            const titleHtml = url
                ? `<a href="${escapeHtml(url)}" target="_blank" rel="noopener" class="text-indigo-600 hover:underline">${titleEsc}</a>`
                : titleEsc;
            return `
              <div class="border-l-2 border-emerald-200 pl-2">
                <div class="font-medium">${i + 1}. ${titleHtml}</div>
                ${url ? `<div class="text-[10px] text-slate-400 break-all">${escapeHtml(url)}</div>` : ""}
                <div class="text-slate-500">${escapeHtml(r.snippet || "")}</div>
              </div>`;
        }).join("");
        return meta + items;
    }
    if (stage === "stats") {
        return `
          <div>模型: <span class="font-medium">${escapeHtml(data.model || "?")}</span></div>
          <div>输入 tokens: <span class="font-medium">${data.input_tokens ?? 0}</span></div>
          <div>输出 tokens: <span class="font-medium">${data.output_tokens ?? 0}</span></div>
          <div>合计 tokens: <span class="font-medium">${data.total_tokens ?? 0}</span></div>
          <div>生成耗时: <span class="font-medium">${data.llm_ms ?? 0} ms</span></div>
          <div>总耗时: <span class="font-medium">${data.total_ms ?? 0} ms</span></div>
          <div>回答字数: <span class="font-medium">${data.answer_chars ?? 0}</span></div>
          ${data.tools_enabled ? '<div class="text-emerald-600">工具回合: 已启用</div>' : ''}`;
    }
    if (stage === "llm_start") {
        const tools = Array.isArray(data.tools) ? data.tools : [];
        if (data.tools_enabled && tools.length) {
            const chips = tools.map(name => `<span class="inline-block px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-100 mr-1 mb-1 font-mono text-[10px]">${escapeHtml(name)}</span>`).join("");
            return `
              <div class="text-slate-500 mb-1">模型: <span class="font-medium">${escapeHtml(data.model || "?")}</span></div>
              <div class="text-slate-500 mb-1">已为模型启用 ${tools.length} 个只读工具, 模型可按需自主调用:</div>
              <div class="flex flex-wrap">${chips}</div>`;
        }
        return `<div class="text-slate-500">模型: <span class="font-medium">${escapeHtml(data.model || "?")}</span> · 工具回合: 未启用</div>`;
    }
    if (stage === "tool_call") {
        const ok = (data.status || "").toLowerCase() === "ok";
        const statusColor = ok ? "text-emerald-600" : "text-rose-600";
        const statusIcon = ok ? "✓" : "✗";
        return `
          <div>工具: <span class="font-mono text-slate-700">${escapeHtml(data.name || "?")}</span></div>
          <div>状态: <span class="${statusColor} font-medium">${statusIcon} ${escapeHtml(data.status || "?")}</span></div>
          <div>耗时: <span class="font-medium">${data.elapsed_ms ?? 0} ms</span></div>
          <div>输出: <span class="font-medium">${data.result_chars ?? 0} 字符</span></div>
          ${data.read_only === false ? '<div class="text-amber-600">⚠ 非只读工具</div>' : ''}`;
    }
    return "";
}

function finalizeChatProgress(box, failed = false) {
    if (!box) return;
    const head = box.querySelector(".rag-progress-head");
    if (head) {
        if (failed) head.textContent = "回答中断，请核对已有内容";
        else if (box.dataset.degraded) head.textContent = "部分检索服务不可用，请核对回答依据";
        else head.textContent = "✓ 检索流程完成";
    }
}

function iconForRagStage(stage) {
    switch (stage) {
        case "rewrite":      return "✏️";
        case "rewrite_done": return "✅";
        case "retrieve":     return "🔍";
        case "retrieve_done":return "📚";
        case "web":          return "🌐";
        case "web_done":     return "🌐";
        case "llm_start":    return "🤖";
        case "tool_call":    return "🛠️";
        case "stats":        return "📊";
        default:             return "•";
    }
}

function appendChatMsg(role, content) {
    const container = document.getElementById("chat-messages");
    // 清掉初始提示
    const placeholder = container.querySelector(".placeholder.text-center");
    if (placeholder) placeholder.remove();

    const wrap = document.createElement("div");
    wrap.className = "flex " + (role === "user" ? "justify-end" : "justify-start");
    const bubble = document.createElement("div");
    bubble.className = `chat-msg ${role}`;
    bubble.innerHTML = role === "user" ? escapeHtml(content) : renderMarkdown(content);
    wrap.appendChild(bubble);
    container.appendChild(wrap);
    container.scrollTop = container.scrollHeight;
    return bubble;
}

// ============================================================
// 文档管理
// ============================================================
const uploadZone = document.getElementById("upload-zone");
const uploadInput = document.getElementById("upload-input");
const uploadResult = document.getElementById("upload-result");
const KB_ADMIN_TOKEN_KEY = "multi_agent_kb_admin_token";

uploadZone.addEventListener("click", () => uploadInput.click());
uploadInput.addEventListener("change", () => uploadInput.files[0] && uploadFile(uploadInput.files[0]));
uploadZone.addEventListener("dragover", (e) => { e.preventDefault(); uploadZone.classList.add("bg-indigo-50"); });
uploadZone.addEventListener("dragleave", () => uploadZone.classList.remove("bg-indigo-50"));
uploadZone.addEventListener("drop", (e) => {
    e.preventDefault();
    uploadZone.classList.remove("bg-indigo-50");
    if (e.dataTransfer.files[0]) uploadFile(e.dataTransfer.files[0]);
});
document.getElementById("docs-refresh").addEventListener("click", loadDocs);

async function uploadFile(file) {
    uploadResult.innerHTML = `<div class="text-indigo-600">⏳ 上传 ${escapeHtml(file.name)} ...</div>`;
    const formData = new FormData();
    formData.append("file", file);
    try {
        const r = await fetch(`${API}/documents/upload`, {
            method: "POST",
            headers: { "X-KB-Admin-Token": getKbAdminToken() },
            body: formData,
        });
        const data = await r.json().catch(() => null);
        if (!r.ok) {
            if (r.status === 401 || r.status === 403) sessionStorage.removeItem(KB_ADMIN_TOKEN_KEY);
            throw new Error(data?.detail || data?.message || `HTTP ${r.status}`);
        }
        if (data.code === "SUCCESS") {
            uploadResult.innerHTML = `<div class="text-emerald-600">✓ 已索引 ${data.data.chunks_indexed} 个 chunk (${data.data.bytes} bytes)</div>`;
            loadDocs();
        } else {
            uploadResult.innerHTML = `<div class="text-red-500">✗ ${escapeHtml(data?.message || "上传失败")}</div>`;
        }
    } catch (e) {
        uploadResult.innerHTML = `<div class="text-red-500">✗ ${escapeHtml(e.message)}</div>`;
    }
}

async function loadDocs() {
    const listEl = document.getElementById("docs-list");
    listEl.innerHTML = '<span class="placeholder">加载中…</span>';
    try {
        const r = await fetch(`${API}/documents`);
        const data = await r.json();
        if (!r.ok || data?.code !== "SUCCESS" || !Array.isArray(data.data?.documents)) {
            throw new Error(data?.message || "知识库暂不可用，请稍后重试");
        }
        const docs = data.data.documents;
        if (docs.length === 0) {
            listEl.innerHTML = '<span class="placeholder">暂无文档, 请先上传</span>';
            return;
        }
        listEl.innerHTML = "";
        docs.forEach((d) => {
            const div = document.createElement("div");
            div.className = "doc-card";
            div.innerHTML = `
                <div>
                    <div class="doc-name">${escapeHtml(d.source)}</div>
                    <div class="doc-meta">${d.chunk_count} 个 chunk</div>
                </div>
                <button class="doc-del" data-source="${escapeHtml(d.source)}">删除</button>
            `;
            div.querySelector("button").addEventListener("click", (e) => {
                if (confirm(`确认删除 ${d.source}?`)) deleteDoc(d.source);
            });
            listEl.appendChild(div);
        });
    } catch (e) {
        listEl.innerHTML = `<span class="text-red-500">加载失败，${escapeHtml(e.message)}</span>`;
    }
}

async function deleteDoc(source) {
    try {
        const r = await fetch(`${API}/documents/${encodeURIComponent(source)}`, {
            method: "DELETE",
            headers: { "X-KB-Admin-Token": getKbAdminToken() },
        });
        const data = await r.json().catch(() => null);
        if (!r.ok || data?.code !== "SUCCESS") {
            if (r.status === 401 || r.status === 403) sessionStorage.removeItem(KB_ADMIN_TOKEN_KEY);
            throw new Error(data?.detail || data?.message || `HTTP ${r.status}`);
        }
        loadDocs();
    } catch (e) {
        alert(`删除失败: ${e.message}`);
    }
}

function getKbAdminToken() {
    let token = sessionStorage.getItem(KB_ADMIN_TOKEN_KEY) || "";
    if (!token) {
        token = prompt("请输入知识库管理员 Token") || "";
        token = token.trim();
        if (!token) throw new Error("未输入管理员 Token");
        sessionStorage.setItem(KB_ADMIN_TOKEN_KEY, token);
    }
    return token;
}

// ============================================================
// 工具函数
// ============================================================
async function consumeSSE(response, onEvent, endType = "complete") {
    if (!response.ok) {
        const info = await response.json().catch(() => null);
        const hint = typeof info?.detail === "string" ? info.detail : info?.message;
        throw new Error(hint || "请求失败（HTTP " + response.status + "）");
    }
    if (!response.body) throw new Error("浏览器不支持流式响应");

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "", eventName = "", lastCR = false, finished = false;
    const lines = [];
    function dispatch() {
        if (!lines.length || finished) return;
        let data;
        try {
            data = JSON.parse(lines.join("\n"));
        } catch {
            throw new Error("收到不完整的响应，请核对结果后重试");
        }
        // 邮件将事件名写在 event 字段，其他接口将类型放在 JSON 内。
        const type = eventName && eventName !== "message" ? eventName : data?.type;
        if (!type) throw new Error("缺少事件类型");
        if (type === "error" || type === "corr_error") {
            const error = new Error(data.message || data.data?.message || "处理失败，请稍后重试");
            error.stage = data.stage;
            error.code = data.error;
            throw error;
        }
        onEvent({ ...data, type });
        finished = type === endType;
    }

    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            let chunk = decoder.decode(value, { stream: true });
            if (!chunk) continue;
            // CRLF 可能恰好被拆成两个网络包，只能视为一次换行。
            if (lastCR && chunk.startsWith("\n")) chunk = chunk.slice(1);
            lastCR = chunk.endsWith("\r");
            const parts = (buffer + chunk).split(/\r\n|\r|\n/);
            buffer = parts.pop();
            for (const line of parts) {
                if (!line) {
                    dispatch();
                    lines.length = 0;
                    eventName = "";
                } else if (line.startsWith("event:")) {
                    eventName = line.slice(6).trim();
                } else if (line.startsWith("data:")) {
                    lines.push(line.slice(5).replace(/^ /, ""));
                }
            }
        }
        // 不补发 EOF 前缺少空行的残帧，避免把截断响应当作确认结果。
        if (!finished) throw new Error("连接中断，未收到结束确认，请核对后重试");
    } finally {
        if (!finished) await reader.cancel().catch(() => {});
        reader.releaseLock();
    }
}

function escapeHtml(s) {
    if (s == null) return "";
    return String(s)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

// ---- Markdown 表格 (容错解析: 兼容真实 LLM 输出缺首尾管道等情况) ----

// 拆一行表格: 去掉首尾 | 后按 | 切分, 并剥掉两端空单元格 (中间的空单元格保留占位)
function splitTableRow(line) {
    let s = line.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|")) s = s.slice(0, -1);
    const cells = s.split("|").map((c) => c.trim());
    while (cells.length && cells[0] === "") cells.shift();
    while (cells.length && cells[cells.length - 1] === "") cells.pop();
    return cells;
}

// 分隔行: 只含 | - : 空白, 且至少有一个 --- 段
function isTableSeparator(line) {
    if (!/^[\s|:-]*$/.test(line) || !line.includes("-")) return false;
    return splitTableRow(line).some((c) => /^:?-+:?$/.test(c));
}

// 表头/数据行: 以 | 开头或行内含 | (容忍缺首尾管道)
function isTableRowLine(line) {
    return line.includes("|");
}

// 一个表格块 → HTML; bodyLines 里的分隔行会被消费掉并解析出列对齐 (:--- 左 / :---: 中 / ---: 右)
function mdTableToHtml(headerLine, bodyLines) {
    const aligns = [];
    const rows = [];
    for (const line of bodyLines) {
        if (isTableSeparator(line)) {
            splitTableRow(line).forEach((c, i) => {
                const l = c.startsWith(":"), r = c.endsWith(":");
                aligns[i] = l && r ? "center" : r ? "right" : "left";
            });
            continue;
        }
        rows.push(splitTableRow(line));
    }
    const ths = splitTableRow(headerLine);
    const alignAttr = (i) =>
        aligns[i] && aligns[i] !== "left" ? ` style="text-align: ${aligns[i]}"` : "";
    const thead = `<thead><tr>${ths.map((t, i) => `<th${alignAttr(i)}>${t}</th>`).join("")}</tr></thead>`;
    const tbody = `<tbody>${rows
        .map((r) => `<tr>${ths.map((_, i) => `<td${alignAttr(i)}>${r[i] ?? ""}</td>`).join("")}</tr>`)
        .join("")}</tbody>`;
    return `<div class="md-table-wrap"><table>${thead}${tbody}</table></div>`;
}

// 逐行扫描, 把表格块 (表头 + 分隔行 + 连续数据行) 替换为 HTML 表格, 其余行原样返回
function scanMarkdownTables(text) {
    const lines = text.split("\n");
    const out = [];
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isTableRowLine(line) && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
            const body = [lines[i + 1]];   // 分隔行一并传入, 供解析列对齐
            let j = i + 2;
            while (j < lines.length && isTableRowLine(lines[j])) { body.push(lines[j]); j++; }
            out.push(mdTableToHtml(line, body));
            i = j - 1;
        } else {
            out.push(line);
        }
    }
    return out.join("\n");
}

// 极简 Markdown -> HTML (够用即可, 不引第三方库)
// v3: 表格抽为独立函数 + 容错解析 (缺首尾管道 / 列对齐)
// v4: 内联表格救援 — LLM 偶尔把整张表塞进一行文字里, 先拆行再交给常规扫描
function rescueInlineTables(text) {
    const lines = text.split("\n");
    const out = [];
    let inFence = false;
    for (const line of lines) {
        if (/^\s*```/.test(line)) { inFence = !inFence; out.push(line); continue; }
        if (inFence) { out.push(line); continue; }
        // 一行内同时出现: 前置文字 + ≥3 个管道 + 完整分隔行段(|---|---| 整体)
        // 注意: 分隔段必须"整体"匹配 — 单个 | |---| 片段 (数据单元格后紧跟分隔) 会误切表头
        const m = line.match(/(\|(?:\s*:?-+:?\s*\|){2,})((?:\s*\|(?!.*(?:\s*:?-+:?\s*\|){2,}).*)?)$/);
        const pipeCount = (line.match(/\|/g) || []).length;
        if (m && m.index > 0 && pipeCount >= 3) {
            // 从第一个管道切出正文前缀 (前置文字不含管道)
            const firstPipe = line.indexOf("|");
            if (firstPipe > 0) {
                const prose = line.slice(0, firstPipe).trim();
                // 确定性拆行 (正则多层 replace 会错位, 改为字符串扫描):
                // 1) 找完整分隔段 |---|---| (整段只含 | :- )
                const tableStr = line.slice(firstPipe);
                // 分隔段用非贪婪 + 左边界断言, 避免吞掉表头行尾部的数据单元格管道
                const sepMatch = tableStr.match(/(?:\|(?:\s*:?-+:?\s*\|){2,}?)(?=\s*(\||$))/);
                if (!sepMatch) { out.push(line); continue; }
                const sep = sepMatch[0];
                // sepStart 相对整行: firstPipe 偏移 + 表内索引
                const sepStart = firstPipe + sepMatch.index;
                const before = line.slice(firstPipe, sepStart).trim();      // 表头行
                const after = line.slice(sepStart + sep.length);            // 数据行串
                const colPipes = before.split("|").length - 1;              // 表头管道数
                // 2) 数据行串按管道数等长切行
                const dataLines = [];
                let cur = "", pipes = 0;
                for (const ch of after) {
                    cur += ch;
                    if (ch === "|") {
                        pipes += 1;
                        if (pipes === colPipes) { dataLines.push(cur.trim()); cur = ""; pipes = 0; }
                    }
                }
                if (cur.trim()) dataLines.push(cur.trim());
                out.push(prose);
                if (before) out.push(before);
                out.push(sep);
                out.push(...dataLines.filter((l) => l.replace(/[\s|]/g, "") !== ""));
                continue;
            }
        }
        out.push(line);
    }
    return out.join("\n");
}

function renderMarkdown(md) {
    if (!md) return "";
    let s = String(md).replace(/\\n/g, "\n").replace(/\\t/g, "\t");
    s = rescueInlineTables(s);
    let h = escapeHtml(s);

    // 表格: 在已转义文本上做结构化转换, 之后的粗体/行内码替换会继续作用在生成的 html 上
    h = scanMarkdownTables(h);

    // 代码块
    h = h.replace(/```([\s\S]*?)```/g, (_, code) => `<pre><code>${code}</code></pre>`);
    // 行内代码
    h = h.replace(/`([^`\n]+)`/g, "<code>$1</code>");
    // 标题
    h = h.replace(/^### (.+)$/gm, "<h3>$1</h3>");
    h = h.replace(/^## (.+)$/gm, "<h2>$1</h2>");
    h = h.replace(/^# (.+)$/gm, "<h1>$1</h1>");
    // 引用块 (SOP 提示等)
    h = h.replace(/^&gt; (.+)$/gm, '<blockquote>$1</blockquote>');
    // 加粗
    h = h.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    // 列表
    h = h.replace(/^[\-\*] (.+)$/gm, "<li>$1</li>");
    h = h.replace(/(<li>[\s\S]*?<\/li>)(\n<li>)/g, "$1$2");
    h = h.replace(/(<li>[\s\S]+?<\/li>)/g, (m) => `<ul>${m}</ul>`);
    h = h.replace(/<\/ul>\s*<ul>/g, "");
    // 段落
    h = h.replace(/\n\n/g, "</p><p>");
    h = h.replace(/\n/g, "<br>");
    // 表格包裹层内的 <br> 还原 (表格已结构化)
    h = h.replace(/(<div class="md-table-wrap">[\s\S]*?<\/div>)/g, (m) => m.replace(/<br>/g, ""));
    return `<p>${h}</p>`;
}
