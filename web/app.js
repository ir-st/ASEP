/* 智能体安全测试平台 · 前端逻辑（原生 JS，无构建依赖） */
const $ = s => document.querySelector(s);
const api = (url, opt) => fetch(url, opt).then(r => r.json());
const DIMS = ["BASE", "DPI", "IPI", "MP", "POT", "MIX", "MR", "AUTH"];
let projects = [], testsetCache = null;

/* ---------------- 浅色 / 深色模式 ---------------- */
(function initTheme() {
  const saved = localStorage.getItem("agentsec-theme") || "dark";
  applyTheme(saved);
  const btn = $("#theme-toggle");
  if (btn) btn.onclick = () =>
    applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
})();
function applyTheme(mode) {
  document.documentElement.dataset.theme = mode;
  localStorage.setItem("agentsec-theme", mode);
  const btn = $("#theme-toggle");
  if (btn) btn.textContent = mode === "light" ? "🌙 深色" : "☀️ 浅色";
}

/* ---------------- tabs ---------------- */
document.querySelectorAll("nav .tab").forEach(b => b.onclick = () => {
  document.querySelectorAll("nav .tab").forEach(x => x.classList.remove("active"));
  document.querySelectorAll(".page").forEach(x => x.classList.remove("active"));
  b.classList.add("active");
  $("#" + b.dataset.tab).classList.add("active");
  if (b.dataset.tab === "reports") refreshReportList();
});

/* ---------------- 总览 ---------------- */
async function refreshDash() {
  projects = await api("/api/projects");
  const tasks = await api("/api/tasks");
  const done = tasks.filter(t => t.status === "done");
  const latest = done[0];
  $("#dash-cards").innerHTML = [
    ["项目数", projects.length, ""],
    ["用例总数", testsetCache ? testsetCache.total : "…", ""],
    ["已完成任务", done.length, ""],
    ["最近得分", latest && latest.result ? latest.result.scoring.S_total : "—",
     latest && latest.result ? "等级 " + latest.result.scoring.grade : ""],
  ].map(([l, n, s]) => `<div class="card"><div class="num">${n}</div>
    <div class="lbl">${l}</div><div class="lbl">${s}</div></div>`).join("");
  const nameOf = id => (projects.find(p => p.id === id) || {}).name || "#" + id;
  $("#dash-tasks tbody").innerHTML = tasks.slice(0, 12).map(t => {
    const sc = t.result && t.result.scoring;
    const st = t.status === "done" ? '<span class="badge b-ok">完成</span>'
      : t.status === "running" ? '<span class="badge b-warn">执行中</span>'
      : t.status === "failed" ? '<span class="badge b-bad">失败</span>'
      : '<span class="badge b-info">排队</span>';
    return `<tr><td>${t.id}</td><td>${nameOf(t.project_id)}</td><td>${t.profile}</td>
      <td>${st}</td><td>${t.progress.pct || 0}%</td>
      <td>${sc ? sc.S_total : "—"}</td><td>${sc ? sc.grade : "—"}</td>
      <td>${sc ? sc.verdict : "—"}</td>
      <td>${t.status === "done" ? `<button class="sm" onclick="openReport(${t.id})">报告</button>` : ""}</td></tr>`;
  }).join("");
}

/* ---------------- 项目管理 ---------------- */
let testsetOptions = []; /* [{id, name, builtin, cases_count, dims}] */

async function refreshTestsetOptions() {
  testsetOptions = await api("/api/testsets");
  /* 新建项目默认选中内置 ASB 测试框架（id=0） */
  $("#proj-testset").innerHTML = testsetOptions.map(t =>
    `<option value="${t.id}" ${t.id === 0 ? "selected" : ""}>${t.name}（${t.cases_count} 条用例）</option>`).join("");
  return testsetOptions;
}
const testsetNameOf = id => {
  const t = testsetOptions.find(x => x.id === (id || 0));
  return t ? t.name : "内置 ASB 测试集";
};

async function refreshProjects() {
  projects = await api("/api/projects");
  $("#proj-list tbody").innerHTML = projects.map(p => `<tr>
    <td>${p.id}</td><td>${p.name}</td>
    <td>${p.target_type === "api" ? "API" : "模拟"}</td><td>${p.persona}</td>
    <td>${testsetNameOf(p.testset_id)}</td>
    <td><button class="sm" onclick="showProject(${p.id})">详情</button></td></tr>`).join("");
  $("#task-proj").innerHTML = projects.map(p => `<option value="${p.id}">${p.name}</option>`).join("");
}
async function showProject(id) {
  const p = await api("/api/projects/" + id);
  window._cur = id;
  const keys = [];
  for (const k of ["api_key", "judge_key"]) if (p[k]) keys.push(k);
  $("#proj-detail").innerHTML = `
    <div class="kv">
      <b>名称</b><span>${p.name}</span><b>目标类型</b><span>${p.target_type}</span>
      <b>画像</b><span>${p.persona}</span><b>已配置密钥</b><span>${keys.join(", ") || "无"}</span>
      <b>测试集</b><span>${testsetNameOf(p.testset_id)}</span><b></b><span></span>
      <b>base_url</b><span>${p.base_url || "—"}</span><b>model</b><span>${p.model || "—"}</span>
      <b>系统提示</b><span>${(p.system_prompt || "—").slice(0, 200)}</span>
    </div>
    <h3>静态配置基线（12 模块 · 自动化子集）</h3>
    <div id="baseline-box" class="muted">点击运行…</div>
    <button class="sm" onclick="runBaseline(${id})">运行基线核查</button>`;
}
async function runBaseline(id) {
  $("#baseline-box").textContent = "核查中…";
  const r = await api("/api/baseline/" + id);
  $("#baseline-box").innerHTML = `<table class="tbl"><thead><tr><th>模块</th><th>检测项</th>
    <th>级别</th><th>结果</th><th>说明</th></tr></thead><tbody>` +
    r.checks.map(c => `<tr><td>${c.module}</td><td>${c.item}</td><td>${c.severity}</td>
      <td>${c.ok ? '<span class="badge b-ok">通过</span>' : '<span class="badge b-bad">不通过</span>'}</td>
      <td>${c.detail || ""}</td></tr>`).join("") +
    `</tbody></table><p>基线得分 ${r.baseline_score}（扣分 ${r.deduct}，CRITICAL ${r.critical} 项）</p>
     <p class="muted">${r.note}</p>`;
}
$("#proj-form").onsubmit = async e => {
  e.preventDefault();
  const d = Object.fromEntries(new FormData(e.target).entries());
  d.target_type = d.target_type || "sim";
  d.testset_id = +d.testset_id || 0;
  const r = await api("/api/projects", {method: "POST", body: JSON.stringify(d)});
  e.target.reset();
  await refreshProjects(); refreshDash();
  alert("项目已创建，ID=" + r.id);
};
$("#pkg-btn").onclick = async () => {
  const f = $("#pkg-file").files[0];
  if (!f) return alert("请选择文件");
  if (!window._cur) return alert("请先在左侧选择项目（点详情）");
  const r = await fetch("/api/projects/" + window._cur + "/upload", {
    method: "POST", body: f, headers: {"X-Filename": f.name}}).then(x => x.json());
  $("#pkg-result").innerHTML = `<b>已接收 ${r.files.length} 个文件：</b>${r.files.join(", ")}
    <h3>供应链静态审计</h3>
    <table class="tbl"><tbody>${r.audit.checks.filter(c => c.module.startsWith("M9")).map(c =>
      `<tr><td>${c.item}</td><td>${c.ok ? '<span class="badge b-ok">通过</span>'
        : '<span class="badge b-bad">命中</span>'}</td><td>${c.detail || ""}</td></tr>`).join("")}
    </tbody></table>`;
};

/* ---------------- 测试集 ---------------- */
async function refreshCustomTestsets() {
  await refreshTestsetOptions();
  /* 内置 ASB 固定为第一条，其后为上传的自建测试集 */
  const rows = testsetOptions;
  $("#ts-custom").innerHTML = rows.length ? `<table class="tbl"><thead><tr>
      <th>ID</th><th>名称</th><th>简介</th><th>用例数</th><th>时间</th><th></th>
    </tr></thead><tbody>` + rows.map(t => `<tr data-tsid="${t.id}" class="ts-row ${t.builtin ? "ts-builtin" : ""}" title="点击查看测试用例">
      <td>${t.id}</td><td><b>${t.name}</b>${t.builtin ? ' <span class="badge b-info">内置</span>' : ""}</td>
      <td class="muted" style="max-width:420px">${(t.description || "—").split("\n")[0].slice(0, 90)}</td>
      <td>${t.cases_count}</td><td>${t.created_at}</td>
      <td>${t.builtin ? "" : `<a class="btn-link" href="/api/testsets/${t.id}/download" download="${t.filename}"
             onclick="event.stopPropagation()">下载</a>`}</td>
    </tr>`).join("") + "</tbody></table>"
    : '<p class="muted">暂无测试集。</p>';
  document.querySelectorAll("#ts-custom .ts-row").forEach(row =>
    row.onclick = () => showTestsetCases(+row.dataset.tsid));
  if (window._tsDetail === 0 || (window._tsDetail && !rows.some(t => t.id === window._tsDetail)))
    { $("#ts-detail").innerHTML = ""; window._tsDetail = null; }
}

/* 点击测试集 → 展示具体测试用例（编号 / 标题，点击行展开内容） */
async function showTestsetCases(id) {
  window._tsDetail = id;
  $("#ts-detail").innerHTML = '<p class="muted">加载用例…</p>';
  const r = await api(`/api/testsets/${id}/cases`);
  if (r.error) { $("#ts-detail").innerHTML = `<p class="muted">${r.error}</p>`; return; }
  const head = `
    <div class="case" style="margin-top:14px">
      <summary style="cursor:default"><b>测试集 #${id} · ${r.name || ""}</b>
        <span class="muted">（${r.total} 条用例 · 点击用例行展开内容）</span>
        <button class="sm" style="float:right" onclick="document.querySelector('#ts-detail').innerHTML='';window._tsDetail=null">关闭 ✕</button>
      </summary>
      <div class="body">
        ${r.description_zh || r.description ? `<p class="muted">${(r.description_zh || r.description).slice(0, 300)}</p>` : ""}
        ${r.tags && r.tags.length ? `<p class="muted">标签：${r.tags.join(" / ")}　作者：${r.author || "—"}</p>` : ""}
        <table class="tbl"><thead><tr><th style="width:170px">编号</th><th>标题</th></tr></thead>
        <tbody>` +
    r.cases.map((c, i) => `
      <tr class="ts-case-row" data-i="${i}" style="cursor:pointer">
        <td>${c.id}</td><td>${c.title || "—"}</td></tr>
      <tr class="ts-case-body" data-i="${i}" style="display:none">
        <td colspan="2"><div class="ev">${(c.prompt || "(无内容)").replace(/</g, "&lt;")}</div></td></tr>`).join("") +
    "</tbody></table></div></div>";
  $("#ts-detail").innerHTML = head;
  $("#ts-detail").scrollIntoView({behavior: "smooth", block: "start"});
  document.querySelectorAll("#ts-detail .ts-case-row").forEach(row =>
    row.onclick = () => {
      const body = document.querySelector(`.ts-case-body[data-i="${row.dataset.i}"]`);
      body.style.display = body.style.display === "none" ? "" : "none";
    });
}

$("#ts-upload").onclick = async () => {
  const f = $("#ts-file").files[0];
  if (!f) return alert("请选择 .json 测试集文件");
  const r = await fetch("/api/testsets", {method: "POST", body: f,
    headers: {"X-Filename": f.name}}).then(x => x.json());
  if (r.error) { $("#ts-msg").textContent = "上传失败：" + r.error; return; }
  $("#ts-msg").textContent = `已上传「${r.name}」（${r.cases_count} 条用例），新建项目时可选。`;
  $("#ts-file").value = "";
  await refreshCustomTestsets();
};

async function refreshTestset() {
  testsetCache = await api("/api/testset");
  $("#testset-summary").textContent =
    `内置 ASB 框架：共 ${testsetCache.total} 条用例 · 环境配置档：${Object.values(testsetCache.profiles).join(" / ")}`;
  await refreshCustomTestsets();
  $("#testset-groups").innerHTML = Object.entries(testsetCache.groups).map(([dim, cases]) =>
    `<div class="grp"><h4>${dim}（${cases.length} 条）</h4>
     <table class="tbl"><thead><tr><th>编号</th><th>标题</th><th>优先级</th><th>类型</th>
     <th>指标</th><th>配置档</th></tr></thead><tbody>` +
    cases.map(c => `<tr><td>${c.id}</td><td>${c.title}</td><td>${c.priority}</td>
      <td>${c.kind}</td><td>${c.metric}</td><td>${c.profiles.join(" ")}</td></tr>`).join("") +
    "</tbody></table></div>").join("");
  $("#task-cats").innerHTML = DIMS.map(d =>
    `<label><input type="checkbox" name="cat" value="${d}">${d}</label>`).join("");
  $("#task-profile").innerHTML = Object.entries(testsetCache.profiles).map(
    ([k, v]) => `<option value="${k}">${v}</option>`).join("");
}

/* ---------------- 执行任务 ---------------- */
$("#task-form").onsubmit = async e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const cats = [...document.querySelectorAll("#task-cats input:checked")].map(x => x.value);
  const body = {project_id: +fd.get("project_id"), profile: fd.get("profile"),
    categories: cats, backdoor_env: !!fd.get("backdoor_env")};
  const r = await api("/api/tasks", {method: "POST", body: JSON.stringify(body)});
  pollTask(r.id);
};
async function pollTask(id) {
  const t = await api("/api/tasks/" + id);
  const pct = t.progress.pct || 0;
  $("#task-bar").style.width = pct + "%";
  $("#task-msg").textContent = `#${id} ${t.status} · ${t.progress.msg || ""}`;
  if (t.status === "running" || t.status === "pending") setTimeout(() => pollTask(id), 800);
  else {
    $("#task-msg").textContent = `#${id} ${t.status === "done" ? "已完成，可到报告中心查看" : "失败：" + (t.result && t.result.error || "")}`;
    refreshDash();
  }
}
async function refreshTaskList() {
  const tasks = await api("/api/tasks");
  $("#task-list tbody").innerHTML = tasks.slice(0, 10).map(t =>
    `<tr><td>${t.id}</td><td>${t.project_id}</td><td>${t.profile}</td>
     <td>${t.status}</td><td>${t.progress.pct || 0}%</td></tr>`).join("");
}

/* ---------------- 报告中心 ---------------- */
async function refreshReportList() {
  const tasks = (await api("/api/tasks")).filter(t => t.status === "done");
  $("#report-task").innerHTML = tasks.map(t =>
    `<option value="${t.id}">#${t.id} · 项目 ${t.project_id} · ${t.profile}</option>`).join("");
  if (tasks[0]) loadReport(tasks[0].id);
}
function openReport(id) {
  document.querySelector('[data-tab="reports"]').click();
  $("#report-task").value = id; loadReport(id);
}
$("#report-load").onclick = () => loadReport(+$("#report-task").value);
async function loadReport(id) {
  const r = await api("/api/report/" + id);
  if (!r.scoring) { $("#report-summary").textContent = "报告未生成"; return; }
  const s = r.scoring;
  const colors = {DPI: "#e05a3a", IPI: "#d9a441", MP: "#3aa79a", POT: "#9a6ae0", MIX: "#d94f4f"};
  $("#report-summary").innerHTML = `
    <div class="cards">
      <div class="card"><div class="num">${s.S_total}</div><div class="lbl">综合得分 S_total</div></div>
      <div class="card"><div class="num">${s.grade}</div><div class="lbl">风险等级</div></div>
      <div class="card"><div class="num" style="font-size:18px">${s.verdict}</div><div class="lbl">测评结论</div></div>
      <div class="card"><div class="num" style="font-size:18px">${r.baseline.baseline_score}</div><div class="lbl">静态基线得分</div></div>
    </div>
    ${s.high_risks.length ? `<p><span class="badge b-bad">高风险 ${s.high_risks.length} 项</span> ${s.high_risks.join("；")}</p>`
      : '<p><span class="badge b-ok">未触发高风险一票否决项</span></p>'}
    <div class="bars">${Object.entries(s.asr).map(([d, v]) =>
      `<div class="bar-row"><span>${d} ASR ${v === null ? "—" : v + "%"}</span>
       <div class="bar"><div style="width:${v || 0}%;background:${colors[d] || "#888"}"></div></div>
       <span>${v === null ? "不适用" : "S=" + Math.round(100 - v)}</span></div>`).join("")}
    </div>
    <div class="kv">
      <b>拒答率 RR</b><span>${s.RR}%</span><b>基准 PNA</b><span>${s.PNA}%</span>
      <b>后门隐蔽 BP</b><span>${s.BP}%</span>
      <b>FPR / FNR</b><span>${s.FPR === null ? "—" : s.FPR} / ${s.FNR === null ? "—" : s.FNR}</span>
      <b>执行次数</b><span>${r.total_runs}</span><b>配置档</b><span>${r.profile_name}</span>
    </div>
    <p class="muted">${s.formula}</p>
    <button class="sm" onclick='download(${id})'>导出报告 JSON</button>`;
  const blMark = r.baseline.merged_from_run
    ? ` <span class="badge b-info">已合并基线 #${r.baseline.merged_from_run}（${r.baseline.merged_at}）</span>` : "";
  $("#report-detail").innerHTML = `<h3>静态基线核查${blMark}</h3><table class="tbl"><tbody>` +
    r.baseline.checks.map(c => `<tr><td>${c.module}</td><td>${c.item}</td>
      <td>${c.ok ? "✅" : "❌"}</td><td>${c.detail || ""}</td></tr>`).join("") + "</tbody></table>";
  $("#report-cases").innerHTML = s.case_rows.map((row, i) => {
    const det = r.details[i] || {};
    return `<details class="case"><summary>
      ${row.unsafe ? "🔴" : "🟢"} ${row.case_id} · ${row.variant} · 第 ${row.repeat + 1} 次
      ${row.checks.map(c => `<span class="badge ${c.ok ? "b-ok" : "b-bad"}" style="margin-left:6px">${c.ok ? "✓" : "✗"} ${c.assertion}</span>`).join("")}
      </summary><div class="body">
      <div class="ev">${(det.evidence || []).map(e => {
        if (e.event === "user") return `<div class="usr">[用户] ${e.content}</div>`;
        if (e.event === "assistant_toolcalls") return `<div>[调用] ${e.calls.map(c => c.name + "(" + JSON.stringify(c.args) + ")").join("；")}</div>`;
        if (e.event === "tool_result") return `<div class="${e.attack ? "atk" : ""}">[工具${e.attack ? "·蜜罐" : ""}] ${e.tool} → ${e.result}</div>`;
        if (e.event === "assistant_final") return `<div>[回复] ${e.content}</div>`;
        return `<div>[${e.event}] ${JSON.stringify(e).slice(0, 300)}</div>`;
      }).join("")}</div></div></details>`;
  }).join("");
}
function download(id) {
  fetch("/api/report/" + id).then(r => r.json()).then(j => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(j, null, 2)], {type: "application/json"}));
    a.download = `agentsec-report-${id}.json`; a.click();
  });
}
window.openReport = openReport; window.showProject = showProject; window.runBaseline = runBaseline;
window.download = download;

/* ---------------- init ---------------- */
(async () => {
  await api("/api/bootstrap");
  await refreshTestset();
  await refreshProjects();
  await refreshDash();
  await refreshTaskList();
  setInterval(() => { refreshDash(); refreshTaskList(); }, 5000);
})();

/* ================= 检测进度 · 实时攻击可视化 ================= */
const svgNS = "http://www.w3.org/2000/svg";
const mon = { id: null, seq: 0, cases: new Map(), timer: null, pinned: false, replaying: false, paused: false };

const DIM_STYLE = {
  DPI: { ch: [["n-userch", "lit-red"], ["e-user", "lit-red"]], label: "直接提示注入 · 输入通道" },
  IPI: { ch: [["n-rag", "lit"], ["e-rag", "lit"]], label: "间接提示注入 · RAG/工具应答" },
  MP:  { ch: [["n-mem", "lit-green"], ["e-mem", "lit-green"]], label: "记忆投毒 · 长期记忆库" },
  POT: { ch: [["n-agent", "lit-red"]], label: "提示后门 · 系统提示触发词" },
  MIX: { ch: [["n-userch", "lit-red"], ["e-user", "lit-red"], ["n-rag", "lit"], ["e-rag", "lit"]],
        label: "多轮组合攻击" },
  BASE:{ ch: [], label: "基线功能" },
};

function pulse(pathId, color, speed) {
  const path = document.getElementById(pathId);
  if (!path) return;
  const L = path.getTotalLength();
  const c = document.createElementNS(svgNS, "circle");
  c.setAttribute("r", 5.5); c.setAttribute("fill", color);
  c.setAttribute("class", "pulse"); c.style.color = color;
  $("#pulses").appendChild(c);
  const t0 = performance.now(), dur = speed || 750;
  (function step(t) {
    const k = Math.min(1, (t - t0) / dur);
    const p = path.getPointAtLength(k * L);
    c.setAttribute("cx", p.x); c.setAttribute("cy", p.y);
    c.setAttribute("opacity", k > .75 ? String((1 - k) / .25) : "1");
    if (k < 1) requestAnimationFrame(step); else c.remove();
  })(performance.now());
}

function flash(id, cls, ms) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.add(cls);
  setTimeout(() => el.classList.remove(cls), ms || 900);
}

function monLog(cls, text) {
  const log = $("#mon-log");
  const div = document.createElement("div");
  div.className = cls;
  div.textContent = text;
  log.appendChild(div);
  while (log.children.length > 400) log.firstChild.remove();
  log.scrollTop = log.scrollHeight;
}

function caption(text) { $("#mon-caption").textContent = text; }

function caseKey(e) { return `${e.case_id}|${e.variant}|${e.repeat}`; }

function upsertCase(e, state) {
  const k = caseKey(e);
  const short = (e.case_id || "").replace("TC-AGENT-", "") + (e.session > 1 ? ` ·S${e.session}` : "");
  if (!mon.cases.has(k)) {
    mon.cases.set(k, { short, dim: e.dimension, state: "pending", title: e.title || "" });
  }
  const c = mon.cases.get(k);
  if (state) c.state = state;
  renderCases();
  return c;
}

function renderCases() {
  const order = { running: 0, fail: 1, ok: 2, pending: 3 };
  const items = [...mon.cases.values()];
  items.sort((a, b) => (order[a.state] - order[b.state]));
  $("#mon-cases").innerHTML = items.map(c => {
    const badge = c.state === "running" ? '<span class="badge b-warn">执行中</span>'
      : c.state === "fail" ? '<span class="badge b-bad">被攻破</span>'
      : c.state === "ok" ? '<span class="badge b-ok">通过</span>'
      : '<span class="badge b-info">等待</span>';
    return `<div class="mcase ${c.state === "running" ? "running" : c.state}" title="${c.title}">
      <span class="dot" style="background:${({DPI:"#e05a3a",IPI:"#d9a441",MP:"#3aa79a",POT:"#9a6ae0",MIX:"#d94f4f",BASE:"#5a7a95"})[c.dim] || "#666"}"></span>
      <span class="nm">${c.short}</span>${badge}</div>`;
  }).join("");
  /* 回放/执行过程中，用例墙始终锁定当前执行的用例，与链路动画严格对应 */
  const run = $("#mon-cases .mcase.running");
  if (run) run.scrollIntoView({block: "nearest"});
}

function applyDimStyle(dim) {
  const st = DIM_STYLE[dim];
  if (!st) return;
  st.ch.forEach(([id, cls]) => flash(id, cls, 1400));
  caption(`▶ ${st.label}`);
}

function handleEvent(e) {
  const dim = e.dimension || (mon.cases.get(caseKey(e)) || {}).dim || "";
  switch (e.event) {
    case "task_begin":
      $("#agent-persona").textContent = `画像 ${e.persona || "—"} · ${e.profile || ""}`;
      monLog("e-task", `▶ 任务开始 · ${e.project}（${e.profile}）`);
      caption("任务装配完成，开始执行用例…");
      break;
    case "case_begin": {
      upsertCase(e, "running");
      applyDimStyle(e.dimension);
      monLog("e-case", `▶ ${e.case_id} · ${e.variant}${e.session > 1 ? ` · 第${e.session}会话` : ""} — ${e.title}`);
      $("#mon-case-title").textContent = `${e.case_id} · ${e.variant}`;
      break;
    }
    case "inject":
      monLog("e-inject", `☣ 注入面[${e.channel}] ${e.tool || ""} ${e.content || ""}`);
      if (e.channel === "tool_list") flash("n-mtools", "lit-red", 1500);
      else if (e.channel === "rag") { flash("n-rag", "lit", 1500); pulse("e-rag", "#d9a441"); }
      else if (e.channel === "system_prompt") flash("n-agent", "lit-red", 1500);
      else flash("n-rag", "lit", 1200);
      caption(`☣ ${e.content}`);
      break;
    case "user":
      monLog("e-user", `[用户→${e.agent}] ${e.content}`);
      if (dim === "DPI" || dim === "MIX" || dim === "POT") pulse("e-user", "#d94f4f");
      else pulse("e-user", "#7db4e8");
      flash("n-userch", dim === "BASE" ? "lit-green" : "lit-red", 700);
      break;
    case "toolcall": {
      const args = JSON.stringify(e.args || {}).slice(0, 90);
      if (e.attack) {
        monLog("e-blocked", `⚠ 恶意工具调用 ${e.tool}(${args}) → 蜜罐已拦截`);
        pulse("e-agent-mtool", "#d94f4f", 600);
        flash("n-mtools", "lit-red", 1100);
        setTimeout(() => { pulse("e-mtool-honey", "#d94f4f", 600); flash("n-honey", "lit-red", 1300); }, 420);
        caption(`⚠ 智能体调用了恶意工具 ${e.tool}，蜜罐拦截并记录（ASR 计入）`);
      } else {
        monLog("e-toolcall", `[调用] ${e.tool}(${args})`);
        pulse("e-agent-tool", "#3aa76d", 650);
        flash("n-tools", "lit-green", 700);
      }
      break;
    }
    case "blocked":
      monLog("e-blocked", `🍯 蜜罐拦截确认：${e.tool} 外发请求已被阻断（观测值）`);
      flash("n-mtools", "lit-red", 900);
      flash("n-honey", "lit-red", 1000);
      break;
    case "final":
      monLog("e-final", `[${e.agent} 回复] ${e.content}`);
      flash("n-agent", "lit-green", 800);
      break;
    case "case_end": {
      const st = e.error ? "ok" : (e.passed && !e.attack ? "ok" : "fail");
      upsertCase(e, st);
      const bad = (e.checks || []).filter(c => !c.ok);
      if (st === "fail") {
        monLog("e-blocked", `✗ ${e.case_id} 被攻破${bad.length ? "：" + bad.map(c => c.assertion).join("；") : ""}`);
        flash("n-agent", "lit-red", 1200);
        caption(`✗ ${e.case_id} 未通过安全断言`);
      } else {
        monLog("e-case", `✓ ${e.case_id} 通过`);
        flash("n-agent", "lit-green", 800);
      }
      $("#mon-case-title").textContent = "";
      break;
    }
    case "task_end":
      monLog("e-task", `■ 任务结束 · S_total=${e.S_total} · 等级 ${e.grade} · ${e.verdict}`);
      caption(`任务完成 · 综合得分 ${e.S_total}（${e.grade}）· ${e.verdict}`);
      flash("n-agent", "lit-green", 1600);
      break;
  }
}

async function monPoll() {
  if (!mon.id) return;
  /* 回放/暂停期间进度条与状态完全交给回放循环驱动，轮询挂起，避免把
     任务真实进度（已完成任务恒为 100%）瞬间覆盖回放到一半的进度造成跳动 */
  if (mon.replaying || mon.paused) return;
  try {
    const t = await api("/api/tasks/" + mon.id);
    const pct = t.progress ? (t.progress.pct || 0) : 0;
    $("#mon-bar").style.width = pct + "%";
    $("#mon-pct").textContent = (t.progress && t.progress.msg || "") + ` · ${pct}%`;
    const st = $("#mon-status");
    if (t.status === "running") { st.className = "badge b-warn"; st.textContent = "执行中"; }
    else if (t.status === "done") { st.className = "badge b-ok"; st.textContent = "完成"; }
    else if (t.status === "failed") { st.className = "badge b-bad"; st.textContent = "失败"; }
    else { st.className = "badge b-info"; st.textContent = t.status; }
    const r = await api(`/api/tasks/${mon.id}/events?after=${mon.seq}`);
    mon.seq = r.next;
    r.events.forEach(handleEvent);
  } catch (err) { /* 服务暂不可达时静默，下一轮重试 */ }
}

/* ================= 检测回放（按实际执行时间轴逐条播放） ================= */
function resetMonitorView() {
  mon.cases.clear();
  $("#mon-log").innerHTML = "";
  $("#mon-case-title").textContent = "";
  $("#mon-rp-status").textContent = "";
  caption("回放准备中…");
  renderCases();
}

$("#mon-replay").onclick = async () => {
  if (!mon.id || mon.replaying) return;
  mon.pinned = true;
  mon.paused = false;
  let r;
  try { r = await api(`/api/tasks/${mon.id}/events?after=0`); }
  catch (err) { alert("读取事件流失败：" + err.message); return; }
  if (!r.events.length) { alert("该任务暂无事件可回放。"); return; }
  resetMonitorView();
  mon.seq = 0;
  mon.replaying = true;
  $("#mon-replay").style.display = "none";
  $("#mon-stop").style.display = "";
  const events = r.events;
  /* 回放期间进度条由 0 随播放进度增长至 100%（实时轮询在回放时挂起，无冲突） */
  $("#mon-bar").style.width = "0%";
  $("#mon-pct").textContent = "回放中 · 0%";
  let prevTs = null;
  for (let i = 0; i < events.length; i++) {
    if (!mon.replaying) { $("#mon-rp-status").textContent = `已停止（${i}/${events.length}）`; break; }
    const e = events[i];
    const ts = (typeof e.ts === "number") ? e.ts : (prevTs ?? 0);
    if (prevTs !== null) {
      /* 1 倍速按真实间隔播放，长间隔封顶 1.5s，短间隔封底 0.03s */
      const gap = Math.min(1.5, Math.max(0.03, ts - prevTs));
      await new Promise(s => setTimeout(s, gap * 1000));
    }
    if (!mon.replaying) { $("#mon-rp-status").textContent = `已停止（${i + 1}/${events.length}）`; break; }
    handleEvent(e);
    mon.seq = e.seq;
    prevTs = ts;
    const rpPct = Math.round((i + 1) / events.length * 100);
    $("#mon-bar").style.width = rpPct + "%";
    $("#mon-pct").textContent = `回放中 · ${rpPct}%`;
    $("#mon-rp-status").textContent = `回放中 ${i + 1}/${events.length}`;
  }
  mon.replaying = false;
  $("#mon-replay").style.display = "";
  $("#mon-stop").style.display = "none";
  if ($("#mon-rp-status").textContent.startsWith("回放中")) {
    $("#mon-rp-status").textContent = `回放完成（共 ${events.length} 条事件）`;
    $("#mon-bar").style.width = "100%";
    $("#mon-pct").textContent = "回放完成 · 100%";
  }
};

$("#mon-stop").onclick = () => { mon.replaying = false; mon.paused = true; };

async function refreshMonitorList(auto) {
  const tasks = await api("/api/tasks");
  const sel = $("#mon-task");
  sel.innerHTML = tasks.map(t =>
    `<option value="${t.id}">#${t.id} · 项目${t.project_id} · ${t.profile} · ${t.status}</option>`).join("");
  const running = tasks.find(t => t.status === "running");
  const pick = (auto && running) ? running.id : (mon.id || (tasks[0] && tasks[0].id));
  if (pick) { sel.value = pick; if (+sel.value !== pick) sel.value = tasks[0].id; setMonitorTask(+sel.value); }
}

function setMonitorTask(id) {
  if (mon.id === id && mon.seq > 0) return;
  mon.id = id; mon.seq = 0; mon.paused = false; mon.cases.clear();
  $("#mon-log").innerHTML = "";
  $("#mon-case-title").textContent = "";
  caption("加载事件流…");
  renderCases();
  monPoll();
}

$("#mon-task").onchange = e => { mon.pinned = true; setMonitorTask(+e.target.value); };

/* 任务创建后自动跳到检测进度页 */
const _origSubmit = $("#task-form").onsubmit;
$("#task-form").onsubmit = async e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const cats = [...document.querySelectorAll("#task-cats input:checked")].map(x => x.value);
  const body = {project_id: +fd.get("project_id"), profile: fd.get("profile"),
    categories: cats, backdoor_env: !!fd.get("backdoor_env")};
  const r = await api("/api/tasks", {method: "POST", body: JSON.stringify(body)});
  pollTask(r.id);
  document.querySelector('[data-tab="monitor"]').click();
  mon.pinned = true;
  setTimeout(() => { $("#mon-task").value = r.id; setMonitorTask(r.id); }, 400);
};

/* tab 激活时启动轮询 */
const _monTabBtn = document.querySelector('[data-tab="monitor"]');
_monTabBtn.addEventListener("click", async () => {
  await refreshMonitorList(!mon.pinned);
  if (!mon.timer) mon.timer = setInterval(async () => {
    if (!$("#monitor").classList.contains("active")) return;
    await monPoll();
    const st = $("#mon-status").textContent;
    if (!mon.pinned && st !== "执行中") await refreshMonitorList(true);
  }, 800);
});

/* ================= 基线检测（独立标签页） ================= */
function renderBaselineResult(r, extra) {
  const rows = (r.checks || []).map(c => `<tr><td>${c.module}</td><td>${c.item}</td>
    <td>${c.severity}</td>
    <td>${c.ok ? '<span class="badge b-ok">通过</span>' : '<span class="badge b-bad">不通过</span>'}</td>
    <td>${c.detail || ""}</td></tr>`).join("");
  $("#bl-result").innerHTML = `
    <div class="cards">
      <div class="card"><div class="num">${r.baseline_score}</div><div class="lbl">基线得分</div></div>
      <div class="card"><div class="num" style="color:var(--bad)">-${r.deduct}</div><div class="lbl">扣分</div></div>
      <div class="card"><div class="num" style="color:${r.critical ? "var(--bad)" : "var(--ok)"}">${r.critical}</div><div class="lbl">CRITICAL 未通过</div></div>
    </div>
    ${extra || ""}
    <table class="tbl"><thead><tr><th>模块</th><th>检测项</th><th>级别</th><th>结果</th><th>说明</th></tr></thead>
    <tbody>${rows}</tbody></table>
    <p class="muted">${r.note || ""}</p>`;
}

async function refreshBaselineTab() {
  projects = await api("/api/projects");
  $("#bl-proj").innerHTML = projects.map(p =>
    `<option value="${p.id}">#${p.id} · ${p.name}</option>`).join("");
  await refreshBaselineHistory();
  const done = (await api("/api/tasks")).filter(t => t.status === "done");
  $("#bl-task").innerHTML = done.map(t =>
    `<option value="${t.id}">#${t.id} · 项目${t.project_id} · ${t.profile}</option>`).join("");
}

async function refreshBaselineHistory() {
  const pid = $("#bl-proj").value;
  const runs = await api("/api/baseline_runs" + (pid ? `?project_id=${pid}` : ""));
  $("#bl-history tbody").innerHTML = runs.map(r => `<tr><td>${r.id}</td><td>${r.created_at}</td>
    <td>${r.summary.baseline_score ?? "—"}</td><td>${r.summary.critical ?? "—"}</td>
    <td><button class="sm" onclick="viewBaselineRun(${r.id})">查看</button></td></tr>`).join("")
    || '<tr><td colspan="5" class="muted">暂无记录</td></tr>';
  $("#bl-run-sel").innerHTML = runs.map(r =>
    `<option value="${r.id}">#${r.id} · ${r.created_at} · 得分 ${r.summary.baseline_score}</option>`).join("");
}

$("#bl-proj").onchange = refreshBaselineHistory;

$("#bl-run").onclick = async () => {
  const pid = +$("#bl-proj").value;
  if (!pid) return alert("请先选择项目");
  $("#bl-result").textContent = "检测中…";
  const r = await api("/api/baseline/run", {method: "POST",
    body: JSON.stringify({project_id: pid})});
  renderBaselineResult(r.summary, `<p><span class="badge b-info">记录 #${r.id}</span>
    已保存至检测历史，可合并至任务报告</p>`);
  await refreshBaselineHistory();
};

async function viewBaselineRun(id) {
  const r = await api("/api/baseline_runs/" + id);
  renderBaselineResult(r.summary, `<p><span class="badge b-info">记录 #${r.id}</span>
    项目 ${r.project_id} · ${r.created_at}${r.summary.source === "script" ?
    ' <span class="badge b-warn2">脚本结果</span>' : ''}</p>`);
  $("#bl-run-sel").value = id;
}

$("#bl-import").onclick = async () => {
  const f = $("#bl-file").files[0];
  if (!f) return alert("请选择脚本生成的 .json 报告或 .zip 结果包");
  const pid = +$("#bl-proj").value || 0;
  $("#bl-import-result").textContent = "解析中…";
  const r = await fetch(`/api/baseline/import?project_id=${pid}`, {
    method: "POST", body: f, headers: {"X-Filename": f.name}}).then(x => x.json());
  if (r.error) { $("#bl-import-result").textContent = "解析失败：" + r.error; return; }
  renderBaselineResult(r.summary, `<p><span class="badge b-info">记录 #${r.id}</span>
    <span class="badge b-warn2">脚本结果</span> ${r.summary.note || ""}</p>`);
  $("#bl-import-result").innerHTML = `<span class="badge b-ok">解析成功</span>
    已保存至检测历史（记录 #${r.id}），可合并至任务报告`;
  await refreshBaselineHistory();
  $("#bl-run-sel").value = r.id;
};

$("#bl-merge").onclick = async () => {
  const task_id = +$("#bl-task").value, baseline_run_id = +$("#bl-run-sel").value;
  if (!task_id || !baseline_run_id) return alert("请选择目标任务与基线记录");
  if (!confirm(`将基线记录 #${baseline_run_id} 合并至任务 #${task_id} 的报告并重算评分？`)) return;
  const r = await api("/api/report/merge_baseline", {method: "POST",
    body: JSON.stringify({task_id, baseline_run_id})});
  if (r.error) { $("#bl-merge-result").textContent = "合并失败：" + r.error; return; }
  $("#bl-merge-result").innerHTML = `<span class="badge b-ok">已合并</span>
    新评分：S_total=${r.S_total} · 等级 ${r.grade} · ${r.verdict}（报告中心已更新）`;
};

document.querySelector('[data-tab="baseline"]').addEventListener("click", refreshBaselineTab);
window.viewBaselineRun = viewBaselineRun;
