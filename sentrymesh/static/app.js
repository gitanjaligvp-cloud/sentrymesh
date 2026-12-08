"use strict";
/* SentryMesh frontend. All server-provided text is inserted with textContent (never innerHTML). */

const state = { token: null, user: null, paths: [], sort: { key: "risk_score", dir: -1 }, selected: null, pollTimer: null, network: null, lastJob: null };

const $ = (sel) => document.querySelector(sel);

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "onclick") node.addEventListener("click", v);
    else if (k === "dataset") Object.assign(node.dataset, v);
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c !== null && c !== undefined) node.append(c.nodeType ? c : document.createTextNode(String(c)));
  return node;
}

async function api(path, options = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
  if (state.token) headers["Authorization"] = "Bearer " + state.token;
  const res = await fetch(path, Object.assign({}, options, { headers }));
  if (res.status === 401 && state.token) { signOut(); throw new Error("Session expired"); }
  let body = null;
  try { body = await res.json(); } catch (e) { /* empty body */ }
  if (!res.ok) throw new Error((body && body.detail) ? (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail)) : res.statusText);
  return body;
}

/* ---------- auth ---------- */
async function signIn(email, password) {
  const data = await api("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
  state.token = data.access_token;
  state.user = data.user;
  sessionStorage.setItem("sm_token", state.token);
  showApp();
}

function signOut() {
  if (state.token) fetch("/auth/logout", { method: "POST", headers: { Authorization: "Bearer " + state.token } }).catch(() => {});
  state.token = null; state.user = null;
  sessionStorage.removeItem("sm_token");
  clearInterval(state.pollTimer);
  $("#app-view").hidden = true; $("#login-view").hidden = false;
}

async function showApp() {
  $("#login-view").hidden = true; $("#app-view").hidden = false;
  try { state.user = await api("/auth/me"); } catch (e) { return; }
  $("#whoami").textContent = state.user.email + " (" + state.user.role + ")";
  $("#run-scan").hidden = state.user.role !== "admin";
  await refreshAll();
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(pollStatus, 3000);
}

/* ---------- status polling ---------- */
function setPill(node, text, cls) { node.textContent = text; node.className = "pill " + (cls || ""); }

async function pollStatus() {
  try {
    const scans = await api("/scans");
    if (scans.length) {
      const s = scans[0];
      setPill($("#job-status"), "scan: " + s.status, s.status === "completed" ? "ok" : (s.status === "failed" ? "bad" : "warn"));
      if (state.lastJob && state.lastJob.id === s.id && state.lastJob.status !== s.status && ["completed", "partial", "failed"].includes(s.status)) {
        await Promise.all([loadPaths(), loadAlerts()]);
      }
      state.lastJob = { id: s.id, status: s.status };
      $("#run-scan").disabled = ["queued", "running"].includes(s.status);
    }
    const tools = await api("/health/tools");
    const list = tools.tools || {};
    const names = Object.keys(list);
    const isReady = (n) => String(list[n].status || "").startsWith("ready");
    const ok = names.filter(isReady).length;
    setPill($("#tools-status"), "tools: " + ok + "/" + names.length, ok === names.length ? "ok" : "warn");
    $("#tools-status").title = names.map((n) => n + ": " + (isReady(n) ? "ok" : (list[n].fix_hint || list[n].status || "missing"))).join("\n");
    const llm = await api("/llm/status");
    setPill($("#llm-status"), "llm: " + llm.provider + (llm.reachable ? "" : " (fallback)"), llm.reachable ? "ok" : "warn");
    $("#llm-status").title = "model: " + llm.model + "\nvalidated: " + llm.validated_explanations_count + "\nfallback: " + llm.fallback_explanations_count;
  } catch (e) { /* transient */ }
}

/* ---------- paths ---------- */
async function loadPaths() {
  state.paths = await api("/paths");
  refreshChatPathOptions();
  renderPaths();
  if (state.selected) {
    const still = state.paths.find((p) => p.id === state.selected);
    if (still) showDetail(state.selected, true);
  }
}

function renderPaths() {
  const { key, dir } = state.sort;
  const order = { potential: 1, corroborated: 2, confirmed: 3 };
  const rows = state.paths.slice().sort((a, b) => {
    const av = key === "evidence_level" ? order[a[key]] : a[key];
    const bv = key === "evidence_level" ? order[b[key]] : b[key];
    return av < bv ? -dir : av > bv ? dir : 0;
  });
  const body = $("#paths-table tbody");
  body.replaceChildren();
  for (const p of rows) {
    const tr = el("tr", { class: "clickable" + (p.id === state.selected ? " selected" : ""), onclick: () => showDetail(p.id) },
      el("td", null, Number(p.risk_score).toFixed(2)),
      el("td", null, p.rule_code),
      el("td", null, p.primary_asset_name),
      el("td", null, el("span", { class: "badge " + p.evidence_level }, p.evidence_level)),
      el("td", null, p.status));
    body.append(tr);
  }
  $("#paths-empty").hidden = rows.length > 0;
}

async function showDetail(id, keepScroll) {
  state.selected = id;
  renderPaths();
  const d = await api("/paths/" + encodeURIComponent(id));
  const box = $("#detail");
  box.replaceChildren();
  const path = d.path || d;
  box.append(el("h2", null, (path.rule_code || "") + " " + (path.rule_name || "")));
  box.append(el("div", null, el("span", { class: "badge " + path.evidence_level }, path.evidence_level), " ", "risk " + Number(path.risk_score).toFixed(2), " · " + path.status));

  box.append(el("h3", null, "Ordered steps"));
  const steps = el("ol");
  (d.steps || []).forEach((s) => {
    const item = el("li", null, s.description || (s.source_name || "?") + " → " + (s.relation_type || "") + " → " + (s.target_name || "?"));
    const evidence = s.evidence || [];
    if (evidence.length) {
      const evidenceBox = el("details", { class: "edge-evidence" });
      evidenceBox.append(el("summary", null, "Evidence attached (" + evidence.length + ")"));
      evidence.forEach((ev) => {
        const line = ev.type === "scanner_finding"
          ? "Scanner finding " + ev.finding_id + " · " + (ev.finding_type || "finding") + " · severity " + (ev.severity || "unknown") + " · " + JSON.stringify(ev.detail || {})
          : "Kubernetes relationship " + (ev.source?.namespace ? ev.source.namespace + "/" : "") + (ev.source?.name || ev.source?.node_type || "source") + " -[" + (ev.relationship || s.relation_type) + "]→ " + (ev.target?.namespace ? ev.target.namespace + "/" : "") + (ev.target?.name || ev.target?.node_type || "target") + ". " + (ev.basis || "");
        evidenceBox.append(el("p", { class: "muted" }, line));
      });
      item.append(evidenceBox);
    } else {
      item.append(el("p", { class: "muted" }, "No edge evidence was returned for this step."));
    }
    steps.append(item);
  });
  box.append((d.steps || []).length ? steps : el("p", { class: "muted" }, "Runtime-derived path (steps come from event order)."));

  box.append(el("h3", null, "ATT&CK techniques"));
  const techs = el("ul");
  (d.techniques || []).forEach((t) => techs.append(el("li", null, t.id + " — " + t.name + " (" + t.tactic + ")")));
  box.append(techs);

  box.append(el("h3", null, "Score breakdown"));
  const kv = el("div", { class: "kv" });
  const bd = path.score_breakdown || {};
  Object.keys(bd).forEach((k) => { kv.append(el("span", { class: "muted" }, k), el("span", null, String(bd[k]))); });
  box.append(kv);

  box.append(el("h3", null, "Explanation"));
  if (d.explanation) {
    if (d.explanation.is_fallback) box.append(el("div", { class: "note" }, "template fallback — the language model was unavailable or its output failed validation"));
    box.append(el("div", { class: "expl" }, d.explanation.explanation_text));
    box.append(el("div", { class: "muted" }, "model: " + d.explanation.model_name + " · validation: " + d.explanation.validation_status));
  } else box.append(el("p", { class: "muted" }, "No explanation yet."));

  box.append(el("h3", null, "Alerts"));
  const al = el("ul");
  (d.alerts || []).forEach((a) => al.append(el("li", null, "[" + a.severity + "] " + a.message)));
  box.append((d.alerts || []).length ? al : el("p", { class: "muted" }, "None."));

  if (state.user && state.user.role === "admin" && path.status !== "suppressed") {
    box.append(el("p", null, el("button", { class: "secondary", onclick: async () => { await api("/paths/" + encodeURIComponent(id) + "/suppress", { method: "POST" }); await loadPaths(); } }, "Suppress path")));
  }
}

/* ---------- alerts ---------- */
async function loadAlerts() {
  const alerts = await api("/alerts");
  const body = $("#alerts-table tbody");
  body.replaceChildren();
  for (const a of alerts) {
    const ackCell = el("td");
    if (a.acknowledged) ackCell.textContent = "acknowledged";
    else ackCell.append(el("button", { class: "secondary", onclick: async () => { await api("/alerts/" + encodeURIComponent(a.id) + "/ack", { method: "POST" }); await loadAlerts(); } }, "Acknowledge"));
    body.append(el("tr", null,
      el("td", null, new Date(a.created_at).toLocaleString()),
      el("td", { class: "sev-" + a.severity }, a.severity),
      el("td", null, a.message),
      el("td", null, a.delivery_status),
      ackCell));
  }
  $("#alerts-empty").hidden = alerts.length > 0;
}

/* ---------- graph ---------- */
async function loadGraph() {
  const g = await api("/graph");
  if (typeof vis === "undefined") { $("#graph-note").textContent = "vis-network could not be loaded (offline?). Graph data is still available at /graph."; return; }
  const colors = { workload: "#4c9aff", image: "#8b95a5", service_account: "#3fa66b", role: "#d9902f", namespace: "#5b6678", node: "#5b6678", finding: "#d64545" };
  const nodes = g.nodes.map((n) => ({ id: n.id, label: n.label, title: n.title, color: colors[n.group] || "#888", font: { color: "#e6e9ef" }, shape: n.group === "finding" ? "diamond" : "dot" }));
  const data = { nodes: new vis.DataSet(nodes), edges: new vis.DataSet(g.edges) };
  if (state.network) state.network.destroy();
  state.network = new vis.Network($("#graph-canvas"), data, { edges: { font: { size: 9, color: "#8b95a5" }, color: "#4a566b" }, physics: { stabilization: true } });
  $("#graph-note").textContent = g.nodes.length + " nodes, " + g.edges.length + " edges";
}

/* ---------- interactive Ollama chat ---------- */
function addChatMessage(role, text, meta) {
  const box = $("#chat-messages");
  const wrap = el("div", { class: "chat-msg " + role });
  if (meta) wrap.append(el("div", { class: "chat-meta" }, meta));
  wrap.append(el("div", null, text));
  box.append(wrap);
  box.scrollTop = box.scrollHeight;
}

function refreshChatPathOptions() {
  const select = $("#chat-path");
  if (!select) return;
  const current = select.value;
  select.replaceChildren(el("option", { value: "" }, "All latest scan data"));
  state.paths.forEach((p) => select.append(el("option", { value: p.id }, `${p.rule_code || "PATH"} · ${p.primary_asset_name || "unknown"} · risk ${Number(p.risk_score).toFixed(2)}`)));
  if (state.paths.some((p) => p.id === current)) select.value = current;
}

async function loadLLMContext() {
  const pathId = $("#chat-path").value || null;
  try {
    const data = await api("/llm/context" + (pathId ? "?path_id=" + encodeURIComponent(pathId) : ""));
    $("#llm-context").textContent = JSON.stringify(data.context, null, 2);
    $("#llm-context-box").open = true;
  } catch (e) { $("#chat-error").textContent = e.message; }
}

async function askOllama(question) {
  const pathId = $("#chat-path").value || null;
  const send = $("#chat-send");
  send.disabled = true;
  $("#chat-error").textContent = "";
  addChatMessage("user", question, "You");
  const thinking = el("div", { class: "chat-msg assistant" }, el("div", { class: "chat-meta" }, "Ollama"), "Thinking…");
  $("#chat-messages").append(thinking);
  try {
    const data = await api("/llm/chat", { method: "POST", body: JSON.stringify({ question, path_id: pathId }) });
    thinking.remove();
    addChatMessage("assistant", data.answer, `${data.model} · grounded in ${data.context_scope}`);
  } catch (e) {
    thinking.remove();
    $("#chat-error").textContent = e.message;
  } finally {
    send.disabled = false;
    $("#chat-input").focus();
  }
}

/* ---------- wiring ---------- */
async function refreshAll() { await Promise.all([loadPaths(), loadAlerts(), pollStatus()]); }

document.addEventListener("DOMContentLoaded", () => {
  $("#login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("#login-error").textContent = "";
    try { await signIn($("#email").value.trim(), $("#password").value); } catch (e) { $("#login-error").textContent = e.message; }
  });
  $("#logout").addEventListener("click", signOut);
  $("#run-scan").addEventListener("click", async () => {
    try {
      const mode = $("#scan-mode").value;
      await api("/scans", { method: "POST", body: JSON.stringify({ mode }) });
      setPill($("#job-status"), "scan: queued (" + mode + ")", "warn");
      $("#run-scan").disabled = true;
    } catch (e) { alert(e.message); }
  });
  $("#view-llm-context").addEventListener("click", loadLLMContext);
  $("#chat-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const input = $("#chat-input");
    const question = input.value.trim();
    if (!question) return;
    input.value = "";
    await askOllama(question);
  });
  document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".tab").forEach((t) => (t.hidden = t.id !== "tab-" + b.dataset.tab));
    if (b.dataset.tab === "graph") loadGraph().catch((e) => ($("#graph-note").textContent = e.message));
    if (b.dataset.tab === "alerts") loadAlerts();
    if (b.dataset.tab === "chat") { refreshChatPathOptions(); $("#chat-input").focus(); }
  }));
  document.querySelectorAll("#paths-table th").forEach((th) => th.addEventListener("click", () => {
    const k = th.dataset.sort;
    state.sort = { key: k, dir: state.sort.key === k ? -state.sort.dir : -1 };
    renderPaths();
  }));
  const saved = sessionStorage.getItem("sm_token");
  if (saved) { state.token = saved; showApp(); }
});
