// Observability AI — standalone UI.
// No framework, no build step. All server data is rendered with textContent.
"use strict";

const API = new URL(window.OBS_AI_API_BASE || "../api/v1/", document.baseURI);
const $ = (id) => document.getElementById(id);

const state = {
  token: safeGet("obs-ai.token"),
  me: null,
  conversationId: null,
  busy: false,
};

function safeGet(key) {
  try { return sessionStorage.getItem(key); } catch { return null; }
}
function safeSet(key, value) {
  try { value == null ? sessionStorage.removeItem(key) : sessionStorage.setItem(key, value); } catch { /* ignore */ }
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

const SVG_NS = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) node.setAttribute(k, v);
  if (text != null) node.textContent = text;
  return node;
}

// ---------------------------------------------------------------- API calls

class ApiError extends Error {
  constructor(status, detail) { super(detail); this.status = status; }
}

function headers(json = true) {
  const h = { "X-Obs-AI-Client": "standalone-ui" };
  if (json) h["Content-Type"] = "application/json";
  if (state.token) h["Authorization"] = `Bearer ${state.token}`;
  return h;
}

async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(new URL(path, API), {
    method, headers: headers(body !== undefined),
    body: body !== undefined ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401) promptLogin();
    const detail = typeof data.detail === "string" ? data.detail : `Request failed (HTTP ${res.status})`;
    throw new ApiError(res.status, detail);
  }
  return data;
}

async function streamChat(body, onEvent) {
  const res = await fetch(new URL("chat/stream", API), {
    method: "POST", headers: headers(), body: JSON.stringify(body), credentials: "same-origin",
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) promptLogin();
    throw new ApiError(res.status, typeof data.detail === "string" ? data.detail : `HTTP ${res.status}`);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buffer.indexOf("\n\n")) !== -1) {
      const raw = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      let event = "message", data = "";
      for (const line of raw.split("\n")) {
        if (line.startsWith("event: ")) event = line.slice(7);
        else if (line.startsWith("data: ")) data += line.slice(6);
      }
      if (data) onEvent(event, JSON.parse(data));
    }
  }
}

// ------------------------------------------------------------------ session

function promptLogin() {
  const dlg = $("login");
  if (!dlg.open) dlg.showModal();
}

async function loadMe() {
  try {
    state.me = await api("me");
  } catch (e) {
    if (e.status === 401) return false;
    throw e;
  }
  $("whoami").textContent = state.me.user_id + (state.me.is_admin ? " (admin)" : "");
  const org = $("org");
  org.replaceChildren(...state.me.organizations.map((o) => el("option", { value: o, text: o })));
  await loadStreams();
  await loadConversations();
  return true;
}

async function loadStreams() {
  const sel = $("stream");
  sel.replaceChildren(el("option", { value: "", text: "Auto-detect" }));
  if (!$("org").value) return;
  try {
    const data = await api(`streams?organization=${encodeURIComponent($("org").value)}`);
    for (const s of data.streams) {
      sel.append(el("option", { value: s.stream, text: `${s.stream} (${s.telemetry_type})` }));
    }
  } catch (e) {
    console.warn("Could not load streams", e);
  }
}

async function loadConversations() {
  const list = $("conv-list");
  let items = [];
  try { items = await api("conversations"); } catch { /* ignore */ }
  list.replaceChildren(...items.map((c) => {
    const li = el("li", { class: c.id === state.conversationId ? "active" : "" },
      el("button", { class: "conv-open", type: "button", title: c.title, text: c.title, onclick: () => openConversation(c.id) }),
      el("button", {
        class: "conv-del", type: "button", "aria-label": "Delete conversation", text: "✕",
        onclick: async () => {
          if (!confirm("Delete this conversation?")) return;
          await api(`conversations/${encodeURIComponent(c.id)}`, { method: "DELETE" });
          if (state.conversationId === c.id) newConversation();
          loadConversations();
        },
      }));
    return li;
  }));
}

function newConversation() {
  state.conversationId = null;
  $("messages").replaceChildren($("empty"));
  $("empty").hidden = false;
  loadConversations();
}

async function openConversation(id) {
  const conv = await api(`conversations/${encodeURIComponent(id)}`);
  state.conversationId = conv.id;
  if ([...$("org").options].some((o) => o.value === conv.organization)) $("org").value = conv.organization;
  const box = $("messages");
  box.replaceChildren();
  for (const m of conv.messages) {
    if (m.role === "user") box.append(userBubble(m.text));
    else box.append(renderResponse(m, { fromHistory: true }));
  }
  box.scrollTop = box.scrollHeight;
  $("sidebar").classList.remove("open");
  loadConversations();
}

// ---------------------------------------------------------------- rendering

function userBubble(text) {
  const node = $("tpl-user").content.firstElementChild.cloneNode(true);
  node.querySelector(".bubble").textContent = text;
  return node;
}

const STATUS_BADGE = {
  completed: ["ok", "Completed"],
  clarification_needed: ["warn", "Needs clarification"],
  unsupported: ["warn", "Not supported"],
  rejected: ["bad", "Rejected"],
  failed: ["bad", "Failed"],
};

function listSection(title, items, cls = "") {
  if (!items || !items.length) return null;
  return el("div", { class: `section ${cls}` },
    el("h3", { text: title }),
    el("ul", {}, items.map((t) => el("li", { text: t }))));
}

function renderResponse(r, { fromHistory = false } = {}) {
  const [badgeCls, badgeText] = STATUS_BADGE[r.status] || ["", r.status];
  const badges = el("div", { class: "badges" },
    el("span", { class: `badge ${badgeCls}`, text: badgeText }),
    r.analysis && r.status === "completed" ? el("span", { class: "badge", text: `Confidence: ${r.analysis.confidence}` }) : null,
    r.evidence && r.evidence.time_range ? el("span", { class: "badge", text: r.evidence.time_range }) : null,
    r.evidence && r.evidence.queries_executed ? el("span", { class: "badge", text: `${r.evidence.rows_returned} rows` }) : null,
    r.provider ? el("span", { class: "badge", text: `${r.provider} · ${r.model}` }) : null,
  );

  const card = el("div", { class: "card" },
    badges,
    el("div", { class: "answer", text: r.answer || r.text || "" }),
    listSection("Observed facts", r.analysis && r.analysis.observations),
    listSection("Interpretations (hypotheses)", r.analysis && r.analysis.interpretations),
    listSection("Recommendations (require human review)", r.analysis && r.analysis.recommendations),
    listSection("Limitations", r.limitations, "limitations"),
  );

  const results = r.results && r.results.length ? r.results : (r.result ? [r.result] : []);
  if (!fromHistory && results.some((t) => (t.rows && t.rows.length) || t.summary)) {
    const many = results.length > 1;
    if (many && r.evidence && r.evidence.correlation) {
      const c = renderCorrelation(r.evidence.correlation);
      if (c) card.append(c);
    }
    results.forEach((t, i) => {
      if (many || t.title) card.append(el("h3", { class: "result-title", text: `${t.title || `Result ${i + 1}`} · ${METHOD_LABEL[t.method] || t.method || "SQL"}` }));
      if (t.summary) card.append(renderTraceSummary(t.summary));
      if (!t.rows || !t.rows.length) {
        card.append(el("div", { class: "muted", text: "No rows." }));
        return;
      }
      const chart = !many ? renderChart(r.visualization, t) : null;
      if (chart) card.append(chart);
      card.append(renderTable(t));
    });
  } else if (fromHistory && r.queries && r.queries.length) {
    card.append(el("div", { class: "muted", text: "Result rows are not stored in history. Re-run the question to see them." }));
  }

  for (const q of r.queries || []) card.append(renderQuery(q));

  if (r.follow_up_questions && r.follow_up_questions.length) {
    card.append(el("div", { class: "followups" },
      r.follow_up_questions.map((f) => el("button", { class: "chip", type: "button", text: f, onclick: () => send(f) }))));
  }
  return el("div", { class: "msg" }, card);
}

const METHOD_LABEL = { sql: "SQL", promql: "PromQL", trace: "Trace" };

function renderTraceSummary(sm) {
  const items = [
    sm.root ? `Root: ${sm.root.service_name} · ${sm.root.operation_name}` : null,
    sm.total_duration_ms != null ? `Duration: ${formatCell(sm.total_duration_ms)} ms` : null,
    `Spans: ${sm.span_count}`,
    sm.services && sm.services.length ? `Services: ${sm.services.join(", ")}` : null,
    `Error spans: ${sm.error_span_count}`,
  ].filter(Boolean);
  return el("div", { class: "section" }, el("ul", {}, items.map((t) => el("li", { text: t }))));
}

function renderCorrelation(c) {
  const items = [];
  for (const [key, label] of [["shared_services", "Shared services"], ["shared_hosts", "Shared hosts"], ["shared_trace_ids", "Shared trace IDs"]]) {
    if (c[key] && c[key].length) items.push(`${label}: ${c[key].map((x) => `${x.value} (${x.in.join(", ")})`).join("; ")}`);
  }
  for (const p of c.peaks || []) items.push(`Peak of ${p.query}: ${formatCell(p.value)} at ${p.time}`);
  return items.length ? listSection("Correlation (computed from the results)", items) : null;
}

function renderQuery(q) {
  const copy = el("button", { class: "btn btn-small", type: "button", text: "Copy" });
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(q.query); copy.textContent = "Copied"; }
    catch { copy.textContent = "Copy failed"; }
    setTimeout(() => { copy.textContent = "Copy"; }, 1500);
  });
  const statusCls = q.status === "success" ? "ok" : "bad";
  return el("details", { class: "query" },
    el("summary", {}, `${q.title ? q.title + " · " : ""}${METHOD_LABEL[q.language] || "SQL"} · ${q.telemetry_type} · ${q.streams.join(", ")}`),
    el("div", { class: "query-body" },
      el("pre", { class: "sql", text: q.query }),
      el("div", { class: "query-meta" },
        el("span", { class: `badge ${statusCls}`, text: q.status }),
        q.duration_ms != null ? el("span", { text: `${q.duration_ms} ms` }) : null,
        q.rows_returned != null ? el("span", { text: `${q.rows_returned} rows` }) : null,
        el("span", { text: q.time_range }),
        copy),
      q.error ? el("div", { class: "error", text: q.error }) : null,
      ...(q.notes || []).map((n) => el("div", { class: "muted", text: n }))));
}

function formatCell(v) {
  if (v == null) return "";
  if (typeof v === "number") return Number.isInteger(v) ? v.toLocaleString() : v.toLocaleString(undefined, { maximumFractionDigits: 3 });
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function renderTable(result) {
  const cols = result.columns;
  const table = el("table", {},
    el("thead", {}, el("tr", {}, cols.map((c) => el("th", { text: c })))),
    el("tbody", {}, result.rows.map((row) =>
      el("tr", {}, cols.map((c) => el("td", {
        class: typeof row[c] === "number" ? "num" : "",
        title: formatCell(row[c]),
        text: formatCell(row[c]),
      }))))));
  const wrap = el("div", { class: "table-wrap" }, table);
  if (result.truncated) return el("div", {}, wrap, el("div", { class: "muted", text: `Showing ${result.rows.length} of ${result.total} rows.` }));
  return wrap;
}

// Tiny dependency-free charts: horizontal bar, multi-series line, single stat.
function renderChart(vis, result) {
  if (!vis || !vis.type || vis.type === "table" || vis.type === "none") return null;
  const rows = result.rows;
  const y = vis.y;
  if (!rows.every((r) => typeof r[y] === "number")) return null;

  if (vis.type === "stat") {
    return el("div", { class: "chart" }, el("div", { class: "muted", text: y }), el("div", { class: "stat", text: formatCell(rows[0][y]) }));
  }

  if (vis.type === "bar") {
    const data = rows.slice(0, 20);
    const max = Math.max(...data.map((r) => r[y]), 0) || 1;
    const rowH = 22, labelW = 220, width = 760, barW = width - labelW - 80;
    const s = svg("svg", { viewBox: `0 0 ${width} ${data.length * rowH + 8}`, role: "img", "aria-label": `${y} by ${vis.x}` });
    data.forEach((r, i) => {
      const yy = i * rowH + 4;
      const label = formatCell(r[vis.x]);
      s.append(svg("text", { x: labelW - 8, y: yy + 14, "text-anchor": "end", class: "label" }, label.length > 34 ? label.slice(0, 33) + "…" : label));
      const w = Math.max(1, (r[y] / max) * barW);
      s.append(svg("rect", { x: labelW, y: yy + 3, width: w, height: rowH - 8, rx: 3, class: "bar" }));
      s.append(svg("text", { x: labelW + w + 6, y: yy + 14, class: "value" }, formatCell(r[y])));
    });
    return el("div", { class: "chart" }, s);
  }

  if (vis.type === "line") {
    const xKey = vis.x;
    const seriesKey = vis.series;
    const groups = new Map();
    for (const r of rows) {
      const key = seriesKey ? formatCell(r[seriesKey]) : y;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(r);
    }
    const series = [...groups.entries()].slice(0, 4);
    const xs = [...new Set(rows.map((r) => String(r[xKey])))].sort();
    if (xs.length < 2) return null;
    const width = 760, height = 240, pad = { l: 56, r: 12, t: 10, b: 28 };
    const max = Math.max(...rows.map((r) => r[y]), 0) || 1;
    const px = (x) => pad.l + (xs.indexOf(String(x)) / (xs.length - 1)) * (width - pad.l - pad.r);
    const py = (v) => height - pad.b - (v / max) * (height - pad.t - pad.b);
    const s = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `${y} over time` });
    s.append(svg("line", { x1: pad.l, y1: height - pad.b, x2: width - pad.r, y2: height - pad.b, class: "axis" }));
    s.append(svg("line", { x1: pad.l, y1: pad.t, x2: pad.l, y2: height - pad.b, class: "axis" }));
    s.append(svg("text", { x: pad.l - 6, y: pad.t + 10, "text-anchor": "end", class: "label" }, formatCell(max)));
    s.append(svg("text", { x: pad.l - 6, y: height - pad.b, "text-anchor": "end", class: "label" }, "0"));
    s.append(svg("text", { x: pad.l, y: height - 8, class: "label" }, xs[0]));
    s.append(svg("text", { x: width - pad.r, y: height - 8, "text-anchor": "end", class: "label" }, xs[xs.length - 1]));
    series.forEach(([, pts], i) => {
      const sorted = pts.slice().sort((a, b) => String(a[xKey]).localeCompare(String(b[xKey])));
      const d = sorted.map((p, j) => `${j ? "L" : "M"}${px(p[xKey]).toFixed(1)},${py(p[y]).toFixed(1)}`).join(" ");
      s.append(svg("path", { d, class: `line s${i}` }));
      for (const p of sorted) s.append(svg("circle", { cx: px(p[xKey]), cy: py(p[y]), r: 2.5, class: `d${i}` }, null));
    });
    const legend = series.length > 1 || seriesKey
      ? el("div", { class: "legend" }, series.map(([name], i) => el("span", { class: `l${i}`, text: name })))
      : el("div", { class: "legend" }, el("span", { class: "l0", text: y }));
    return el("div", { class: "chart" }, s, legend);
  }
  return null;
}

// --------------------------------------------------------------------- chat

const STAGE_TEXT = {
  discovering_schema: "Discovering authorized streams…",
  planning: "Planning the query…",
  executing: "Running query in OpenObserve…",
  analyzing: "Analyzing results…",
};

async function send(text) {
  const message = (text ?? $("input").value).trim();
  if (!message || state.busy) return;
  state.busy = true;
  $("send").disabled = true;
  $("input").value = "";
  $("empty").hidden = true;

  const box = $("messages");
  box.append(userBubble(message));
  const progressText = el("span", { text: "Sending…" });
  const progress = el("div", { class: "msg" }, el("div", { class: "card" }, el("div", { class: "progress" }, el("span", { class: "spinner" }), progressText)));
  const progressCard = progress.firstElementChild;
  box.append(progress);
  box.scrollTop = box.scrollHeight;

  const body = {
    conversation_id: state.conversationId,
    message,
    context: {
      organization: $("org").value || null,
      stream: $("stream").value || null,
      time_range: $("time-range").value || null,
    },
  };

  try {
    let final = null;
    await streamChat(body, (event, data) => {
      if (event === "status") progressText.textContent = STAGE_TEXT[data.stage] || data.message || data.stage;
      else if (event === "query") {
        progressCard.append(el("pre", { class: "sql", text: data.sql }));
        box.scrollTop = box.scrollHeight;
      } else if (event === "final") final = data;
      else if (event === "error") throw new ApiError(data.status, data.detail);
    });
    if (!final) throw new Error("The response ended unexpectedly.");
    state.conversationId = final.conversation_id;
    progress.replaceWith(renderResponse(final));
    loadConversations();
  } catch (e) {
    progress.replaceWith(el("div", { class: "msg" }, el("div", { class: "card" },
      el("div", { class: "badges" }, el("span", { class: "badge bad", text: "Error" })),
      el("div", { class: "error", text: e.message || String(e) }))));
  } finally {
    state.busy = false;
    $("send").disabled = false;
    box.scrollTop = box.scrollHeight;
    $("input").focus();
  }
}

// --------------------------------------------------------------------- init

function init() {
  $("composer").addEventListener("submit", (e) => { e.preventDefault(); send(); });
  $("input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
  });
  $("examples").addEventListener("click", (e) => {
    if (e.target.classList.contains("chip")) send(e.target.textContent);
  });
  $("new-conv").addEventListener("click", newConversation);
  $("org").addEventListener("change", () => { newConversation(); loadStreams(); });
  $("menu-btn").addEventListener("click", () => $("sidebar").classList.toggle("open"));
  $("signout").addEventListener("click", () => {
    state.token = null; safeSet("obs-ai.token", null);
    state.me = null; newConversation(); promptLogin();
  });
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    state.token = $("token").value.trim();
    $("login-error").textContent = "";
    try {
      if (await loadMe()) {
        safeSet("obs-ai.token", state.token);
        $("token").value = "";
        $("login").close();
      } else {
        $("login-error").textContent = "Invalid token.";
      }
    } catch (err) {
      $("login-error").textContent = err.message;
    }
  });

  loadMe().then((ok) => { if (!ok) promptLogin(); }).catch((e) => {
    $("messages").append(el("div", { class: "error", text: `Could not reach the AI backend: ${e.message}` }));
  });
}

init();
