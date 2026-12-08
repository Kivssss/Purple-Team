DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ATT&amp;CK Purple-Team Console</title>
<style>
  :root {
    --bg: #0b1120; --panel: #111827; --panel-2: #1e293b; --border: #263248;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #3b82f6; --accent-h: #2563eb;
    --green: #22c55e; --amber: #f59e0b; --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  .topbar {
    position: sticky; top: 0; z-index: 10; display: flex; align-items: center; justify-content: space-between;
    gap: 12px; padding: 12px 24px; background: rgba(11, 17, 32, 0.92); backdrop-filter: blur(8px);
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
  .brand-tag { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #1e3a8a; color: #bfdbfe; font-weight: 600; }
  .top-right { display: flex; align-items: center; gap: 12px; font-size: 13px; }
  .pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border); background: var(--panel); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted); }
  .dot.live { background: var(--green); box-shadow: 0 0 8px var(--green); }
  .layout { display: grid; grid-template-columns: 310px 1fr; gap: 18px; max-width: 1720px; margin: 20px auto; padding: 0 20px 32px; }
  .split-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; align-items: stretch; }
  .split-2 > .card { display: flex; flex-direction: column; height: 100%; }
  @media (max-width: 1180px) { .split-2 { grid-template-columns: 1fr; } }
  @media (max-width: 920px) { .layout { grid-template-columns: 1fr; } }
  .stack { display: flex; flex-direction: column; gap: 16px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
  .card-title { font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); margin: 0; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
  @media (max-width: 720px) { .kpis { grid-template-columns: repeat(2, 1fr); } }
  .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  .field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 10px; }
  input { width: 100%; padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 13px; }
  input:focus { outline: 1px solid var(--accent); border-color: var(--accent); }
  .btn-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  button { padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--panel-2); color: var(--text); font-size: 12px; font-weight: 600; cursor: pointer; transition: 0.12s ease; }
  button:hover { border-color: #475569; background: #293548; }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  button.primary:hover { background: var(--accent-h); }
  button.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  button.danger { background: rgba(185, 28, 28, 0.2); border-color: #991b1b; color: #fecaca; }
  button.danger:hover { background: #991b1b; color: #fff; }
  .quick-users { display: flex; gap: 6px; margin-bottom: 10px; }
  .quick-users button { flex: 1; padding: 5px; font-size: 11px; }
  .section-label { font-size: 11px; color: var(--muted); margin: 10px 0 6px; text-transform: uppercase; letter-spacing: 0.04em; }
  .alerts-list { display: flex; flex-direction: column; gap: 8px; max-height: 240px; overflow: auto; }
  .alert-row {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 10px 12px; border-radius: 8px; background: var(--bg); border: 1px solid var(--border); border-left: 4px solid var(--amber);
  }
  .alert-row.high { border-left-color: var(--red); }
  .badge { padding: 2px 7px; border-radius: 4px; font-size: 10px; font-weight: 700; text-transform: uppercase; }
  .sev-high, .sev-critical { background: rgba(239, 68, 68, 0.18); color: #fca5a5; }
  .sev-medium { background: rgba(245, 158, 11, 0.18); color: #fcd34d; }
  .sev-low { background: rgba(34, 197, 94, 0.14); color: #86efac; }
  .matrix { display: grid; grid-template-columns: repeat(auto-fill, minmax(132px, 1fr)); gap: 8px; margin-bottom: 12px; }
  .tile { padding: 9px 10px; border-radius: 7px; border: 1px solid var(--border); background: var(--bg); font-size: 12px; cursor: pointer; text-align: left; transition: background 0.2s ease, border-color 0.2s ease; }
  .tile.hit { border-color: rgba(34, 197, 94, 0.55); background: rgba(34, 197, 94, 0.08); }
  .tile.selected { outline: 2px solid var(--accent); }
  .tile-id { font-size: 11px; font-weight: 700; color: var(--muted); }
  .tile.hit .tile-id { color: var(--green); }
  .tile-name { font-weight: 600; margin: 2px 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .tile-cnt { font-size: 11px; color: var(--muted); }
  .tech-toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
  .tech-toolbar input { flex: 1; min-width: 200px; }
  .tech-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(195px, 1fr)); gap: 8px; max-height: 360px; overflow: auto; padding-right: 4px; }
  .tech { padding: 8px 10px; border-radius: 7px; border: 1px solid var(--border); background: var(--bg); font-size: 12px; transition: background 0.2s ease, border-color 0.2s ease; }
  .tech.hit { border-color: rgba(34, 197, 94, 0.65); background: rgba(34, 197, 94, 0.1); }
  .tech-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 11px; color: var(--muted); font-weight: 700; }
  .tech.hit .tech-top { color: var(--green); }
  .tech-name { margin-top: 3px; font-weight: 600; line-height: 1.3; }
  .feed { flex: 1; min-height: 480px; max-height: 680px; overflow: auto; background: #050914; border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .feed-line { display: grid; grid-template-columns: 96px 56px 56px 130px minmax(90px, 1fr) 104px 58px; gap: 6px; align-items: center; padding: 5px 0; border-bottom: 1px solid #131c2e; min-width: 580px; }
  .feed-head { font-weight: 700; color: var(--muted); font-size: 11px; text-transform: uppercase; border-bottom: 1px solid var(--border); padding-bottom: 6px; margin-bottom: 4px; }
  .feed-cell { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .svc { font-size: 11px; font-weight: 700; padding: 1px 6px; border-radius: 4px; text-align: center; }
  .svc-web { background: rgba(59, 130, 246, 0.2); color: #93c5fd; }
  .svc-idp { background: rgba(168, 85, 247, 0.2); color: #d8b4fe; }
  .svc-internal-api { background: rgba(34, 197, 94, 0.2); color: #86efac; }
  .svc-egress-proxy { background: rgba(245, 158, 11, 0.2); color: #fcd34d; }
  .svc-runtime-watcher { background: rgba(6, 182, 212, 0.2); color: #67e8f9; }
  .svc-sigma-ingest { background: rgba(236, 72, 153, 0.2); color: #f9a8d4; }
  .tac { color: #93c5fd; font-weight: 700; }
  .ts { color: #64748b; font-size: 11px; }
  pre { margin: 0; background: #050914; border: 1px solid var(--border); padding: 10px; border-radius: 8px; max-height: 180px; overflow: auto; font-size: 12px; color: #cbd5e1; }
  .muted { color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span>ATT&amp;CK Purple-Team Console</span>
      <span class="brand-tag">v20 Enterprise (706)</span>
    </div>
    <div class="top-right">
      <span id="clock" class="pill muted"></span>
      <span id="authState" class="pill muted">Not signed in</span>
      <span class="pill"><span id="liveDot" class="dot"></span><span id="liveStatus">Offline</span></span>
    </div>
  </header>

  <main class="layout">
    <aside class="stack">
      <section class="card">
        <div class="card-head"><h2 class="card-title">Authentication</h2><span class="muted">Admin only</span></div>
        <div class="field"><input id="user" placeholder="username" value="admin"></div>
        <div class="field"><input id="pass" type="password" placeholder="password" value="admin-lab-password"></div>
        <button class="primary" style="width:100%" onclick="login()">Sign In &amp; Connect Stream</button>
      </section>

      <section class="card">
        <div class="card-head"><h2 class="card-title">Red-Team Simulator</h2></div>
        <div class="section-label">Recon &amp; Privilege</div>
        <div class="btn-grid">
          <button onclick="callApi('/directory')">Directory</button>
          <button onclick="callApi('/admin')">Admin Panel</button>
          <button onclick="simUnauthAdmin()">Unauth Admin</button>
          <button onclick="simBruteLock()">Brute Lockout</button>
        </div>
        <div class="section-label">Persistence &amp; Evasion</div>
        <div class="btn-grid">
          <button onclick="callApi('/api/keys', 'POST')">Create API Key</button>
          <button onclick="callApi('/api/audit/clear', 'POST')">Tamper Audit</button>
        </div>
        <div class="section-label">Collection &amp; Egress</div>
        <div class="btn-grid" style="margin-bottom:8px">
          <button onclick="callApi('/api/export')">Export Records</button>
          <button onclick="callApi('/api/pivot', 'POST')">Lateral Pivot</button>
        </div>
        <div class="field"><input id="hook" value="http://example.invalid/hook"></div>
        <button style="width:100%" onclick="sendHook()">Trigger Outbound Webhook</button>
      </section>

      <section class="card">
        <div class="card-head"><h2 class="card-title">CyberCore Sigma Ingest</h2></div>
        <div class="section-label">Replay 536 Imported Rules</div>
        <div class="stack" style="gap:6px">
          <button onclick="ingestSample('ps')">Encoded PowerShell (T1059.001)</button>
          <button onclick="ingestSample('lsass')">LSASS Access (T1003.001)</button>
          <button onclick="ingestSample('shadow')">Linux Shadow Read (T1003.008)</button>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><h2 class="card-title">Blue-Team Controls</h2></div>
        <div class="btn-grid">
          <button class="primary" onclick="runPlaybook()">Run Playbook</button>
          <button onclick="downloadNavigator()">Navigator JSON</button>
          <button onclick="callApi('/report')">Exercise Report</button>
          <button onclick="callApi('/api/unlock', 'POST')">Unlock Users</button>
          <button onclick="clearGreenUi()">Clear Green UI</button>
          <button onclick="restoreHits()">Restore Hits</button>
          <button class="danger" style="grid-column:span 2" onclick="resetLogs()">Reset Logs</button>
        </div>
      </section>
    </aside>

    <section class="stack">
      <div class="kpis">
        <div class="kpi"><div class="kpi-label">Active Alerts</div><div id="kpiAlerts" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Tactics Covered</div><div id="kpiTactics" class="kpi-val">0 / 15</div></div>
        <div class="kpi"><div class="kpi-label">Techniques Hit</div><div id="kpiTechs" class="kpi-val">0 / 706</div></div>
        <div class="kpi"><div class="kpi-label">Streamed Events</div><div id="kpiEvents" class="kpi-val">0</div></div>
      </div>

      <section class="card">
        <div class="card-head">
          <h2 class="card-title">Real-Time Alerts</h2>
          <span class="muted">Zero-delay rule evaluation</span>
        </div>
        <div id="liveAlerts" class="alerts-list"><div class="muted">Sign in as admin to stream Docker alerts.</div></div>
      </section>

      <div class="split-2">
        <section class="card">
          <div class="card-head">
            <h2 class="card-title">MITRE ATT&amp;CK Enterprise Matrix</h2>
            <span id="techSummary" class="muted">15 Tactics &middot; 706 Techniques &amp; Sub-Techniques</span>
          </div>
          <div id="matrix" class="matrix"><div class="muted">Sign in as admin to load matrix.</div></div>
          <div class="tech-toolbar">
            <input id="techSearch" placeholder="Search 706 techniques (e.g. T1110, Phishing, Token)..." oninput="renderTechniques()">
            <button id="btnAll" class="active" onclick="setFilter('all')">All</button>
            <button id="btnHit" onclick="setFilter('hit')">Live Hit</button>
            <button id="btnFully" onclick="setFilter('fully')">Fully Covered (346)</button>
            <button id="btnSigma" onclick="setFilter('sigma')">All Rules (474)</button>
            <button id="btnSubs" class="active" onclick="toggleSubs()">Include Subs</button>
            <button onclick="selectTactic('')">Clear Tactic</button>
          </div>
          <div id="techGrid" class="tech-grid"><div class="muted">Sign in as admin to load all 706 techniques.</div></div>
        </section>

        <section class="card">
          <div class="card-head">
            <h2 class="card-title">Live Docker Event Stream</h2>
            <div class="row" style="margin:0">
              <select id="sevFilter" onchange="renderFeed()" style="background:#0b1120;color:#e2e8f0;border:1px solid #263248;border-radius:6px;padding:4px 8px;font-size:12px">
                <option value="">All Sev</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
              </select>
              <select id="svcFilter" onchange="renderFeed()" style="background:#0b1120;color:#e2e8f0;border:1px solid #263248;border-radius:6px;padding:4px 8px;font-size:12px">
                <option value="">All Services</option><option value="web">web</option><option value="idp">idp</option><option value="internal-api">internal-api</option><option value="egress-proxy">egress-proxy</option><option value="runtime-watcher">runtime-watcher</option><option value="sigma-ingest">sigma-ingest</option>
              </select>
              <button id="pauseBtn" onclick="togglePause()">Pause</button>
            </div>
          </div>
          <div id="liveFeed" class="feed"><div class="muted">Waiting for events...</div></div>
        </section>
      </div>

      <section class="card">
        <div class="card-head"><h2 class="card-title">API Response Inspector</h2></div>
        <pre id="out">Ready.</pre>
      </section>
    </section>
  </main>
<script>
let token = "";
let es = null;
let feedEvents = [];
let streamPaused = false;
let catalog = null;
let lastCoverage = [];
let techCounts = {};
let baselineTechs = {};
let baselineTactics = {};
let selectedTactic = "";
let filterMode = "all";
let includeSubs = true;

const out = document.getElementById("out");
const authState = document.getElementById("authState");
const matrix = document.getElementById("matrix");
const techGrid = document.getElementById("techGrid");
const techSearch = document.getElementById("techSearch");
const techSummary = document.getElementById("techSummary");
const liveAlerts = document.getElementById("liveAlerts");
const liveFeed = document.getElementById("liveFeed");
const liveStatus = document.getElementById("liveStatus");
const liveDot = document.getElementById("liveDot");
const kpiAlerts = document.getElementById("kpiAlerts");
const kpiTactics = document.getElementById("kpiTactics");
const kpiTechs = document.getElementById("kpiTechs");
const kpiEvents = document.getElementById("kpiEvents");
const clockEl = document.getElementById("clock");

function tickClock() {
  clockEl.textContent = new Date().toLocaleTimeString([], {hour12: false});
}
tickClock();
setInterval(tickClock, 1000);

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function setFilter(mode) {
  filterMode = mode;
  document.getElementById("btnAll").className = mode === "all" ? "active" : "";
  document.getElementById("btnHit").className = mode === "hit" ? "active" : "";
  document.getElementById("btnFully").className = mode === "fully" ? "active" : "";
  document.getElementById("btnSigma").className = mode === "sigma" ? "active" : "";
  renderTechniques();
}

function toggleSubs() {
  includeSubs = !includeSubs;
  document.getElementById("btnSubs").className = includeSubs ? "active" : "";
  renderTechniques();
}

function selectTactic(tid) {
  selectedTactic = selectedTactic === tid ? "" : tid;
  renderCoverage(lastCoverage);
  renderTechniques();
}

function renderAlerts(alerts) {
  kpiAlerts.textContent = alerts.length;
  if (!alerts.length) {
    liveAlerts.innerHTML = "<div class='muted'>No alerts triggered yet.</div>";
    return;
  }
  const sorted = [...alerts].sort((a, b) => (a.severity === "high" ? -1 : 1) - (b.severity === "high" ? -1 : 1));
  liveAlerts.innerHTML = sorted.map(a =>
    `<div class="alert-row ${esc(a.severity)}">` +
    `<div><span class="badge sev-${esc(a.severity)}">${esc(a.severity)}</span> <strong>${esc(a.rule)}</strong> <span class="muted">(${esc(a.tactic)})</span><div class="muted">${esc(a.detail)}</div></div>` +
    `<span class="pill">&times;${esc(a.count)}</span></div>`
  ).join("");
}

function renderCoverage(tactics) {
  if (!tactics || !tactics.length) return;
  lastCoverage = tactics;
  const eff = tactics.map(t => {
    const cnt = Math.max(0, (t.count || 0) - (baselineTactics[t.id] || 0));
    return {...t, effCount: cnt, effCovered: cnt > 0};
  });
  const hit = eff.filter(t => t.effCovered).length;
  kpiTactics.textContent = `${hit} / ${eff.length}`;
  matrix.innerHTML = eff.map(t =>
    `<button class="tile ${t.effCovered ? "hit" : ""} ${selectedTactic === t.id ? "selected" : ""}" onclick="selectTactic('${esc(t.id)}')">` +
    `<div class="tile-id">${esc(t.id)}</div><div class="tile-name" title="${esc(t.name)}">${esc(t.name)}</div><div class="tile-cnt">${esc(t.effCount)} events</div></button>`
  ).join("");
}

function renderTechniques() {
  if (!catalog) return;
  const q = techSearch.value.trim().toLowerCase();
  const effCount = tid => Math.max(0, (techCounts[tid] || 0) - (baselineTechs[tid] || 0));
  const totalHit = catalog.techniques.filter(t => effCount(t.id) > 0).length;
  kpiTechs.textContent = `${totalHit} / ${catalog.techniques.length}`;

  const filtered = catalog.techniques.filter(t => {
    if (!includeSubs && t.sub) return false;
    if (selectedTactic && !t.tactics.includes(selectedTactic)) return false;
    if (filterMode === "hit" && !(effCount(t.id) > 0)) return false;
    if (filterMode === "fully" && !t.matekk_fully_covered) return false;
    if (filterMode === "sigma" && !(t.matekk_rules > 0)) return false;
    if (q && !t.id.toLowerCase().includes(q) && !t.name.toLowerCase().includes(q)) return false;
    return true;
  });

  techSummary.textContent = `Showing ${filtered.length} of ${catalog.techniques.length} (${totalHit} live hit)`;
  if (!filtered.length) {
    techGrid.innerHTML = "<div class='muted'>No matching techniques.</div>";
    return;
  }
  techGrid.innerHTML = filtered.map(t => {
    const cnt = effCount(t.id);
    const sigma = t.matekk_rules ? ` · ${t.matekk_rules}r` : "";
    return `<div class="tech ${cnt > 0 ? "hit" : ""}">` +
      `<div class="tech-top"><span>${esc(t.id)}</span><span>${cnt > 0 ? cnt + " hit" : esc(t.tactics.join(","))}${sigma}</span></div>` +
      `<div class="tech-name">${esc(t.name)}</div></div>`;
  }).join("");
}

function clearGreenUi() {
  baselineTechs = {...techCounts};
  baselineTactics = {};
  for (const t of lastCoverage) baselineTactics[t.id] = t.count || 0;
  renderCoverage(lastCoverage);
  renderTechniques();
  out.textContent = "Green UI cleared to baseline (0). New attacks will light up green; click Restore Hits to go back.";
}

function restoreHits() {
  baselineTechs = {};
  baselineTactics = {};
  renderCoverage(lastCoverage);
  renderTechniques();
  out.textContent = "Restored all live/historical hits.";
}

async function resetLogs() {
  baselineTechs = {};
  baselineTactics = {};
  await callApi("/reset", "POST");
}

async function loadCatalog() {
  if (catalog) return;
  const res = await fetch("/catalog", {headers: {Authorization: "Bearer " + token}});
  if (res.ok) {
    catalog = await res.json();
    renderTechniques();
  }
}

function togglePause() {
  streamPaused = !streamPaused;
  const btn = document.getElementById("pauseBtn");
  btn.textContent = streamPaused ? "Resume" : "Pause";
  btn.className = streamPaused ? "active" : "";
  if (!streamPaused) renderFeed();
}

function renderFeed() {
  const sevF = document.getElementById("sevFilter").value;
  const svcF = document.getElementById("svcFilter").value;
  const visible = feedEvents.filter(e => (!sevF || (e.severity || "low") === sevF) && (!svcF || e.service === svcF));
  kpiEvents.textContent = feedEvents.length;
  const header = `<div class="feed-line feed-head"><span>Service</span><span>Sev</span><span>Tactic</span><span>Event</span><span>Target</span><span>Attacker IP</span><span>Time</span></div>`;
  const rows = visible.map(e => {
    const svc = esc(e.service || "web");
    const sev = esc(e.severity || "low");
    const tgt = esc(e.target || e.path || e.username || e.file || e.rule || "-");
    const ip = esc(e.src_ip || "local");
    const ts = e.ts ? esc(new Date(e.ts).toLocaleTimeString([], {hour12: false})) : "";
    return `<div class="feed-line">` +
      `<span class="svc svc-${svc}">${svc}</span>` +
      `<span class="badge sev-${sev}" style="text-align:center">${sev}</span>` +
      `<span class="tac">${esc(e.tactic)}</span>` +
      `<span class="feed-cell" title="${esc(e.event)}">${esc(e.event)}</span>` +
      `<span class="feed-cell muted" title="${tgt}">${tgt}</span>` +
      `<span class="feed-cell" style="color:#fda4af" title="${ip}">${ip}</span>` +
      `<span class="ts">${ts}</span></div>`;
  });
  liveFeed.innerHTML = rows.length ? (header + rows.join("")) : "<div class='muted'>No matching events.</div>";
}

function pushFeed(events) {
  for (const e of events) feedEvents.unshift(e);
  feedEvents = feedEvents.slice(0, 120);
  if (!streamPaused) renderFeed();
}

function connectStream() {
  if (es) es.close();
  es = new EventSource("/stream?token=" + encodeURIComponent(token));
  es.onopen = () => { liveStatus.textContent = "Live"; liveDot.className = "dot live"; };
  es.onerror = () => { liveStatus.textContent = "Reconnecting"; liveDot.className = "dot"; };
  es.addEventListener("snapshot", ev => {
    const data = JSON.parse(ev.data);
    feedEvents = [];
    techCounts = data.technique_counts || {};
    if (!Object.keys(techCounts).length) {
      baselineTechs = {};
      baselineTactics = {};
    }
    renderAlerts(data.alerts || []);
    renderCoverage(data.coverage);
    renderTechniques();
    pushFeed(data.events || []);
  });
  es.addEventListener("update", ev => {
    const data = JSON.parse(ev.data);
    techCounts = data.technique_counts || {};
    renderAlerts(data.alerts || []);
    renderCoverage(data.coverage);
    renderTechniques();
    pushFeed(data.new_events || []);
  });
}

async function login() {
  const res = await fetch("/login", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({username: user.value, password: pass.value})
  });
  const data = await res.json();
  if (res.ok && data.access_token) {
    token = data.access_token;
    authState.textContent = `${user.value} (${data.role})`;
    if (data.role === "admin") {
      await loadCatalog();
      connectStream();
    }
  } else {
    authState.textContent = `Login failed (${res.status})`;
  }
  out.textContent = JSON.stringify(data, null, 2);
}

async function callApi(path, method = "GET") {
  const headers = token ? {Authorization: "Bearer " + token} : {};
  const res = await fetch(path, {method, headers});
  const data = await res.json();
  out.textContent = `${res.status} ${method} ${path}\n` + JSON.stringify(data, null, 2);
}

async function sendHook() {
  const headers = {"Content-Type": "application/json"};
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch("/api/webhook", {
    method: "POST",
    headers,
    body: JSON.stringify({url: hook.value})
  });
  const data = await res.json();
  out.textContent = `${res.status} POST /api/webhook\n` + JSON.stringify(data, null, 2);
}

const SAMPLES = {
  ps: {EventID: "4688", Image: "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", CommandLine: "powershell.exe -EncodedCommand SQBFAFgA"},
  lsass: {EventID: "10", TargetImage: "C:\\\\Windows\\\\System32\\\\lsass.exe", SourceImage: "C:\\\\temp\\\\dump.exe", GrantedAccess: "0x1010"},
  shadow: {CommandLine: "cat /etc/shadow", Image: "/bin/cat", log: "cat /etc/shadow"}
};

async function ingestSample(kind) {
  const headers = {"Content-Type": "application/json"};
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch("/api/ingest", {method: "POST", headers, body: JSON.stringify(SAMPLES[kind])});
  const data = await res.json();
  out.textContent = `${res.status} POST /api/ingest\n` + JSON.stringify(data, null, 2);
}

async function simUnauthAdmin() {
  const res = await fetch("/admin");
  const data = await res.json();
  out.textContent = `${res.status} GET /admin (unauth)\n` + JSON.stringify(data, null, 2);
}

async function simBruteLock() {
  let lastStatus = 0;
  for (let i = 0; i < 6; i++) {
    const res = await fetch("/login", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({username: "probe", password: "wrong"})});
    lastStatus = res.status;
  }
  out.textContent = `${lastStatus} POST /login (6x probe brute-force -> 429 lockout)`;
}

async function runPlaybook() {
  const hdr = token ? {Authorization: "Bearer " + token} : {};
  await fetch("/directory");
  await simUnauthAdmin();
  await simBruteLock();
  await fetch("/api/export", {headers: hdr});
  await fetch("/api/pivot", {method: "POST", headers: hdr});
  await fetch("/api/keys", {method: "POST", headers: hdr});
  await fetch("/api/audit/clear", {method: "POST", headers: hdr});
  await fetch("/api/webhook", {method: "POST", headers: {...hdr, "Content-Type": "application/json"}, body: JSON.stringify({url: "http://example.invalid/playbook"})});
  await ingestSample("ps");
  out.textContent = "Playbook completed (Recon, Unauth Admin, Brute Lockout, Export, Key, Audit Tamper, Webhook, Sigma PowerShell).";
}

async function downloadNavigator() {
  const res = await fetch("/navigator-layer", {headers: token ? {Authorization: "Bearer " + token} : {}});
  const data = await res.json();
  out.textContent = `${res.status} GET /navigator-layer (${(data.techniques || []).length} techniques)`;
  if (!res.ok) return;
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: "application/json"});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "attck-lab-layer.json";
  a.click();
}
</script>
</body>
</html>
"""
