/* PQC Workbench UI: a small single-page app. No framework, no build step, no inline scripts. */
"use strict";

const STATUS = { ready: "PQ ready", partial: "Partial", not_ready: "Not ready", error: "No response" };
const ASSET_STATUSES = ["ready", "partial", "not_ready"];   // assets never have "error": no-response results aren't stored
const CATS = { ssh_server: "SSH servers", ssh_client: "SSH clients", tls_server: "TLS services",
               tls_client: "TLS clients", ike_gateway: "VPN gateways (IKEv2)" };
const SCANNERS = { ssh: "SSH servers", tls: "TLS services (HTTPS, mail, LDAP, DB, RDP…)", ike: "IPsec/IKEv2 VPN gateways" };
// Chart colours come from the CSS variables, so they follow the light/dark theme.
const cssVar = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const COLORS = {}, CAT_COLORS = {};
function themeColors() {
  Object.assign(COLORS, { ready: cssVar("--ready"), partial: cssVar("--partial"), not_ready: cssVar("--notready"), error: cssVar("--error") });
  Object.assign(CAT_COLORS, { all: cssVar("--c-all"), ssh_server: cssVar("--c-ssh-server"), ssh_client: cssVar("--c-ssh-client"),
    tls_server: cssVar("--c-tls-server"), tls_client: cssVar("--c-tls-client"), ike_gateway: cssVar("--c-ike") });
  if (window.Chart) { Chart.defaults.color = cssVar("--muted"); Chart.defaults.borderColor = cssVar("--grid"); }
}
themeColors();
const ROLE_RANK = { viewer: 0, operator: 1, admin: 2 };

let me = null;
let charts = [];
let pollTimer = null;

// ------------------------------------------------------------------ helpers
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function badge(s) { return `<span class="badge ${esc(s)}">${esc(STATUS[s] || s)}</span>`; }
function when(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d) ? esc(iso) : esc(d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }));
}
function can(role) { return me && ROLE_RANK[me.role] >= ROLE_RANK[role]; }
function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.classList.remove("hidden");
  clearTimeout(toast.timer); toast.timer = setTimeout(() => t.classList.add("hidden"), 3500);
}
function issues(h, l) {
  const parts = [];
  if (h) parts.push(`<span class="sev high">${h} high</span>`);
  if (l) parts.push(`<span class="sev low">${l} low</span>`);
  return parts.join(" ") || '<span class="muted">—</span>';
}
function statusBar(counts) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0) || 1;
  return `<div class="bar">${ASSET_STATUSES.map(s =>
    `<span class="${s}" data-w="${(100 * (counts[s] || 0) / total).toFixed(2)}"></span>`).join("")}</div>`;
}
function applyWidths(root) { $$("[data-w]", root).forEach(el => { el.style.width = el.dataset.w + "%"; }); }

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", credentials: "same-origin", headers: {} };
  if (opts.body !== undefined) {
    init.body = JSON.stringify(opts.body);
    init.headers["Content-Type"] = "application/json";
  }
  if (init.method !== "GET" && me) init.headers["X-CSRF-Token"] = me.csrf;
  const res = await fetch("/api" + path, init);
  let data = null;
  try { data = await res.json(); } catch (e) { data = {}; }
  if (res.status === 401 && !opts.noRedirect) { me = null; location.hash = "#/login"; throw new Error(data.error || "Please sign in."); }
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function view(html) {
  charts.forEach(c => c.destroy()); charts = [];
  clearInterval(pollTimer); pollTimer = null;
  const app = $("#app"); app.innerHTML = html; applyWidths(app);
  return app;
}
function errorBox(msg) { return `<div class="error-box">${esc(msg)}</div>`; }

// ------------------------------------------------------------------ routing
const routes = [
  [/^#\/setup/, setupView, false], [/^#\/login/, loginView, false],
  [/^#\/?$/, dashboardView, true], [/^#\/assets\/(\d+)$/, assetView, true], [/^#\/assets/, assetsView, true],
  [/^#\/scans$/, scansView, true], [/^#\/lists\/new$/, listEditView, true], [/^#\/lists\/(\d+)$/, listEditView, true],
  [/^#\/runs\/(\d+)$/, runView, true], [/^#\/settings$/, settingsView, true], [/^#\/audit$/, auditView, true],
  [/^#\/account$/, accountView, true],
];

async function router() {
  const hash = location.hash || "#/";
  for (const [rx, fn, needsAuth] of routes) {
    const m = hash.match(rx);
    if (!m) continue;
    if (needsAuth && !me) {
      try { me = await api("/me", { noRedirect: true }); }
      catch (e) {
        const st = await api("/setup/status", { noRedirect: true }).catch(() => ({}));
        location.hash = st.needs_setup ? "#/setup" : "#/login"; return;
      }
    }
    chrome(hash);
    try { await fn(...m.slice(1)); } catch (e) { view(errorBox(e.message)); }
    return;
  }
  view('<div class="empty">Page not found. <a href="#/">Go to the dashboard</a></div>');
}

function chrome(hash) {
  const bar = $("#topbar");
  if (!me) { bar.classList.add("hidden"); $("#banner").classList.add("hidden"); return; }
  bar.classList.remove("hidden");
  $("#who").textContent = `${me.display_name || me.username} (${me.role})`;
  $$("#nav a").forEach(a => {
    a.classList.toggle("hidden", !!(a.dataset.role && !can(a.dataset.role)));
    const n = a.dataset.nav;
    a.classList.toggle("active", (n === "dashboard" && (hash === "#/" || hash === "#")) ||
      (n !== "dashboard" && hash.startsWith("#/" + n)) || (n === "scans" && /^#\/(lists|runs)/.test(hash)));
  });
  const banner = $("#banner");
  if (!me.public_ack) {
    banner.innerHTML = "Scans only reach <b>internal addresses</b>. Public addresses are skipped until an admin " +
      "acknowledges public assessment" + (can("admin") ? ' in <a href="#/settings">Settings</a>.' : ".");
    banner.classList.remove("hidden");
  } else banner.classList.add("hidden");
}

// ------------------------------------------------------------- setup/login
async function setupView() {
  const token = new URLSearchParams((location.hash.split("?")[1]) || "").get("token") || "";
  const app = view(`<div class="auth card"><h1>Set up PQC Workbench</h1>
    <p class="sub">Create the first admin account. The setup link is printed in the container log
    (<code>docker compose logs</code>).</p><div id="err"></div>
    <form id="f">
      <div class="field"><label>Setup token</label><input type="text" name="token" value="${esc(token)}" required></div>
      <div class="field"><label>Organisation name</label><input type="text" name="org_name" placeholder="e.g. Example Corp"></div>
      <div class="field"><label>Admin username</label><input type="text" name="username" autocomplete="username" required></div>
      <div class="field"><label>Password</label><input type="password" name="password" autocomplete="new-password" required>
        <div class="help">At least 12 characters.</div></div>
      <div class="field"><label>Repeat password</label><input type="password" name="password2" autocomplete="new-password" required></div>
      <button class="primary" type="submit">Create admin account</button></form></div>`);
  $("#f", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = Object.fromEntries(new FormData(ev.target));
    if (f.password !== f.password2) { $("#err").innerHTML = errorBox("The passwords don't match."); return; }
    try {
      await api("/setup", { method: "POST", body: f, noRedirect: true });
      me = await api("/me"); location.hash = "#/";
    } catch (e) { $("#err").innerHTML = errorBox(e.message); }
  });
}

async function loginView() {
  me = null; chrome("");
  const st = await api("/setup/status", { noRedirect: true }).catch(() => ({}));
  if (st.needs_setup) { location.hash = "#/setup"; return; }
  const app = view(`<div class="auth card"><h1>PQC Workbench</h1>
    <p class="sub">${esc(st.org_name || "Sign in")}</p><div id="err"></div>
    <form id="f"><div class="field"><label>Username</label><input type="text" name="username" autocomplete="username" required autofocus></div>
    <div class="field"><label>Password</label><input type="password" name="password" autocomplete="current-password" required></div>
    <button class="primary" type="submit">Sign in</button></form>
    <p class="small muted">v${esc(st.version || "")}</p></div>`);
  $("#f", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    try {
      await api("/login", { method: "POST", body: Object.fromEntries(new FormData(ev.target)), noRedirect: true });
      me = await api("/me"); location.hash = "#/";
    } catch (e) { $("#err").innerHTML = errorBox(e.message); }
  });
}

// ---------------------------------------------------------------- dashboard
async function dashboardView() {
  const d = await api("/dashboard");
  const cats = Object.keys(CATS).filter(c => Object.values(d.tiles[c]).some(n => n));
  const all = { ready: 0, partial: 0, not_ready: 0 };
  cats.forEach(c => Object.keys(all).forEach(s => all[s] += d.tiles[c][s]));
  const assessed = all.ready + all.partial + all.not_ready;
  const pct = assessed ? Math.round(100 * all.ready / assessed) : 0;
  const tile = (label, c, link) => {
    const a = c.ready + c.partial + c.not_ready;
    return `<a class="card tile" href="${link}"><div class="l">${esc(label)}</div>
      <div class="n">${a ? Math.round(100 * c.ready / a) : 0}%<span class="muted"> PQ ready</span></div>
      ${statusBar(c)}<div class="small muted">${c.ready} ready · ${c.partial} partial · ${c.not_ready} not ready</div></a>`;
  };
  if (!d.totals.assets) {
    view(`<h1>Dashboard</h1><p class="sub">${esc(me.org_name || "")}</p>
      <div class="card empty"><h2>No results yet</h2><p>Create a target list and run a scan to see results here.</p>
      ${can("operator") ? '<a class="button primary" href="#/lists/new">New target list</a>' : ""}</div>
      ${runsTable(d.active_runs.concat(d.recent_runs), "Runs")}`);
    if (d.active_runs.length) pollTimer = setInterval(() => location.hash === "#/" && dashboardView(), 5000);
    return;
  }
  const app = view(`<div class="row"><div><h1>Dashboard</h1><div class="sub">${me.org_name ? esc(me.org_name) + " · " : ""}${d.totals.assets} assets · ${d.totals.runs} runs</div></div><div class="spacer"></div>
      ${can("operator") ? '<a class="button" href="#/scans">Run a scan</a>' : ""}</div>
    <div class="card"><div class="row"><div><div class="small muted">Overall</div>
      <div class="tile"><div class="n">${pct}%<span class="muted"> of ${assessed} assets use post-quantum key exchange by default</span></div></div></div></div>
      ${statusBar(all)}</div>
    <div class="grid" id="tiles">${cats.map(c => tile(CATS[c], d.tiles[c], "#/assets?category=" + c)).join("")}</div>
    <div class="grid2"><div><h2>PQ readiness over time</h2><div class="card"><div class="chartbox"><canvas id="c1"></canvas></div></div></div>
      <div><h2 class="row">Status mix over time <select id="mixcat" class="inline">${["all"].concat(cats).map(c =>
        `<option value="${c}">${c === "all" ? "All assets" : esc(CATS[c])}</option>`).join("")}</select></h2>
      <div class="card"><div class="chartbox"><canvas id="c2"></canvas></div></div></div></div>
    <h2>Recent changes</h2>${changesTable(d.changes)}
    ${runsTable(d.active_runs.concat(d.recent_runs), "Runs")}`);
  $("#tiles").style.marginTop = "12px";
  const labels = d.series.labels;
  charts.push(new Chart($("#c1"), {
    type: "line",
    data: { labels, datasets: ["all"].concat(cats).map(c => ({
      label: c === "all" ? "All assets" : CATS[c], data: d.series.data[c].pct, borderColor: CAT_COLORS[c],
      backgroundColor: CAT_COLORS[c], borderWidth: c === "all" ? 3 : 2, tension: .25, spanGaps: true,
      pointRadius: labels.length > 30 ? 0 : 3 })) },
    options: { maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
      scales: { y: { min: 0, max: 100, ticks: { callback: v => v + "%" } } },
      plugins: { tooltip: { callbacks: { label: c => `${c.dataset.label}: ${c.parsed.y == null ? "—" : c.parsed.y + "%"}` } } } }
  }));
  const mix = c => ({ labels, datasets: ASSET_STATUSES.map(s => ({
    label: STATUS[s], data: d.series.data[c][s], backgroundColor: COLORS[s], stack: "s" })) });
  const c2 = new Chart($("#c2"), { type: "bar", data: mix("all"),
    options: { maintainAspectRatio: false, scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
               interaction: { mode: "index", intersect: false } } });
  charts.push(c2);
  $("#mixcat").addEventListener("change", ev => { c2.data = mix(ev.target.value); c2.update(); });
  if (d.active_runs.length) pollTimer = setInterval(() => location.hash === "#/" && refreshRuns(), 4000);
}

async function refreshRuns() {
  const d = await api("/dashboard").catch(() => null);
  if (!d) return;
  if (!d.active_runs.length) { clearInterval(pollTimer); dashboardView(); }
}

function changesTable(changes) {
  if (!changes.length) return '<div class="card empty">No status changes yet. Changes appear after an asset has been scanned twice.</div>';
  return `<table><thead><tr><th>When</th><th>Asset</th><th>Change</th><th>Now</th></tr></thead><tbody>${changes.map(c =>
    `<tr class="click" data-href="#/assets/${c.asset_id}"><td class="small">${when(c.at)}</td>
     <td><b>${esc(c.name)}</b><div class="small muted">${esc(CATS[c.category] || c.category)}</div></td>
     <td class="change ${c.kind}">${c.kind === "improved" ? "▲ improved" : "▼ regressed"}<div class="small">${esc(STATUS[c.from])} → ${esc(STATUS[c.to])}</div></td>
     <td class="mono small">${esc(c.summary)}</td></tr>`).join("")}</tbody></table>`;
}

function runsTable(runs, title) {
  if (!runs.length) return "";
  return `<h2>${esc(title)}</h2><table><thead><tr><th>#</th><th>List</th><th>Type</th><th>State</th><th>Started</th><th>Result</th></tr></thead><tbody>${runs.map(r => {
    const s = r.summary || {};
    const res = r.state === "done" ? (s.assets != null ? `${s.ready || 0} ready · ${s.partial || 0} partial · ${s.not_ready || 0} not ready · ${s.error || 0} no response${s.skipped ? ` · ${s.skipped} skipped` : ""}` : esc(r.error || "")) : esc(r.error || "");
    return `<tr class="click" data-href="#/runs/${r.id}"><td>${r.id}</td><td>${esc(r.list_name || "")}</td><td>${esc(r.kind.toUpperCase())}</td>
      <td><span class="badge ${esc(r.state)}">${esc(r.state)}</span></td><td class="small">${when(r.started_at || r.queued_at)}</td><td class="small">${res}</td></tr>`;
  }).join("")}</tbody></table>`;
}

// ------------------------------------------------------------------- assets
async function assetsView() {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const params = new URLSearchParams();
  ["category", "status", "q", "product"].forEach(k => q.get(k) && params.set(k, q.get(k)));
  const d = await api("/assets?" + params.toString());
  const app = view(`<h1>Assets</h1><p class="sub">Everything the workbench has scanned or observed, with its current status.</p>
    <form id="filters" class="row">
      <select name="category"><option value="">All categories</option>${Object.entries(CATS).map(([k, v]) =>
        `<option value="${k}" ${q.get("category") === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
      <select name="status"><option value="">Any status</option>${ASSET_STATUSES.map(k => [k, STATUS[k]]).map(([k, v]) =>
        `<option value="${k}" ${q.get("status") === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
      <select name="product"><option value="">Any software</option>${d.products.map(p =>
        `<option value="${esc(p.name)}" ${q.get("product") === p.name ? "selected" : ""}>${esc(p.name)} (${p.count})</option>`).join("")}</select>
      <input type="text" name="q" placeholder="Search name, software or key exchange…" value="${esc(q.get("q") || "")}">
      <button type="submit">Filter</button></form>
    <p class="small muted">${d.assets.length} asset(s)</p>
    ${d.assets.length ? `<table><thead><tr><th>Status</th><th>Asset</th><th>Software</th><th>Category</th><th>Key exchange</th><th>Other issues</th><th>Last seen</th></tr></thead><tbody>${d.assets.map(a =>
      `<tr class="click" data-href="#/assets/${a.id}"><td>${badge(a.current_status)}</td>
       <td><b>${esc(a.display_name)}</b></td>
       <td class="small">${a.product ? `<b>${esc(a.product)}</b>` : ""}${a.software && a.software !== a.product ? `<div class="muted">${esc(a.software.slice(0, 80))}</div>` : ""}</td>
       <td class="small">${esc(CATS[a.category] || a.category)}</td>
       <td class="mono small">${esc(a.summary || "")}${a.pq_algorithms.map(p => ` <span class="chip pq">${esc(p)}</span>`).join("")}</td>
       <td>${issues(a.issues_high, a.issues_low)}</td><td class="small">${when(a.last_seen)}</td></tr>`).join("")}</tbody></table>`
      : '<div class="card empty">No assets match.</div>'}`);
  $$("#filters select, #filters input", app).forEach(el => el.style.width = "auto");
  $("#filters input[name=q]", app).style.flex = "1";
  $("#filters", app).addEventListener("submit", ev => {
    ev.preventDefault();
    const p = new URLSearchParams();
    for (const [k, v] of new FormData(ev.target)) if (v) p.set(k, v);
    location.hash = "#/assets" + (p.toString() ? "?" + p : "");
  });
}

function fixCard(fx) {
  return `<h2>How to fix</h2><div class="card fix"><ol class="tight">${(fx.steps || []).map(x => `<li>${esc(x)}</li>`).join("")}</ol>
    ${fx.config ? `<div class="small muted">${esc(fx.config_where || "")}:</div><pre class="code">${esc(fx.config)}</pre>` : ""}
    <div class="small muted">Check the result:</div><pre class="code">${esc(fx.verify || "")}</pre>
    <div class="small muted">${esc(fx.verify_note || "")}</div>
    ${(fx.caveats || []).length ? `<ul class="tight small muted">${fx.caveats.map(c => `<li>${esc(c)}</li>`).join("")}</ul>` : ""}</div>`;
}

async function assetView(id) {
  const a = await api("/assets/" + id);
  const cur = a.current || { detail: {} };
  const det = cur.detail || {};
  const algs = det.algorithms || {};
  const timeline = a.timeline.slice().reverse();
  const cert = det.cert;
  view(`<p class="small"><a href="#/assets">← Assets</a></p>
    <div class="row"><h1>${esc(a.display_name)}</h1>${badge(a.current_status)}</div>
    <div class="sub">${esc(CATS[a.category] || a.category)} · first seen ${when(a.first_seen)} · last seen ${when(a.last_seen)}</div>
    <div class="card"><h3>Status history</h3><div class="timeline">${timeline.map(o =>
      `<span class="${esc(o.status)}" title="${esc(new Date(o.observed_at).toLocaleString())}: ${esc(STATUS[o.status])}"></span>`).join("")}</div>
      <div class="small muted">${timeline.length} observation(s), oldest on the left</div></div>
    <div class="grid2"><div><h2>Findings</h2><div class="card"><ul class="tight">${(det.findings || []).map(f => `<li>${esc(f)}</li>`).join("") || "<li class='muted'>None</li>"}</ul></div>
      <h2>Recommended actions</h2><div class="card"><ul class="tight">${(det.recommendations || []).map(f => `<li>${esc(f)}</li>`).join("") || "<li class='muted'>None</li>"}</ul></div>
      ${det.fix ? fixCard(det.fix) : ""}</div>
      <div><h2>Details</h2><div class="card"><dl class="kv">
        <dt>Key exchange</dt><dd class="mono">${esc(cur.summary || "")}</dd>
        <dt>Software</dt><dd>${esc(cur.software || "—")}${det.identified ? ` <span class="small muted">(${esc(det.identified.confidence || "")} confidence)</span>
          <ul class="tight small muted">${(det.identified.evidence || []).map(e => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}</dd>
        ${det.endpoint ? `<dt>Endpoint</dt><dd class="mono">${esc(det.endpoint)}</dd>` : ""}
        ${det.service ? `<dt>Protocol</dt><dd>${esc(det.service)}</dd>` : ""}
        ${det.tls_versions ? `<dt>TLS versions</dt><dd>${det.tls_versions.map(v => `<span class="chip">${esc(v)}</span>`).join("")}</dd>` : ""}
        ${Object.entries(algs).map(([k, v]) => `<dt>${esc({ kex: "Key exchange", hostkey: "Host keys", cipher: "Ciphers", mac: "MACs", prf: "PRF" }[k] || k)}</dt>
          <dd>${(v || []).map(x => `<span class="chip ${/mlkem|ml-kem|sntrup|kyber/i.test(x) ? "pq" : ""}">${esc(x)}</span>`).join("") || "—"}</dd>`).join("")}
        ${cert ? `<dt>Certificate</dt><dd>${esc(cert.subject || "")} · <span class="mono">${esc(cert.key || "")} / ${esc(cert.signature || "")}</span> · expires ${esc((cert.not_after || "").slice(0, 10))}</dd>` : ""}
      </dl></div></div></div>
    <h2>Observations</h2><table><thead><tr><th>When</th><th>Status</th><th>Key exchange</th><th>Issues</th><th>Run</th></tr></thead><tbody>${a.timeline.map(o =>
      `<tr><td class="small">${when(o.observed_at)}</td><td>${badge(o.status)}</td><td class="mono small">${esc(o.summary || "")}</td>
       <td>${issues(o.issues_high, o.issues_low)}</td><td>${o.run_id ? `<a href="#/runs/${o.run_id}">#${o.run_id}</a>` : "—"}</td></tr>`).join("")}</tbody></table>`);
}

// -------------------------------------------------------------------- scans
async function scansView() {
  const [l, r, sc] = await Promise.all([api("/lists"), api("/runs?limit=30"), api("/schedules")]);
  const app = view(`<div class="row"><div><h1>Scans</h1><div class="sub">Target lists and scan runs.</div></div><div class="spacer"></div>
      ${can("operator") ? '<a class="button primary" href="#/lists/new">New target list</a>' : ""}</div>
    <h2>Target lists</h2>${l.lists.length ? `<table><thead><tr><th>Name</th><th>Scanner</th><th>Targets</th><th>Last run</th><th></th></tr></thead><tbody>${l.lists.map(x => {
      const lr = x.last_run;
      return `<tr><td><a href="#/lists/${x.id}"><b>${esc(x.name)}</b></a><div class="small muted">${esc(x.description || "")}
        ${x.tags.map(t => `<span class="chip">${esc(t)}</span>`).join("")}</div></td><td>${esc(x.scanner.toUpperCase())}</td>
        <td class="num">${x.target_count}</td>
        <td class="small">${lr ? `<a href="#/runs/${lr.id}">#${lr.id}</a> <span class="badge ${esc(lr.state)}">${esc(lr.state)}</span> ${when(lr.finished_at)}` : '<span class="muted">never</span>'}</td>
        <td>${can("operator") ? `<button data-run="${x.id}">Run now</button>` : ""}</td></tr>`;
    }).join("")}</tbody></table>` : '<div class="card empty">No target lists yet.</div>'}
    <h2>Schedules</h2>${sc.schedules.length ? scheduleRows(sc.schedules, { showList: true, runNow: can("operator") }) +
      '<p class="small muted">Add, edit or pause a schedule from its target list\'s page.</p>'
      : `<div class="card empty">No schedules yet. Open a target list and choose <b>Add schedule</b>.</div>`}
    ${runsTable(r.runs, "Recent runs") || '<h2>Recent runs</h2><div class="card empty">No runs yet.</div>'}`);
  $$("[data-run]", app).forEach(b => b.addEventListener("click", async () => {
    b.disabled = true;
    try { const res = await api(`/lists/${b.dataset.run}/run`, { method: "POST", body: {} }); location.hash = "#/runs/" + res.id; }
    catch (e) { toast(e.message); b.disabled = false; }
  }));
  bindRunNow(app, sc.schedules);
  const active = r.runs.some(x => x.state === "queued" || x.state === "running");
  if (active) pollTimer = setInterval(() => location.hash === "#/scans" && scansView(), 5000);
}

async function listEditView(id) {
  const isNew = !id;
  const l = isNew ? { name: "", scanner: "tls", description: "", tags: [], options: {}, targets_text: "" } : await api("/lists/" + id);
  const ro = !can("operator");
  const o = l.options || {};
  const app = view(`<p class="small"><a href="#/scans">← Scans</a></p><h1>${isNew ? "New target list" : esc(l.name)}</h1>
    <div id="msg"></div>
    <form id="f" class="card">
      <div class="grid2"><div>
        <div class="field"><label>Name</label><input type="text" name="name" value="${esc(l.name)}" required ${ro ? "disabled" : ""}></div>
        <div class="field"><label>Scanner</label><select name="scanner" ${isNew && !ro ? "" : "disabled"}>${Object.entries(SCANNERS).map(([k, v]) =>
          `<option value="${k}" ${l.scanner === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
          ${isNew ? "" : '<div class="help">The scanner of an existing list can\'t change.</div>'}</div>
        <div class="field"><label>Description</label><input type="text" name="description" value="${esc(l.description || "")}" ${ro ? "disabled" : ""}></div>
        <div class="field"><label>Tags</label><input type="text" name="tags" value="${esc((l.tags || []).join(", "))}" placeholder="site:hq, env:prod" ${ro ? "disabled" : ""}>
          <div class="help">Comma-separated. Used for filtering in later versions.</div></div>
        <h3>Options</h3><div class="row">
          <div class="field"><label>Parallel targets</label><input type="number" name="workers" min="1" max="128" value="${esc(o.workers || "")}" placeholder="default" ${ro ? "disabled" : ""}></div>
          <div class="field"><label>Timeout (s)</label><input type="number" name="timeout" min="1" max="60" step="0.5" value="${esc(o.timeout || "")}" placeholder="default" ${ro ? "disabled" : ""}></div></div>
        <div id="opt-tls" class="field"><label class="check"><input type="checkbox" name="pq_only" ${o.pq_only ? "checked" : ""} ${ro ? "disabled" : ""}> PQ checks only (skip TLS versions, certificate and headers)</label>
          <label class="check"><input type="checkbox" name="passive" ${o.passive ? "checked" : ""} ${ro ? "disabled" : ""}> Passive identification (no extra probes)</label>
          <div class="help">Server software is identified from what the scan already sees. Unless this is ticked, it also
            requests a page that doesn't exist (shows as a 404 in the server's log) and sends one extra handshake.</div></div>
        <div id="opt-ike" class="field"><label class="check"><input type="checkbox" name="full" ${o.full ? "checked" : ""} ${ro ? "disabled" : ""}> List every classical DH group (more probes)</label>
          <label class="check"><input type="checkbox" name="no_ikev1" ${o.no_ikev1 ? "checked" : ""} ${ro ? "disabled" : ""}> Skip the IKEv1 probe</label></div>
      </div><div>
        <div class="field"><label>Targets</label><textarea class="mono" name="targets_text" placeholder="one per line" ${ro ? "disabled" : ""}>${esc(l.targets_text || "")}</textarea>
          <div class="help" id="thelp"></div></div>
      </div></div>
      ${ro ? "" : `<div class="row"><button class="primary" type="submit">Save</button>${isNew ? "" : '<button type="button" id="saverun">Save and run now</button><div class="spacer"></div><button type="button" class="danger" id="del">Delete list</button>'}</div>`}
    </form>${isNew ? "" : '<div id="schedules"></div>'}`);
  if (!isNew) listSchedules(app, id).catch(e => { $("#schedules", app).innerHTML = errorBox(e.message); });
  const help = {
    ssh: "Host names, IPs, host:port, [IPv6]:port or CIDR ranges (e.g. 10.0.5.0/24). Default port 22.",
    tls: "Host names, URLs (https://app:8443, smtp://mail, imaps://mail, ldap://dc01, postgres://db, rdp://host), IPs or CIDR ranges. CSV with url,sni,protocol columns also works.",
    ike: "VPN gateway host names, IPs, host:4500 (NAT-T) or CIDR ranges. UDP 500 by default.",
  };
  const sync = () => {
    const s = $("[name=scanner]", app).value;
    $("#thelp").textContent = help[s];
    $("#opt-tls").classList.toggle("hidden", s !== "tls"); $("#opt-ike").classList.toggle("hidden", s !== "ike");
  };
  $("[name=scanner]", app).addEventListener("change", sync); sync();
  if (ro) return;
  const save = async run => {
    const f = new FormData($("#f"));
    const opts = {};
    if (f.get("workers")) opts.workers = Number(f.get("workers"));
    if (f.get("timeout")) opts.timeout = Number(f.get("timeout"));
    ["pq_only", "passive", "full", "no_ikev1"].forEach(k => { if (f.get(k)) opts[k] = true; });
    const body = { name: f.get("name"), scanner: $("[name=scanner]", app).value, description: f.get("description"),
      tags: (f.get("tags") || "").split(",").map(s => s.trim()).filter(Boolean), options: opts, targets_text: f.get("targets_text") };
    try {
      const res = await api(isNew ? "/lists" : "/lists/" + id, { method: isNew ? "POST" : "PUT", body });
      if (run) { const r = await api(`/lists/${res.id}/run`, { method: "POST", body: {} }); location.hash = "#/runs/" + r.id; return; }
      if (res.warnings.length) { $("#msg").innerHTML = `<div class="warn-box">${res.warnings.map(esc).join("<br>")}</div>`; }
      toast(`Saved ${res.targets} target(s).`);
      if (isNew) location.hash = "#/lists/" + res.id;
    } catch (e) { $("#msg").innerHTML = errorBox(e.message); window.scrollTo(0, 0); }
  };
  $("#f").addEventListener("submit", ev => { ev.preventDefault(); save(false); });
  if (!isNew) {
    $("#saverun").addEventListener("click", () => save(true));
    $("#del").addEventListener("click", async () => {
      if (!confirm(`Delete the list "${l.name}"? Its scan history stays.`)) return;
      try { await api("/lists/" + id, { method: "DELETE" }); location.hash = "#/scans"; } catch (e) { toast(e.message); }
    });
  }
}

// ---------------------------------------------------------------- schedules
const NOTIFY = { never: "Don't email", always: "After every run", changes: "When something changes or the scan fails",
                 failure: "Only if the scan fails" };
const DOW = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

function scheduleRows(list, { showList = false, actions = false, runNow = false } = {}) {
  if (!list.length) return '<div class="card empty">No schedules yet.</div>';
  return `<table><thead><tr><th>Schedule</th>${showList ? "<th>Target list</th>" : ""}<th>Next run</th><th>Email</th><th>Last run</th>${actions || runNow ? "<th></th>" : ""}</tr></thead><tbody>${list.map(s =>
    `<tr><td><b>${esc(s.name)}</b>${s.enabled ? "" : ' <span class="badge paused">paused</span>'}<div class="small muted">${esc(s.describe)} · ${esc(zoneName(s.timezone))}</div></td>
     ${showList ? `<td><a href="#/lists/${s.list_id}">${esc(s.list_name)}</a> <span class="small muted">${esc(s.scanner.toUpperCase())}</span></td>` : ""}
     <td class="small">${s.enabled ? when(s.next_run_at) : '<span class="muted">—</span>'}</td>
     <td class="small">${s.notify_when === "never" ? '<span class="muted">off</span>' : `${esc(NOTIFY[s.notify_when])}<div class="muted">${esc(s.recipients.join(", "))}</div>`}</td>
     <td class="small">${s.last_run_id ? `<a href="#/runs/${s.last_run_id}">#${s.last_run_id}</a> ${s.last_state ? `<span class="badge ${esc(s.last_state)}">${esc(s.last_state)}</span>` : ""}
        ${s.last_notify ? `<div class="muted">${esc(s.last_notify)}</div>` : ""}` : '<span class="muted">never</span>'}</td>
     ${actions || runNow ? `<td class="actions"><button class="primary" data-srun="${s.id}" title="Run this scan now${s.notify_when === "never" ? "" : " and email the results as configured"}">Run now</button>${actions ? ` <button data-sedit="${s.id}">Edit</button> <button data-spause="${s.id}">${s.enabled ? "Pause" : "Resume"}</button> <button class="danger" data-sdel="${s.id}">Delete</button>` : ""}</td>` : ""}</tr>`).join("")}</tbody></table>`;
}

function scheduleBody(s) {
  return { list_id: s.list_id, name: s.name, mode: s.mode, preset: s.preset, cron: s.cron, enabled: !!s.enabled,
           notify_when: s.notify_when, recipients: s.recipients };
}

function scheduleForm(s, zone, mailOk) {
  const p = s.preset || { freq: "daily", time: "02:00", dow: 1, dom: 1, minute: 0 };
  const opt = (v, cur, label) => `<option value="${esc(v)}" ${String(v) === String(cur) ? "selected" : ""}>${esc(label)}</option>`;
  return `<form id="sf" class="card"><h3>${s.id ? "Edit schedule" : "New schedule"}</h3><div id="smsg"></div>
    <div class="grid2"><div>
      <div class="field"><label>Name</label><input type="text" name="name" value="${esc(s.id ? s.name : "")}" placeholder="optional, e.g. Nightly DMZ scan"></div>
      <div class="field"><label>Repeat</label><select name="mode">${opt("preset", s.mode || "preset", "Simple")}${opt("cron", s.mode, "Cron expression")}</select></div>
      <div id="sp-preset"><div class="row">
        <div class="field"><label>Every</label><select name="freq">${["hourly", "daily", "weekly", "monthly"].map(f => opt(f, p.freq, { hourly: "Hour", daily: "Day", weekly: "Week", monthly: "Month" }[f])).join("")}</select></div>
        <div class="field" id="sp-dow"><label>On</label><select name="dow">${DOW.map((d, i) => opt(i, p.dow ?? 1, d)).join("")}</select></div>
        <div class="field narrow" id="sp-dom"><label>Day of month</label><input type="number" name="dom" min="1" max="28" value="${esc(p.dom || 1)}"></div>
        <div class="field narrow" id="sp-time"><label>At</label><input type="time" name="time" value="${esc(p.time || "02:00")}"></div>
        <div class="field narrow" id="sp-minute"><label>Minute past</label><input type="number" name="minute" min="0" max="59" value="${esc(p.minute ?? 0)}"></div>
      </div></div>
      <div id="sp-cron" class="field"><label>Cron expression</label><input type="text" class="mono" name="cron" value="${esc(s.mode === "cron" ? s.cron : "")}" placeholder="30 2 * * 1-5">
        <div class="help">minute hour day-of-month month day-of-week, e.g. <code>30 2 * * 1-5</code> = 02:30 on weekdays. At most every 15 minutes.</div></div>
      <div class="preview" id="sprev"></div>
      <div class="help">Times are in ${esc(zoneName(zone))}${can("admin") ? ' (change under <a href="#/settings">Settings</a>)' : ""}.</div>
    </div><div>
      <div class="field"><label>Email results</label><select name="notify_when">${Object.entries(NOTIFY).map(([k, v]) => opt(k, s.notify_when || "never", v)).join("")}</select></div>
      <div class="field" id="sp-rcpt"><label>Send to</label><textarea class="short" name="recipients" placeholder="one address per line">${esc((s.recipients || []).join("\n"))}</textarea>
        <div class="help">The email has the result summary and changes; the full scanner report is attached.${mailOk ? "" : " <b>Email isn't set up yet</b>" + (can("admin") ? ' — configure it under <a href="#/settings">Settings</a>.' : "; ask an admin.")}</div></div>
      <div class="field"><label class="check"><input type="checkbox" name="enabled" ${s.enabled === 0 ? "" : "checked"}> Enabled</label></div>
    </div></div>
    <div class="row"><button class="primary" type="submit">Save schedule</button><button type="button" id="scancel">Cancel</button></div></form>`;
}

function bindScheduleForm(root, s, listId, done) {
  const f = $("#sf", root);
  const val = n => f.elements[n].value;
  const timing = () => ({ mode: val("mode"), cron: val("cron"),
    preset: { freq: val("freq"), time: val("time"), dow: Number(val("dow")), dom: Number(val("dom")), minute: Number(val("minute")) } });
  let t = null;
  const preview = async () => {
    const el = $("#sprev", root);
    if (!el || !f.isConnected) return;
    if (val("mode") === "cron" && !val("cron").trim()) { el.textContent = ""; return; }
    try {
      const r = await api("/schedules/preview", { method: "POST", body: timing() });
      el.classList.remove("bad");
      el.textContent = "Next runs: " + r.next.slice(0, 3).map(x => new Date(x).toLocaleString(undefined, { weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })).join(" · ");
    } catch (e) { el.classList.add("bad"); el.textContent = e.message; }
  };
  const sync = () => {
    const cronMode = val("mode") === "cron", fq = val("freq");
    $("#sp-preset", root).classList.toggle("hidden", cronMode);
    $("#sp-cron", root).classList.toggle("hidden", !cronMode);
    $("#sp-dow", root).classList.toggle("hidden", fq !== "weekly");
    $("#sp-dom", root).classList.toggle("hidden", fq !== "monthly");
    $("#sp-time", root).classList.toggle("hidden", fq === "hourly");
    $("#sp-minute", root).classList.toggle("hidden", fq !== "hourly");
    $("#sp-rcpt", root).classList.toggle("hidden", val("notify_when") === "never");
    clearTimeout(t); t = setTimeout(preview, 300);
  };
  f.addEventListener("input", sync); f.addEventListener("change", sync); sync();
  $("#scancel", root).addEventListener("click", () => { clearTimeout(t); done(false); });
  f.addEventListener("submit", async ev => {
    ev.preventDefault();
    const body = { ...timing(), list_id: listId, name: val("name"), enabled: f.elements.enabled.checked,
      notify_when: val("notify_when"), recipients: val("notify_when") === "never" ? [] : val("recipients").split(/[\s,;]+/).filter(Boolean) };
    try {
      const r = await api(s.id ? "/schedules/" + s.id : "/schedules", { method: s.id ? "PUT" : "POST", body });
      clearTimeout(t);
      toast(r.enabled ? `Saved. Next run ${new Date(r.next_run_at).toLocaleString()}.` : "Saved (paused).");
      if (r.warnings && r.warnings.length) setTimeout(() => toast(r.warnings[0]), 3600);
      done(true);
    } catch (e) { $("#smsg", root).innerHTML = errorBox(e.message); }
  });
}

// "Run now" on a schedule: runs it immediately as that schedule (its email setting applies); the timetable is unchanged.
function bindRunNow(box, schedules) {
  $$("[data-srun]", box).forEach(b => b.addEventListener("click", async ev => {
    ev.stopPropagation();
    const s = schedules.find(x => x.id === Number(b.dataset.srun));
    const mail = s.notify_when === "never" ? "" :
      `\n\nResults will be emailed to ${s.recipients.join(", ")} (${NOTIFY[s.notify_when].toLowerCase()}).`;
    if (!confirm(`Run "${s.name}" now?${mail}\n\nThe schedule's next run stays as planned.`)) return;
    b.disabled = true;
    try {
      const r = await api("/schedules/" + s.id + "/run", { method: "POST" });
      toast(`Run #${r.id} started.`);
      location.hash = "#/runs/" + r.id;
    } catch (e) { toast(e.message); b.disabled = false; }
  }));
}

async function listSchedules(root, listId) {
  const box = $("#schedules", root);
  if (!box) return;
  const d = await api("/schedules?list_id=" + listId);
  const edit = can("operator");
  box.innerHTML = `<h2 class="row">Schedules<span class="spacer"></span>${edit ? '<button id="addsch">Add schedule</button>' : ""}</h2>
    <div id="schform"></div>${scheduleRows(d.schedules, { actions: edit })}`;
  if (!edit) return;
  const open = s => {
    const holder = $("#schform", box);
    holder.innerHTML = scheduleForm(s, d.timezone, d.mail_configured);
    bindScheduleForm(holder, s, Number(listId), changed => { holder.innerHTML = ""; if (changed) listSchedules(root, listId); });
    holder.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  $("#addsch", box).addEventListener("click", () => open({ enabled: 1, notify_when: "never", recipients: [] }));
  bindRunNow(box, d.schedules);
  const byId = id => d.schedules.find(x => x.id === Number(id));
  $$("[data-sedit]", box).forEach(b => b.addEventListener("click", () => open(byId(b.dataset.sedit))));
  $$("[data-spause]", box).forEach(b => b.addEventListener("click", async () => {
    const s = byId(b.dataset.spause);
    try { await api("/schedules/" + s.id, { method: "PUT", body: { ...scheduleBody(s), enabled: !s.enabled } }); listSchedules(root, listId); }
    catch (e) { toast(e.message); }
  }));
  $$("[data-sdel]", box).forEach(b => b.addEventListener("click", async () => {
    const s = byId(b.dataset.sdel);
    if (!confirm(`Delete the schedule "${s.name}"? Past runs stay.`)) return;
    try { await api("/schedules/" + s.id, { method: "DELETE" }); listSchedules(root, listId); } catch (e) { toast(e.message); }
  }));
}

async function runView(id) {
  const r = await api("/runs/" + id);
  const s = r.summary || {};
  const app = view(`<p class="small"><a href="#/scans">← Scans</a></p>
    <div class="row"><h1>Run #${r.id}: ${esc(r.list_name || "")}</h1><span class="badge ${esc(r.state)}" id="state">${esc(r.state)}</span>
      <div class="spacer"></div>${r.has_report ? `<a class="button" href="/api/runs/${r.id}/report" target="_blank" rel="noopener">Open scanner report</a>` : ""}
      ${can("operator") && (r.state === "queued" || r.state === "running") ? '<button id="cancel" class="danger">Cancel</button>' : ""}</div>
    <div class="sub">${esc(r.kind.toUpperCase())} scan · triggered by ${esc(r.triggered_by || "")} · queued ${when(r.queued_at)}
      ${r.started_at ? " · started " + when(r.started_at) : ""}${r.finished_at ? " · finished " + when(r.finished_at) : ""}
      ${r.tool_version ? " · scanner v" + esc(r.tool_version) : ""}</div>
    ${r.error ? `<div class="warn-box">${esc(r.error)}</div>` : ""}
    ${r.notify_status ? `<div class="${/^failed/.test(r.notify_status) ? "warn-box" : "ok-box"}">Email ${esc(r.notify_status)}${r.notified_at ? " · " + when(r.notified_at) : ""}</div>` : ""}
    ${r.state === "done" && s.assets != null ? `<div class="grid">${["ready", "partial", "not_ready", "error"].map(k =>
      `<div class="card tile"><div class="l">${esc(STATUS[k])}</div><div class="n">${s[k] || 0}</div></div>`).join("")}
      <div class="card tile"><div class="l">Skipped (scope)</div><div class="n">${s.skipped || 0}</div></div></div>` : ""}
    <h2>Log</h2><pre class="log" id="log"></pre>
    ${r.assets.length ? `<h2>Assets in this run</h2><table><thead><tr><th>Status</th><th>Asset</th><th>Key exchange</th><th>Issues</th></tr></thead><tbody>${r.assets.map(a =>
      `<tr class="click" data-href="#/assets/${a.id}"><td>${badge(a.status)}</td><td><b>${esc(a.display_name)}</b></td>
       <td class="mono small">${esc(a.summary || "")}</td><td>${issues(a.issues_high, a.issues_low)}</td></tr>`).join("")}</tbody></table>` : ""}`);
  let offset = 0;
  const logEl = $("#log", app);
  const pull = async () => {
    const l = await api(`/runs/${id}/log?offset=${offset}`).catch(() => null);
    if (!l) return;
    if (l.text) { logEl.textContent += l.text; logEl.scrollTop = logEl.scrollHeight; }
    offset = l.offset;
    if (l.state !== r.state) { clearInterval(pollTimer); runView(id); }
  };
  await pull();
  if (!logEl.textContent) logEl.textContent = r.state === "queued" ? "Waiting for the scheduler to start this run…\n" : "";
  if (r.state === "queued" || r.state === "running") pollTimer = setInterval(pull, 2000);
  const c = $("#cancel", app);
  if (c) c.addEventListener("click", async () => {
    try { await api(`/runs/${id}/cancel`, { method: "POST", body: {} }); toast("Cancelling…"); } catch (e) { toast(e.message); }
  });
}

// ---------------------------------------------------------- settings/admin
// Setup guide for MCP clients. Built with textContent for every value, so nothing here is interpreted as HTML.
function agentGuideText(token, cert, container) {
  const url = location.origin + "/mcp";
  const tok = token || "pqcwb_PASTE-YOUR-TOKEN";
  const certJson = cert.startsWith("~") ? cert.replace(/^~/, "/home/YOUR-USER") : cert;
  const copyCert = `sudo docker cp ${container}:/data/tls/server.crt ~/pqc-workbench.crt\nsudo chown "$USER" ~/pqc-workbench.crt`;
  const merge = `# Quit Claude Desktop completely first: it rewrites this file when it exits.
pkill -f -i claude-desktop; sleep 2
read -rsp "Paste the token: " PQC_TOKEN; echo; export PQC_TOKEN
python3 - <<'EOF'
import json, os, pathlib, sys
t = os.environ["PQC_TOKEN"].strip()
t = t[7:].strip() if t.lower().startswith("bearer ") else t
if not t.startswith("pqcwb_"):
    sys.exit("That doesn't look like a workbench token (they start with pqcwb_).")
home = pathlib.Path.home()
p = home / ("Library/Application Support/Claude" if sys.platform == "darwin" else ".config/Claude") / "claude_desktop_config.json"
text = p.read_text() if p.exists() else ""
cfg = json.loads(text) if text.strip() else {}
if text:
    p.with_name(p.name + ".bak").write_text(text)
cfg.setdefault("mcpServers", {})["pqc-workbench"] = {
    "command": "npx",
    "args": ["-y", "mcp-remote", ${JSON.stringify(url)}, "--transport", "http-only",
             "--header", "Authorization:\${PQC_AUTH}"],
    "env": {"PQC_AUTH": "Bearer " + t,
            "NODE_EXTRA_CA_CERTS": os.path.expanduser(${JSON.stringify(cert)})}}
p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(json.dumps(cfg, indent=2) + "\\n")
print("Added pqc-workbench to", p)
EOF
unset PQC_TOKEN`;
  const manual = JSON.stringify({ mcpServers: { "pqc-workbench": {
    command: "npx",
    args: ["-y", "mcp-remote", url, "--transport", "http-only", "--header", "Authorization:${PQC_AUTH}"],
    env: { PQC_AUTH: "Bearer " + tok, NODE_EXTRA_CA_CERTS: certJson } } } }, null, 2);
  const hermesEnv = `PQC_WORKBENCH_TOKEN=${tok}`;
  const hermesYaml = `mcp_servers:\n  pqc_workbench:\n    url: "${url}"\n    headers:\n      Authorization: "Bearer \${PQC_WORKBENCH_TOKEN}"`;
  const hermesCa = `cat /etc/ssl/certs/ca-certificates.crt ${cert} > ~/pqc-ca-bundle.pem\nexport SSL_CERT_FILE=~/pqc-ca-bundle.pem   # then start Hermes from this shell`;
  const test = `read -rsp "Paste the token: " T; echo
curl -s --cacert ${cert} ${url} -H "Authorization: Bearer $T" \\
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' -w "  HTTP %{http_code}\\n"`;
  return { copyCert, merge, manual, hermesEnv, hermesYaml, hermesCa, test };
}

function renderAgentGuide(token) {
  const body = $("#guidebody");
  if (!body) return;
  const prev = { cert: $("#g_cert") ? $("#g_cert").value : "~/pqc-workbench.crt",
                 container: $("#g_container") ? $("#g_container").value : "pqc-workbench" };
  body.innerHTML = `
    <div class="row"><div class="field"><label>Certificate file on the agent's computer</label><input type="text" id="g_cert" value="${esc(prev.cert)}"></div>
      <div class="field"><label>Workbench container name</label><input type="text" id="g_container" value="${esc(prev.container)}">
        <div class="help"><code>sudo docker ps</code> shows it. With Docker Compose it's usually <code>workbench-pqc-workbench-1</code>.</div></div></div>
    <ol class="steps">
      <li><b>Create a token</b> above, one per agent${token ? " (done: it's filled in below)" : ""}.</li>
      <li><b>Trust the workbench's certificate.</b> Skip this if the workbench uses a certificate from a CA the agent's
        computer already trusts. On the workbench host, run:<pre class="code" data-g="copyCert"></pre>
        If the agent runs on another computer, copy that file over to it. The built-in certificate is only valid for
        <code>localhost</code>, <code>127.0.0.1</code> and the container's host name. If the agent reaches the
        workbench by any other name, give the workbench your own certificate.</li>
      <li><b>Configure the agent:</b>
        <details open><summary>Claude Desktop (Linux or macOS)</summary>
          <p class="small">Needs Node.js 18 or newer (<code>node --version</code>). This command quits Claude Desktop, asks for the
            token (it isn't shown or saved in your shell history), and adds the workbench to the config. It keeps your other
            settings and saves a <code>.bak</code> copy of the file first.</p>
          <pre class="code" data-g="merge"></pre><button type="button" data-copy="merge">Copy command</button>
          <p class="small">Then start Claude Desktop again. Under <i>Settings → Developer</i>, <code>pqc-workbench</code> should show as running.</p>
        </details>
        <details><summary>Claude Desktop (manual edit, or Windows)</summary>
          <p class="small">Quit Claude Desktop completely first: closing the window isn't enough, and it rewrites the file when it exits.
            The config file is <code>~/.config/Claude/claude_desktop_config.json</code> on Linux,
            <code>~/Library/Application Support/Claude/claude_desktop_config.json</code> on macOS and
            <code>%APPDATA%\\Claude\\claude_desktop_config.json</code> on Windows. Add the <code>"mcpServers"</code> entry
            alongside what's already there (one top-level key, with a comma after the previous entry). Keep
            <code>Bearer</code> plus a space before the token, and <code>Authorization:\${PQC_AUTH}</code> exactly as shown.
            On Windows, use a full path such as <code>C:\\\\Users\\\\you\\\\pqc-workbench.crt</code> (doubled backslashes).</p>
          <pre class="code" data-g="manual"></pre><button type="button" data-copy="manual">Copy</button>
        </details>
        <details><summary>Hermes</summary>
          <p class="small">Add the token to <code>~/.hermes/.env</code>:</p><pre class="code" data-g="hermesEnv"></pre>
          <p class="small">Add the server to <code>~/.hermes/config.yaml</code> (merge it into an existing <code>mcp_servers:</code> block),
            then run <code>/reload-mcp</code> in a Hermes chat:</p><pre class="code" data-g="hermesYaml"></pre><button type="button" data-copy="hermesYaml">Copy</button>
          <p class="small">If Hermes rejects the certificate, start it with a CA bundle that includes it:</p><pre class="code" data-g="hermesCa"></pre>
        </details></li>
      <li><b>Check it.</b> Ask the agent: “Using the PQC workbench, which TLS servers aren't PQ ready?” The token's
        <i>Last used</i> column above updates once the agent connects.</li>
    </ol>
    <details><summary>Troubleshooting</summary>
      <ul class="small">
        <li><b>Test the token by hand</b> (expects <code>HTTP 200</code>):<pre class="code" data-g="test"></pre></li>
        <li><b>Claude Desktop log:</b> <code>~/.config/Claude/logs/mcp-server-pqc-workbench.log</code> (macOS: <code>~/Library/Logs/Claude/</code>).
          Read the newest lines, from after the last restart.</li>
        <li><b><code>HTTP 401</code>, or "registerClient … 405" in the log:</b> the token is wrong, revoked or expired, so the bridge
          tried OAuth sign-in, which the workbench doesn't use. Check the token, or create a new one.</li>
        <li><b>"self-signed certificate" or "unable to verify":</b> the certificate path is wrong, or the agent uses a host name
          the certificate doesn't cover.</li>
        <li><b>"&lt;!DOCTYPE … is not valid JSON":</b> the workbench is older than the MCP feature. Rebuild it.</li>
        <li><b>Your config edit vanished:</b> Claude Desktop was still running. Quit it fully (<code>pkill -f -i claude-desktop</code>) and edit again.</li>
      </ul>
    </details>`;
  const fill = () => {
    const t = agentGuideText(token, $("#g_cert").value.trim() || "~/pqc-workbench.crt", $("#g_container").value.trim() || "pqc-workbench");
    $$("[data-g]", body).forEach(el => { el.textContent = t[el.dataset.g]; });
    return t;
  };
  fill();
  ["#g_cert", "#g_container"].forEach(id => $(id).addEventListener("input", fill));
  $$("[data-copy]", body).forEach(b => b.addEventListener("click", async () => {
    const text = fill()[b.dataset.copy];
    try { await navigator.clipboard.writeText(text); toast("Copied."); }
    catch { window.getSelection().selectAllChildren($(`[data-g="${b.dataset.copy}"]`, body)); toast("Selected: press Ctrl+C to copy."); }
  }));
}

async function settingsView() {
  if (!can("admin")) { view(errorBox("Settings need the admin role.")); return; }
  const [s, u, tk] = await Promise.all([api("/settings"), api("/users"), api("/tokens")]);
  const app = view(`<h1>Settings</h1><div id="msg"></div>
    <div class="grid2"><div>
      <h2>Organisation</h2><form id="org" class="card"><div class="field"><label>Organisation name</label>
        <input type="text" name="org_name" value="${esc(s.org_name)}"></div>
        <div class="field"><label>Time zone</label><select name="timezone">${zones(s.timezone).map(z => `<option value="${esc(z.value)}" ${z.value === s.timezone ? "selected" : ""}>${esc(z.label)}</option>`).join("")}</select>
          <div class="help">Schedules run at these local times.${browserZone() && browserZone() !== s.timezone ? ` Your browser is on ${esc(browserZone())}.` : ""}</div></div>
        <button type="submit">Save</button></form>
      <h2>Scan scope</h2><form id="scope" class="card">
        <p class="small">Internal addresses (RFC 1918, 100.64/10, loopback, link-local, IPv6 ULA) can always be scanned.</p>
        <div class="field"><label class="check"><input type="checkbox" name="public_ack" ${s.public_ack ? "checked" : ""}>
          I am authorised to assess public-facing assets for this organisation and accept responsibility for scans of public addresses.</label>
          ${s.public_ack ? `<div class="help">Acknowledged by ${esc(s.public_ack_by)} on ${when(s.public_ack_at)}.</div>` :
            '<div class="help">Unchecked: targets that are or resolve to public addresses are skipped at run time.</div>'}</div>
        <div class="field"><label>Allow-list (optional)</label><textarea class="mono" name="allow_list" placeholder="10.0.0.0/8&#10;example.com">${esc(s.allow_list.join("\n"))}</textarea>
          <div class="help">If set, scans only reach these CIDRs and domains (and their subdomains), even internal ones. One per line.</div></div>
        <button type="submit">Save scope</button></form>
      <h2>Email</h2><form id="mail" class="card">
        <p class="small">Used to email scheduled scan results. For Gmail: server <code>smtp.gmail.com</code>, port 587 with STARTTLS
          (or 465 with SSL/TLS), your Gmail address as username and From, and an
          <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener">App Password</a> (needs 2-Step Verification).</p>
        <div class="row"><div class="field"><label>SMTP server</label><input type="text" name="host" value="${esc(s.mail.host)}" placeholder="smtp.gmail.com"></div>
          <div class="field narrow"><label>Port</label><input type="number" name="port" min="1" max="65535" value="${esc(s.mail.port || 587)}"></div>
          <div class="field"><label>Security</label><select name="security"><option value="starttls" ${s.mail.security !== "ssl" ? "selected" : ""}>STARTTLS (587)</option>
            <option value="ssl" ${s.mail.security === "ssl" ? "selected" : ""}>SSL/TLS (465)</option></select></div></div>
        <div class="row"><div class="field"><label>Username</label><input type="text" name="username" value="${esc(s.mail.username)}" autocomplete="off" placeholder="you@gmail.com"></div>
          <div class="field"><label>Password</label><input type="password" name="password" autocomplete="new-password" placeholder="${s.mail.password_set ? "saved — leave blank to keep" : "App Password"}"></div></div>
        ${s.mail.password_set ? '<div class="field"><label class="check"><input type="checkbox" name="clear_password"> Remove the saved password</label></div>' : ""}
        <div class="row"><div class="field"><label>From address</label><input type="text" name="from" value="${esc(s.mail.from)}" placeholder="you@gmail.com"></div>
          <div class="field"><label>From name</label><input type="text" name="from_name" value="${esc(s.mail.from_name)}"></div></div>
        <div class="field"><label>Workbench address (for links in emails)</label><input type="text" name="base_url" value="${esc(s.mail.base_url)}" placeholder="${esc(s.mail.default_base_url)}">
          <div class="help">Leave blank to use ${esc(s.mail.default_base_url)}.</div></div>
        <div class="help">The password is stored in the workbench database on the data volume; it's never shown again. Treat backups of the volume as sensitive.</div>
        <div class="row"><button type="submit">Save email settings</button></div>
        <div class="row"><input type="text" name="test_to" placeholder="send a test to…" value="${esc(me.username.includes("@") ? me.username : s.mail.from)}"><button type="button" id="mailtest" ${s.mail.configured ? "" : "disabled"}>Send test email</button></div>
      </form>
    </div><div>
      <h2>Users</h2><table><thead><tr><th>User</th><th>Role</th><th>Last sign-in</th><th></th></tr></thead><tbody>${u.users.map(x =>
        `<tr><td><b>${esc(x.username)}</b>${x.disabled ? ' <span class="badge cancelled">disabled</span>' : ""}${x.locked ? ' <span class="badge failed">locked</span>' : ""}<div class="small muted">${esc(x.display_name || "")}</div></td>
         <td><select data-role="${x.id}">${["viewer", "operator", "admin"].map(r => `<option ${x.role === r ? "selected" : ""}>${r}</option>`).join("")}</select></td>
         <td class="small">${when(x.last_login_at)}</td>
         <td class="small">${x.locked ? `<button data-unlock="${x.id}">Unlock</button> ` : ""}<button data-toggle="${x.id}" data-disabled="${x.disabled}">${x.disabled ? "Enable" : "Disable"}</button></td></tr>`).join("")}</tbody></table>
      <h3>Add user</h3><form id="adduser" class="card">
        <div class="row"><div class="field"><label>Username</label><input type="text" name="username" required></div>
        <div class="field"><label>Role</label><select name="role"><option>viewer</option><option>operator</option><option>admin</option></select></div></div>
        <div class="field"><label>Display name</label><input type="text" name="display_name"></div>
        <div class="field"><label>Initial password</label><input type="password" name="password" autocomplete="new-password" required><div class="help">At least 12 characters.</div></div>
        <button type="submit">Add user</button></form>
      <h2>API tokens (AI agents)</h2><div class="card">
        <p class="small">Lets AI agents such as Claude Desktop or Hermes read workbench data through the MCP endpoint
          <code>${esc(location.origin)}/mcp</code>. Tokens are read-only (viewer access), can't start scans or change
          anything, and every call is in the audit log. Give each agent its own token.</p>
        <p class="small">Anything an agent reads (host names, addresses, software versions) goes to that agent's AI provider.</p>
        <div id="newtoken"></div>
        ${tk.tokens.length ? `<table><thead><tr><th>Name</th><th>Created</th><th>Last used</th><th>Expires</th><th></th></tr></thead><tbody>${tk.tokens.map(t =>
          `<tr><td><b>${esc(t.name)}</b><div class="small muted mono">${esc(t.token_prefix || "")}…</div></td>
           <td class="small">${when(t.created_at)}<div class="muted">by ${esc(t.created_by || "?")}</div></td>
           <td class="small">${t.last_used_at ? when(t.last_used_at) : "never"}</td>
           <td class="small">${t.state === "revoked" ? '<span class="badge cancelled">revoked</span>' : t.state === "expired" ? '<span class="badge failed">expired</span>' : t.expires_at ? when(t.expires_at) : "never"}</td>
           <td>${t.state === "active" ? `<button data-revoke="${t.id}" data-name="${esc(t.name)}">Revoke</button>` : ""}</td></tr>`).join("")}</tbody></table>` : '<p class="small muted">No tokens yet.</p>'}
        <form id="addtoken"><div class="row"><div class="field"><label>Token name</label><input type="text" name="name" maxlength="60" placeholder="Claude Desktop on dev-laptop-01" required></div>
          <div class="field narrow"><label>Expires</label><select name="days"><option value="30">30 days</option><option value="90" selected>90 days</option><option value="365">1 year</option><option value="">never</option></select></div></div>
          <button type="submit">Create token</button></form>
        <details id="agentguide" class="guide"><summary>How to connect an agent</summary><div id="guidebody"></div></details></div>
    </div></div>`);
  const msg = (html) => { $("#msg").innerHTML = html; window.scrollTo(0, 0); };
  $("#org", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    try { await api("/settings", { method: "PUT", body: { org_name: f.get("org_name"), timezone: f.get("timezone") } }); me = await api("/me"); toast("Saved."); }
    catch (e) { msg(errorBox(e.message)); }
  });
  $("#mail", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const mail = { host: f.get("host"), port: Number(f.get("port")), security: f.get("security"), username: f.get("username"),
      password: f.get("password"), clear_password: !!f.get("clear_password"), from: f.get("from"), from_name: f.get("from_name"),
      base_url: f.get("base_url") };
    try { await api("/settings", { method: "PUT", body: { mail } }); toast("Email settings saved."); settingsView(); }
    catch (e) { msg(errorBox(e.message)); }
  });
  $("#mailtest", app).addEventListener("click", async ev => {
    const b = ev.target; b.disabled = true; b.textContent = "Sending…";
    try { await api("/settings/mail/test", { method: "POST", body: { to: $("#mail [name=test_to]", app).value } });
      msg('<div class="ok-box">Test email sent. Check the inbox (and the spam folder).</div>'); }
    catch (e) { msg(errorBox("Test email failed: " + e.message)); }
    b.disabled = false; b.textContent = "Send test email";
  });
  $("#scope", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    try {
      await api("/settings", { method: "PUT", body: { public_ack: !!f.get("public_ack"),
        allow_list: (f.get("allow_list") || "").split(/\s+/).filter(Boolean) } });
      me = await api("/me"); chrome(location.hash); toast("Scope saved."); settingsView();
    } catch (e) { msg(errorBox(e.message)); }
  });
  $("#adduser", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    try { await api("/users", { method: "POST", body: Object.fromEntries(new FormData(ev.target)) }); toast("User added."); settingsView(); }
    catch (e) { msg(errorBox(e.message)); }
  });
  $$("[data-role]", app).forEach(sel => sel.addEventListener("change", async () => {
    try { await api("/users/" + sel.dataset.role, { method: "PATCH", body: { role: sel.value } }); toast("Role updated."); }
    catch (e) { msg(errorBox(e.message)); settingsView(); }
  }));
  $$("[data-toggle]", app).forEach(b => b.addEventListener("click", async () => {
    try { await api("/users/" + b.dataset.toggle, { method: "PATCH", body: { disabled: b.dataset.disabled !== "1" } }); settingsView(); }
    catch (e) { msg(errorBox(e.message)); }
  }));
  $$("[data-unlock]", app).forEach(b => b.addEventListener("click", async () => {
    try { await api("/users/" + b.dataset.unlock, { method: "PATCH", body: { unlock: true } }); settingsView(); }
    catch (e) { msg(errorBox(e.message)); }
  }));
  renderAgentGuide(null);
  $("#addtoken", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    try {
      const r = await api("/tokens", { method: "POST", body: { name: f.get("name"), days: f.get("days") ? Number(f.get("days")) : null } });
      await settingsView();
      const box = $("#newtoken");
      box.innerHTML = `<div class="ok-box"><b>Token created. Copy it now: it won't be shown again.</b>
        <pre class="code" id="tokval"></pre><button type="button" id="tokcopy">Copy</button>
        <div class="help">The setup guide below now has this token filled in. Leaving this page clears it.</div></div>`;
      $("#tokval").textContent = r.token;
      renderAgentGuide(r.token);
      $("#agentguide").open = true;
      $("#tokcopy").addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(r.token); toast("Copied."); }
        catch { const sel = window.getSelection(); sel.selectAllChildren($("#tokval")); toast("Selected: press Ctrl+C to copy."); }
      });
      box.scrollIntoView({ block: "center" });
    } catch (e) { msg(errorBox(e.message)); }
  });
  $$("[data-revoke]", app).forEach(b => b.addEventListener("click", async () => {
    if (!confirm(`Revoke the token "${b.dataset.name}"? Agents using it stop working immediately.`)) return;
    try { await api("/tokens/" + b.dataset.revoke, { method: "DELETE" }); toast("Token revoked."); settingsView(); }
    catch (e) { msg(errorBox(e.message)); }
  }));
}

function browserZone() { try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { return ""; } }
// One entry per commonly used time zone (not every city), listed west to east with the current UTC offset.
const TIME_ZONES = [
  ["Pacific/Honolulu", "Hawaii"], ["America/Anchorage", "Alaska"], ["America/Los_Angeles", "Pacific Time (US & Canada)"],
  ["America/Phoenix", "Arizona"], ["America/Denver", "Mountain Time (US & Canada)"], ["America/Chicago", "Central Time (US & Canada)"],
  ["America/Mexico_City", "Mexico City"], ["America/New_York", "Eastern Time (US & Canada)"], ["America/Bogota", "Bogotá, Lima"],
  ["America/Halifax", "Atlantic Time (Canada)"], ["America/St_Johns", "Newfoundland"], ["America/Sao_Paulo", "Brasília, São Paulo"],
  ["America/Argentina/Buenos_Aires", "Buenos Aires"], ["Atlantic/Azores", "Azores"], ["UTC", "UTC"],
  ["Europe/London", "London, Dublin, Lisbon"], ["Europe/Paris", "Central Europe (Paris, Berlin, Madrid, Rome)"],
  ["Africa/Lagos", "West Africa (Lagos)"], ["Europe/Athens", "Eastern Europe (Athens, Helsinki, Kyiv)"],
  ["Africa/Johannesburg", "South Africa"], ["Africa/Cairo", "Cairo"], ["Asia/Jerusalem", "Israel"],
  ["Europe/Moscow", "Moscow, Istanbul"], ["Africa/Nairobi", "East Africa (Nairobi)"], ["Asia/Riyadh", "Riyadh, Kuwait"],
  ["Asia/Tehran", "Tehran"], ["Asia/Dubai", "Gulf (Dubai, Abu Dhabi)"], ["Asia/Karachi", "Pakistan"],
  ["Asia/Kolkata", "India"], ["Asia/Kathmandu", "Nepal"], ["Asia/Dhaka", "Bangladesh"], ["Asia/Bangkok", "Bangkok, Jakarta, Hanoi"],
  ["Asia/Singapore", "Singapore, Kuala Lumpur, Manila"], ["Asia/Shanghai", "China, Hong Kong, Taiwan"], ["Australia/Perth", "Perth"],
  ["Asia/Tokyo", "Japan"], ["Asia/Seoul", "Korea"], ["Australia/Adelaide", "Adelaide"], ["Australia/Brisbane", "Brisbane"],
  ["Australia/Sydney", "Sydney, Melbourne, Canberra"], ["Pacific/Noumea", "New Caledonia, Solomon Is."], ["Pacific/Auckland", "New Zealand"],
];
function utcOffset(z) {
  try {
    const p = new Intl.DateTimeFormat("en-US", { timeZone: z, timeZoneName: "shortOffset" }).formatToParts(new Date());
    const o = (p.find(x => x.type === "timeZoneName") || {}).value || "GMT";
    const m = o.match(/GMT([+-])(\d+)(?::(\d+))?/);
    return m ? `UTC${m[1] === "-" ? "−" : "+"}${m[2].padStart(2, "0")}:${m[3] || "00"}` : "UTC±00:00";
  } catch (e) { return ""; }
}
function zoneName(z) { const f = TIME_ZONES.find(([v]) => v === z); return f && z !== "UTC" ? `${f[1]}` : z; }
function zones(current) {
  const list = TIME_ZONES.slice();
  // Keep a zone that's saved or used by this browser selectable even if it isn't one of the common ones.
  [current, browserZone()].forEach(z => { if (z && !list.some(([v]) => v === z)) list.push([z, z.replace(/_/g, " ")]); });
  const mins = o => { const m = o.match(/([+−-])(\d+):(\d+)/); return m ? (m[1] === "+" ? 1 : -1) * (m[2] * 60 + +m[3]) : 0; };
  return list.map(([v, label]) => ({ value: v, off: utcOffset(v), label }))
    .map((z, i) => ({ ...z, i })).sort((a, b) => mins(a.off) - mins(b.off) || a.i - b.i)   // offsets shift with daylight saving
    .map(z => ({ value: z.value, label: `(${z.off}) ${z.label}` }));
}

async function auditView() {
  if (!can("admin")) { view(errorBox("The audit log needs the admin role.")); return; }
  const d = await api("/audit?limit=500");
  view(`<h1>Audit log</h1><p class="sub">The latest 500 entries.</p><table><thead><tr><th>When</th><th>User</th><th>Action</th><th>Object</th><th>Detail</th><th>From</th></tr></thead><tbody>${d.entries.map(e =>
    `<tr><td class="small">${when(e.at)}</td><td>${esc(e.username || "—")}</td><td class="mono small">${esc(e.action)}</td>
     <td class="mono small">${esc(e.object || "")}</td><td class="mono small">${esc(e.detail || "")}</td><td class="small">${esc(e.ip || "")}</td></tr>`).join("")}</tbody></table>`);
}

async function accountView() {
  const app = view(`<h1>Account</h1><p class="sub">${esc(me.username)} · ${esc(me.role)}</p><div id="msg"></div>
    <form id="pw" class="card auth"><h3>Change password</h3>
      <div class="field"><label>Current password</label><input type="password" name="current" autocomplete="current-password" required></div>
      <div class="field"><label>New password</label><input type="password" name="new" autocomplete="new-password" required><div class="help">At least 12 characters. Other sessions are signed out.</div></div>
      <button class="primary" type="submit">Change password</button></form>`);
  $("#pw", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    try { await api("/me/password", { method: "POST", body: Object.fromEntries(new FormData(ev.target)) }); $("#msg").innerHTML = '<div class="ok-box">Password changed.</div>'; ev.target.reset(); }
    catch (e) { $("#msg").innerHTML = errorBox(e.message); }
  });
}

// --------------------------------------------------------------------- boot
document.addEventListener("click", ev => {
  const tr = ev.target.closest("tr[data-href]");
  if (tr && !ev.target.closest("a, button, select, input")) location.hash = tr.dataset.href;
});
$("#logout").addEventListener("click", async () => {
  try { await api("/logout", { method: "POST", body: {} }); } catch (e) { /* ignore */ }
  me = null; location.hash = "#/login";
});
window.addEventListener("hashchange", router);

// Theme: Auto (follow the computer), Light or Dark; remembered per browser.
function setTheme(t) {
  try { t === "auto" ? localStorage.removeItem("pqc-theme") : localStorage.setItem("pqc-theme", t); } catch (e) { /* ignore */ }
  if (t === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
  themeChanged();
}
function themeChanged() {
  themeColors();
  if (charts.length) router();      // redraw charts in the new colours
}
$("#theme").value = document.documentElement.getAttribute("data-theme") || "auto";
$("#theme").addEventListener("change", ev => setTheme(ev.target.value));
try { matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { if ($("#theme").value === "auto") themeChanged(); }); }
catch (e) { /* older browsers */ }
router();
