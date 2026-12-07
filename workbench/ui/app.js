/* PQC Workbench UI: a small single-page app. No framework, no build step, no inline scripts. */
"use strict";

const STATUS = { ready: "PQ ready", partial: "Partial", not_ready: "Not ready", error: "Unassessed" };
const CATS = { ssh_server: "SSH servers", ssh_client: "SSH clients", tls_server: "TLS services",
               tls_client: "TLS clients", ike_gateway: "VPN gateways (IKEv2)" };
const SCANNERS = { ssh: "SSH servers", tls: "TLS services (HTTPS, mail, LDAP, DB, RDP…)", ike: "IPsec/IKEv2 VPN gateways" };
const COLORS = { ready: "#1f7a4d", partial: "#b26b00", not_ready: "#b3261e", error: "#9a9a94" };
const CAT_COLORS = { all: "#1d1d1b", ssh_server: "#1d4ed8", ssh_client: "#60a5fa", tls_server: "#7c3aed",
                     tls_client: "#c084fc", ike_gateway: "#0d9488" };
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
  return `<div class="bar">${["ready", "partial", "not_ready", "error"].map(s =>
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
  const all = { ready: 0, partial: 0, not_ready: 0, error: 0 };
  cats.forEach(c => Object.keys(all).forEach(s => all[s] += d.tiles[c][s]));
  const assessed = all.ready + all.partial + all.not_ready;
  const pct = assessed ? Math.round(100 * all.ready / assessed) : 0;
  const tile = (label, c, link) => {
    const a = c.ready + c.partial + c.not_ready;
    return `<a class="card tile" href="${link}"><div class="l">${esc(label)}</div>
      <div class="n">${a ? Math.round(100 * c.ready / a) : 0}%<span class="muted"> PQ ready</span></div>
      ${statusBar(c)}<div class="small muted">${c.ready} ready · ${c.partial} partial · ${c.not_ready} not ready${c.error ? " · " + c.error + " unassessed" : ""}</div></a>`;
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
      <div class="tile"><div class="n">${pct}%<span class="muted"> of ${assessed} assessed assets use post-quantum key exchange by default</span></div></div></div></div>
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
  const mix = c => ({ labels, datasets: ["ready", "partial", "not_ready", "error"].map(s => ({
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
     <td class="change ${c.kind}">${c.kind === "improved" ? "▲ improved" : c.kind === "regressed" ? "▼ regressed" : "◆ reachability"}<div class="small">${esc(STATUS[c.from])} → ${esc(STATUS[c.to])}</div></td>
     <td class="mono small">${esc(c.summary)}</td></tr>`).join("")}</tbody></table>`;
}

function runsTable(runs, title) {
  if (!runs.length) return "";
  return `<h2>${esc(title)}</h2><table><thead><tr><th>#</th><th>List</th><th>Type</th><th>State</th><th>Started</th><th>Result</th></tr></thead><tbody>${runs.map(r => {
    const s = r.summary || {};
    const res = r.state === "done" ? (s.assets != null ? `${s.ready || 0} ready · ${s.partial || 0} partial · ${s.not_ready || 0} not ready · ${s.error || 0} unassessed${s.skipped ? ` · ${s.skipped} skipped` : ""}` : esc(r.error || "")) : esc(r.error || "");
    return `<tr class="click" data-href="#/runs/${r.id}"><td>${r.id}</td><td>${esc(r.list_name || "")}</td><td>${esc(r.kind.toUpperCase())}</td>
      <td><span class="badge ${esc(r.state)}">${esc(r.state)}</span></td><td class="small">${when(r.started_at || r.queued_at)}</td><td class="small">${res}</td></tr>`;
  }).join("")}</tbody></table>`;
}

// ------------------------------------------------------------------- assets
async function assetsView() {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const params = new URLSearchParams();
  ["category", "status", "q"].forEach(k => q.get(k) && params.set(k, q.get(k)));
  const d = await api("/assets?" + params.toString());
  const app = view(`<h1>Assets</h1><p class="sub">Everything the workbench has scanned or observed, with its current status.</p>
    <form id="filters" class="row">
      <select name="category"><option value="">All categories</option>${Object.entries(CATS).map(([k, v]) =>
        `<option value="${k}" ${q.get("category") === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
      <select name="status"><option value="">Any status</option>${Object.entries(STATUS).map(([k, v]) =>
        `<option value="${k}" ${q.get("status") === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
      <input type="text" name="q" placeholder="Search name, software or key exchange…" value="${esc(q.get("q") || "")}">
      <button type="submit">Filter</button></form>
    <p class="small muted">${d.assets.length} asset(s)</p>
    ${d.assets.length ? `<table><thead><tr><th>Status</th><th>Asset</th><th>Category</th><th>Key exchange</th><th>Other issues</th><th>Last seen</th></tr></thead><tbody>${d.assets.map(a =>
      `<tr class="click" data-href="#/assets/${a.id}"><td>${badge(a.current_status)}</td>
       <td><b>${esc(a.display_name)}</b><div class="small muted mono">${esc((a.software || "").slice(0, 80))}</div></td>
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
      <h2>Recommended actions</h2><div class="card"><ul class="tight">${(det.recommendations || []).map(f => `<li>${esc(f)}</li>`).join("") || "<li class='muted'>None</li>"}</ul></div></div>
      <div><h2>Details</h2><div class="card"><dl class="kv">
        <dt>Key exchange</dt><dd class="mono">${esc(cur.summary || "")}</dd>
        <dt>Software</dt><dd class="mono">${esc(cur.software || "—")}</dd>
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
  const [l, r] = await Promise.all([api("/lists"), api("/runs?limit=30")]);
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
    ${runsTable(r.runs, "Recent runs") || '<h2>Recent runs</h2><div class="card empty">No runs yet.</div>'}`);
  $$("[data-run]", app).forEach(b => b.addEventListener("click", async () => {
    b.disabled = true;
    try { const res = await api(`/lists/${b.dataset.run}/run`, { method: "POST", body: {} }); location.hash = "#/runs/" + res.id; }
    catch (e) { toast(e.message); b.disabled = false; }
  }));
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
        <div id="opt-tls" class="field"><label class="check"><input type="checkbox" name="pq_only" ${o.pq_only ? "checked" : ""} ${ro ? "disabled" : ""}> PQ checks only (skip TLS versions, certificate and headers)</label></div>
        <div id="opt-ike" class="field"><label class="check"><input type="checkbox" name="full" ${o.full ? "checked" : ""} ${ro ? "disabled" : ""}> List every classical DH group (more probes)</label>
          <label class="check"><input type="checkbox" name="no_ikev1" ${o.no_ikev1 ? "checked" : ""} ${ro ? "disabled" : ""}> Skip the IKEv1 probe</label></div>
      </div><div>
        <div class="field"><label>Targets</label><textarea class="mono" name="targets_text" placeholder="one per line" ${ro ? "disabled" : ""}>${esc(l.targets_text || "")}</textarea>
          <div class="help" id="thelp"></div></div>
      </div></div>
      ${ro ? "" : `<div class="row"><button class="primary" type="submit">Save</button>${isNew ? "" : '<button type="button" id="saverun">Save and run now</button><div class="spacer"></div><button type="button" class="danger" id="del">Delete list</button>'}</div>`}
    </form>`);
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
    ["pq_only", "full", "no_ikev1"].forEach(k => { if (f.get(k)) opts[k] = true; });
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
async function settingsView() {
  if (!can("admin")) { view(errorBox("Settings need the admin role.")); return; }
  const [s, u] = await Promise.all([api("/settings"), api("/users")]);
  const app = view(`<h1>Settings</h1><div id="msg"></div>
    <div class="grid2"><div>
      <h2>Organisation</h2><form id="org" class="card"><div class="field"><label>Organisation name</label>
        <input type="text" name="org_name" value="${esc(s.org_name)}"></div><button type="submit">Save</button></form>
      <h2>Scan scope</h2><form id="scope" class="card">
        <p class="small">Internal addresses (RFC 1918, 100.64/10, loopback, link-local, IPv6 ULA) can always be scanned.</p>
        <div class="field"><label class="check"><input type="checkbox" name="public_ack" ${s.public_ack ? "checked" : ""}>
          I am authorised to assess public-facing assets for this organisation and accept responsibility for scans of public addresses.</label>
          ${s.public_ack ? `<div class="help">Acknowledged by ${esc(s.public_ack_by)} on ${when(s.public_ack_at)}.</div>` :
            '<div class="help">Unchecked: targets that are or resolve to public addresses are skipped at run time.</div>'}</div>
        <div class="field"><label>Allow-list (optional)</label><textarea class="mono" name="allow_list" placeholder="10.0.0.0/8&#10;example.com">${esc(s.allow_list.join("\n"))}</textarea>
          <div class="help">If set, scans only reach these CIDRs and domains (and their subdomains), even internal ones. One per line.</div></div>
        <button type="submit">Save scope</button></form>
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
    </div></div>`);
  const msg = (html) => { $("#msg").innerHTML = html; window.scrollTo(0, 0); };
  $("#org", app).addEventListener("submit", async ev => {
    ev.preventDefault();
    try { await api("/settings", { method: "PUT", body: { org_name: new FormData(ev.target).get("org_name") } }); me = await api("/me"); toast("Saved."); }
    catch (e) { msg(errorBox(e.message)); }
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
router();
