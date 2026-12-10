/* AI-SOAR SOC console - vanilla JS front end for dashboard/app.py */
"use strict";

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n) => (typeof n === "number" ? n.toLocaleString() : esc(n));
const ts = (v) => (v ? esc(String(v).replace("T", " ").slice(0, 19)) : '<span class="muted">-</span>');
const tag = (v) => `<span class="tag ${esc(v)}">${esc(v)}</span>`;
let META = null;
const charts = {};

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" }, ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) throw new Error((data && data.detail) || `${res.status} ${res.statusText}`);
  return data;
}
const post = (path, body) => api(path, { method: "POST", body });

function toast(msg, err = false) {
  const t = document.createElement("div");
  t.className = "toast" + (err ? " err" : "");
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), err ? 7000 : 3500);
}
async function guard(fn) {
  try { return await fn(); } catch (e) { toast(e.message, true); }
}

/* Generic renderers ---------------------------------------------------------- */
function table(rows, cols, opts = {}) {
  if (!rows || !rows.length) return '<p class="muted">No rows.</p>';
  cols = cols || Object.keys(rows[0]);
  const fmtCell = opts.fmt || {};
  const head = cols.map((c) => `<th>${esc(c)}</th>`).join("");
  const body = rows.map((r, i) => {
    const cells = cols.map((c) => {
      const v = r[c];
      if (fmtCell[c]) return `<td>${fmtCell[c](v, r)}</td>`;
      if (v !== null && typeof v === "object") return `<td><code>${esc(JSON.stringify(v))}</code></td>`;
      return `<td>${fmt(v)}</td>`;
    }).join("");
    return `<tr${opts.onclick ? ` class="click" data-i="${i}"` : ""}>${cells}</tr>`;
  }).join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}
function bindRows(container, rows, handler) {
  container.querySelectorAll("tr.click").forEach((tr) =>
    tr.addEventListener("click", () => handler(rows[+tr.dataset.i])));
}
/* Render any JSON value: arrays of objects -> tables, objects -> key/value grids. */
function renderAny(v, depth = 0) {
  if (v === null || v === undefined) return '<span class="muted">null</span>';
  if (Array.isArray(v)) {
    if (!v.length) return '<span class="muted">[]</span>';
    if (v.every((x) => x && typeof x === "object" && !Array.isArray(x))) {
      const cols = [...new Set(v.flatMap((x) => Object.keys(x)))];
      return `<div class="scroll" style="max-height:300px">${table(v, cols)}</div>`;
    }
    return esc(JSON.stringify(v));
  }
  if (typeof v === "object") {
    if (depth > 3) return `<code>${esc(JSON.stringify(v))}</code>`;
    return `<div class="kv">${Object.entries(v).map(([k, x]) =>
      `<div>${esc(k)}</div><div>${renderAny(x, depth + 1)}</div>`).join("")}</div>`;
  }
  if (typeof v === "boolean") return tag(v ? "ok" : "bad").replace(/>ok</, ">true<").replace(/>bad</, ">false<");
  return fmt(v);
}
function chart(id, cfg) {
  if (typeof Chart === "undefined") return;
  if (charts[id]) charts[id].destroy();
  Chart.defaults.color = "#93a0bd";
  Chart.defaults.borderColor = "#2a3550";
  charts[id] = new Chart($(id), cfg);
}
function siteSelect(sel, withAll = false) {
  sel.innerHTML = (withAll ? '<option value="">all</option>' : "") +
    META.sites.map((s) => `<option value="${s.code}">${s.code} - ${esc(s.name)}</option>`).join("");
}
const siteName = (id) => (META.sites.find((s) => s.id === id) || {}).code || id;

/* Tabs ------------------------------------------------------------------------ */
const loaders = {};
$("nav").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-tab]");
  if (!b) return;
  document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("active", x === b));
  document.querySelectorAll("section.tab").forEach((s) =>
    s.classList.toggle("active", s.id === "tab-" + b.dataset.tab));
  $("drawer").classList.remove("open");
  if (loaders[b.dataset.tab]) loaders[b.dataset.tab]();
});

/* Header + overview ------------------------------------------------------------ */
async function refreshStatus() {
  const st = await api("/api/status");
  $("nodes").innerHTML = Object.entries(st.up).map(([k, up]) =>
    `<span class="pill ${up ? "up" : "down"}">${k} ${up ? "up" : "down"}</span>`).join("");
  return st;
}
loaders.overview = () => guard(async () => {
  const st = await refreshStatus();
  $("site-cards").innerHTML = META.sites.map((s) => {
    const c = st.counts[s.code];
    if (!c) return `<div class="card"><h4>${s.code} - ${esc(s.name)}</h4><div class="big" style="color:var(--bad)">node down</div></div>`;
    return `<div class="card"><h4>${s.code} - ${esc(s.name)} ${s.residency_restricted ? tag("residency restricted") : ""}</h4>
      <div class="big">${fmt(c.alerts)} <span class="muted" style="font-size:13px">alerts</span></div>
      <div class="kv" style="margin-top:6px">
        <div>incidents</div><div>${fmt(c.incidents)} (${fmt(c.open_incidents)} open)</div>
        <div>response actions</div><div>${fmt(c.actions)}</div>
        <div>assets</div><div>${fmt(c.assets)}</div>
        <div>audit rows</div><div>${fmt(c.audit_rows)}</div>
        <div>shared IOCs (replica)</div><div>${fmt(c.shared_iocs)}</div>
        <div>outbox pending</div><div>${fmt(c.outbox_pending)}</div>
        <div>database size</div><div>${(c.db_bytes / 1048576).toFixed(1)} MB</div>
        <div>port</div><div>${s.port}</div></div></div>`;
  }).join("");
  const k = await api("/api/kpi");
  $("kpi-table").innerHTML = (k.ok ? `<p class="muted">answered in ${k.ms} ms</p>`
    : `<div class="headline" style="border-color:var(--bad)">${esc(k.error)}<br>${esc(k.note)}</div>`) +
    table(k.rows.map((r) => ({ site: siteName(r.site_id), incidents: r.incidents,
      "false-positive rate": (Number(r.fp_rate) * 100).toFixed(1) + "%",
      "mean MTTA (min)": r.mtta_mean_min })));
  chart("kpi-chart", { type: "bar", data: { labels: k.rows.map((r) => siteName(r.site_id)),
    datasets: [{ label: "False-positive rate %", data: k.rows.map((r) => Number(r.fp_rate) * 100), backgroundColor: "#ef5b5b" },
               { label: "Mean MTTA (min)", data: k.rows.map((r) => Number(r.mtta_mean_min)), backgroundColor: "#4c8dff" }] },
    options: { plugins: { legend: { position: "bottom" } } } });
  await loadHourly();
});
async function loadHourly() {
  const data = await api(`/api/alerts/hourly?site=${$("hourly-site").value}&hours=${$("hourly-hours").value}`);
  chart("hourly-chart", { type: "bar", data: { labels: data.map((r) => String(r.hour).slice(5, 16).replace("T", " ")),
    datasets: [{ label: "alerts ingested", data: data.map((r) => r.n), backgroundColor: "#a78bfa" }] },
    options: { plugins: { legend: { display: false } }, scales: { x: { ticks: { maxTicksLimit: 12 } } } } });
}

/* Incidents ---------------------------------------------------------------------- */
let ANALYSTS = {};
async function analystsFor(site) {
  if (!ANALYSTS[site]) ANALYSTS[site] = await api(`/api/analysts?site=${site}`);
  return ANALYSTS[site];
}
const analystOpts = (list, sel) => list.map((a) =>
  `<option value="${a.analyst_id}" ${a.analyst_id === sel ? "selected" : ""}>${a.analyst_id} - ${esc(a.full_name)} (T${a.tier})</option>`).join("");

loaders.incidents = () => guard(async () => {
  const site = $("inc-site").value;
  const rows = await api(`/api/incidents?site=${site}&status=${$("inc-status").value}&q=${encodeURIComponent($("inc-q").value)}`);
  $("inc-table").innerHTML = table(rows, ["incident_id", "title", "severity", "risk_score", "status", "verdict", "owner_analyst_id", "created_at"],
    { onclick: true, fmt: { severity: tag, status: tag, verdict: tag, created_at: ts,
      owner_analyst_id: (v) => (v ? v : '<span class="muted">unowned</span>') } });
  bindRows($("inc-table"), rows, (r) => openIncident(site, r.incident_id));
});
$("inc-load").onclick = loaders.incidents;

async function openIncident(site, id) {
  await guard(async () => {
    const [d, analysts] = await Promise.all([api(`/api/incidents/${site}/${id}`), analystsFor(site)]);
    const i = d.incident;
    const others = META.sites.filter((s) => s.code !== site);
    const dr = $("drawer");
    dr.innerHTML = `
      <div class="row" style="justify-content:space-between"><h2>Incident ${i.incident_id} <span class="muted" style="font-size:13px">on ${site}</span></h2>
        <button class="b ghost sm" id="dr-close">Close</button></div>
      <div class="headline">${esc(i.title)}: ${tag(i.severity)} ${tag(i.status)} ${tag(i.verdict)} risk ${esc(i.risk_score)}, version ${i.version}</div>
      <div class="grid g2">
        <div class="card"><h4>Details</h4><div class="kv">
          <div>tenant</div><div>${esc(i.tenant)}</div><div>asset</div><div>${esc(i.hostname)} (${esc(i.ip)}), criticality ${i.criticality}</div>
          <div>category</div><div>${esc(i.category)}</div><div>owner</div><div>${i.owner_analyst_id || '<span class="muted">unowned</span>'}</div>
          <div>created</div><div>${ts(i.created_at)}</div><div>acknowledged</div><div>${ts(i.acknowledged_at)}</div>
          <div>contained</div><div>${ts(i.contained_at)}</div><div>closed</div><div>${ts(i.closed_at)}</div>
          <div>alerts</div><div>${fmt(d.alert_count)}</div></div></div>
        <div class="card"><h4>Claim ownership</h4>
          <div class="row"><select id="dr-analyst">${analystOpts(analysts)}</select><button class="b" id="dr-claim">Claim</button></div>
          <div class="row"><button class="b ghost" id="dr-race">Race: 8 analysts claim at once</button></div>
          <div id="dr-claim-out" class="muted">claim_incident() is a single conditional UPDATE, so exactly one analyst can win.</div></div>
      </div>
      <div class="card" style="margin-top:14px"><h4>Request containment (dry-run only)</h4>
        <div class="row">
          <label class="f">Action<select id="dr-act">${META.action_types.map((a) => `<option>${a}</option>`).join("")}</select></label>
          <label class="f">Requested by<select id="dr-req">${analystOpts(analysts, i.owner_analyst_id)}</select></label>
          <label class="f">Idempotency key<input type="text" id="dr-key" placeholder="auto"></label>
          <label class="f">Needs coordination with
            <span>${others.map((s) => `<label style="margin-right:8px"><input type="checkbox" class="dr-req-site" value="${s.id}"> ${s.code}</label>`).join("")}</span></label>
          <button class="b" id="dr-contain" style="align-self:flex-end">Request</button>
          <button class="b ghost" id="dr-retry" style="align-self:flex-end" title="send again with the same key">Retry same key</button>
        </div><div id="dr-contain-out" class="muted">A partial UNIQUE index allows only one live action per asset and type. Re-using an idempotency key returns the original action.</div></div>
      <h3>Response actions</h3><div id="dr-actions"></div>
      <h3>AI claims (mock LLM), verified against evidence hashes</h3><div id="dr-ai"></div>
      <h3>Evidence (metadata only; the raw payload never leaves ${site})</h3>${table(d.evidence, null, { fmt: { sha256: (v) => `<code>${esc(String(v).slice(0, 16))}...</code>`, collected_at: ts } })}
      <h3>Shared IOCs</h3>${table(d.iocs)}
      <h3>Alerts (first 25 of ${fmt(d.alert_count)})</h3><div class="scroll" style="max-height:260px">${table(d.alerts.map((a) => ({
        alert_id: a.alert_id, source: a.source, event_time: a.event_time, severity: a.severity,
        dataset: a.payload?.dataset ? `${a.payload.dataset.name}: ${a.payload.dataset.label}` : a.payload?.origin || "",
        flow: a.payload?.flow ? `${a.payload.flow.fwd_pkts ?? ""}/${a.payload.flow.bwd_pkts ?? ""} pkts, ${a.payload.flow.fwd_bytes ?? ""} B` : "" })),
        null, { fmt: { event_time: ts, severity: tag } })}</div>
      <h3>Audit trail (hash-chained)</h3><div class="scroll" style="max-height:260px">${table(d.audit, ["audit_id", "occurred_at", "actor", "action", "details", "row_hash"],
        { fmt: { occurred_at: ts, row_hash: (v) => `<code>${esc(String(v || "").slice(0, 12))}</code>` } })}</div>`;
    dr.classList.add("open");
    renderActions(site, d.actions, analysts, id);
    renderAI(site, d.ai_claims, id);
    $("dr-close").onclick = () => dr.classList.remove("open");
    $("dr-claim").onclick = () => guard(async () => {
      const r = await post("/api/claim", { site, incident_id: id, analyst_id: +$("dr-analyst").value });
      $("dr-claim-out").innerHTML = r.won ? `${tag("ok")} analyst ${r.owner} now owns this incident`
        : `${tag("bad")} claim rejected: already owned by analyst ${r.owner} (or analyst not from ${site})`;
      setTimeout(() => openIncident(site, id), 900);
    });
    $("dr-race").onclick = () => guard(async () => {
      const r = await post("/api/claim-race", { site, incident_id: id, analyst_id: 0 });
      $("dr-claim-out").innerHTML = `${r.attempts} concurrent attempts: winners ${tag(JSON.stringify(r.winners))}, losers ${esc(JSON.stringify(r.losers))}`;
      setTimeout(() => openIncident(site, id), 1500);
    });
    let lastKey = null;
    const sendContain = (key) => guard(async () => {
      const req = [...document.querySelectorAll(".dr-req-site:checked")].map((x) => +x.value);
      const r = await post("/api/containment", { site, incident_id: id, action_type: $("dr-act").value,
        analyst_id: +$("dr-req").value, target: `host:${i.asset_id}`, idempotency_key: key || $("dr-key").value || null, requires_sites: req });
      lastKey = r.idempotency_key;
      $("dr-contain-out").innerHTML = `action ${r.action_id}: ${r.created ? tag("created") : tag("existing returned (deduplicated)")} status ${tag(r.status)}, key <code>${esc(r.idempotency_key)}</code>`;
      const fresh = await api(`/api/incidents/${site}/${id}`);
      renderActions(site, fresh.actions, analysts, id);
    });
    $("dr-contain").onclick = () => sendContain(null);
    $("dr-retry").onclick = () => (lastKey ? sendContain(lastKey) : toast("Send a request first"));
  });
}
function renderActions(site, actions, analysts, id) {
  $("dr-actions").innerHTML = table(actions, ["action_id", "action_type", "status", "requested_by", "approved_by", "requires_sites", "idempotency_key", "approve"],
    { fmt: { status: tag, approve: (_v, r) => r.status === "requested"
      ? `<select class="ap-sel" data-a="${r.action_id}">${analystOpts(analysts.filter((a) => a.analyst_id !== r.requested_by))}</select> <button class="b ok sm ap-btn" data-a="${r.action_id}">Approve + simulate</button>`
      : "" } });
  document.querySelectorAll(".ap-btn").forEach((b) => (b.onclick = () => guard(async () => {
    const sel = document.querySelector(`.ap-sel[data-a="${b.dataset.a}"]`);
    const r = await post("/api/approve", { site, action_id: +b.dataset.a, approver_id: +sel.value });
    toast(r.approved ? "Approved: dry-run executed, incident contained, outbox event written in the same transaction" : `Not approved: ${r.reason}`, !r.approved);
    openIncident(site, id);
  })));
}
function renderAI(site, claims, id) {
  $("dr-ai").innerHTML = table(claims, ["validation_id", "claim_text", "cited_evidence_id", "self_confidence", "claim_state", "verify"],
    { fmt: { claim_state: (v) => (v ? tag(v) : '<span class="muted">not verified</span>'),
      verify: (_v, r) => `<button class="b sm ghost vf" data-v="${r.validation_id}">Verify</button>` } });
  document.querySelectorAll(".vf").forEach((b) => (b.onclick = () => guard(async () => {
    const r = await post("/api/verify-claim", { site, validation_id: +b.dataset.v });
    toast(`Claim ${b.dataset.v}: ${r.state}`);
    const fresh = await api(`/api/incidents/${site}/${id}`);
    renderAI(site, fresh.ai_claims, id);
  })));
}

/* Ingest -------------------------------------------------------------------------- */
const ingestLog = [];
let lastIngest = null;
async function loadAssets() {
  const a = await api(`/api/assets?site=${$("ing-site").value}`);
  $("ing-asset").innerHTML = a.map((x) => `<option value="${x.asset_id}">${esc(x.hostname)} (${esc(x.ip)}), ${fmt(x.alerts)} alerts, crit ${x.criticality}</option>`).join("");
}
function renderIngest() {
  const lat = ingestLog.map((r) => r.latency_ms).sort((a, b) => a - b);
  const p = (q) => (lat.length ? lat[Math.min(lat.length - 1, Math.floor(q * lat.length))].toFixed(2) : "-");
  $("ing-stats").textContent = `${ingestLog.length} sent, ${ingestLog.filter((r) => r.is_duplicate).length} duplicates caught, p50 ${p(0.5)} ms, p95 ${p(0.95)} ms`;
  $("ing-log").innerHTML = table(ingestLog.slice(-200).reverse(), ["alert_id", "is_duplicate", "incident_id", "source_ref", "latency_ms"],
    { fmt: { is_duplicate: (v) => (v ? tag("duplicate") : tag("new")),
      incident_id: (v) => (v ? `<a class="inc-link" data-id="${v}">${v}</a>` : '<span class="muted">none (low severity, uncorrelated)</span>') } });
  document.querySelectorAll(".inc-link").forEach((a) => (a.onclick = () => openIncident($("ing-site").value, +a.dataset.id)));
}
async function sendAlert(ref = null) {
  const r = await post("/api/ingest", { site: $("ing-site").value, asset_id: +$("ing-asset").value,
    category: $("ing-cat").value, severity: $("ing-sev").value, source: $("ing-src").value, source_ref: ref });
  lastIngest = { ...r, source: $("ing-src").value };
  ingestLog.push(r);
  return r;
}
$("ing-send").onclick = () => guard(async () => { await sendAlert(); renderIngest(); });
$("ing-dup").onclick = () => guard(async () => {
  if (!lastIngest) return toast("Send an alert first");
  $("ing-src").value = lastIngest.source;
  await sendAlert(lastIngest.source_ref);
  renderIngest();
});
$("ing-burst").onclick = () => guard(async () => {
  $("ing-burst").disabled = true;
  try { for (let k = 0; k < 50; k++) await sendAlert(Math.random() < 0.1 && lastIngest ? lastIngest.source_ref : null); }
  finally { $("ing-burst").disabled = false; }
  renderIngest();
});
loaders.ingest = () => guard(loadAssets);

/* Distribution ------------------------------------------------------------------ */
loaders.distributed = () => guard(async () => {
  const r = await api("/api/replication");
  let h = "<h4 style='margin-top:4px'>Publisher (Lahore)</h4>";
  h += r.publisher_error ? `<div class="headline" style="border-color:var(--bad)">${esc(r.publisher_error)}</div>`
    : table(r.publisher || [], null, { fmt: { replay_lag_ms: (v) => (v == null ? "0 (idle)" : Number(v).toFixed(1)) } }) +
      `<p class="muted">publications: ${(r.publications || []).map((p) => esc(p.pubname)).join(", ")}</p>`;
  for (const c of ["KHI", "DXB"]) {
    h += `<h4>Subscriber ${c}</h4>` + (r[c] && r[c].error ? `<div class="headline" style="border-color:var(--bad)">${esc(r[c].error)}</div>`
      : table(r[c] || [], null, { fmt: { latest_end_time: ts, worker_running: (v) => tag(v ? "ok" : "bad") } }));
  }
  $("repl").innerHTML = h;
});
$("repl-probe").onclick = () => guard(async () => {
  $("repl-probe-out").textContent = "measuring...";
  const r = await post("/api/replication/probe");
  $("repl-probe-out").innerHTML = Object.entries(r.lag_ms).map(([k, v]) =>
    `${k}: <b>${typeof v === "number" ? v + " ms" : esc(v ?? "not received in 10 s")}</b>`).join(" &nbsp; ");
});
$("res-probe").onclick = () => guard(async () => {
  const r = await api("/api/residency-probe");
  $("res-out").innerHTML = `${r.blocked ? tag("ok") + " blocked" : tag("bad") + " LEAK"}: <code>${esc(r.message)}</code>`;
});
$("camp-load").onclick = () => guard(async () => {
  const r = await api("/api/campaigns");
  $("camp-ms").textContent = `${r.ms} ms`;
  $("camp-out").innerHTML = table(r.rows);
});

/* Graph ------------------------------------------------------------------------- */
loaders.graph = () => guard(async () => {
  const s = await api("/api/graph/summary");
  $("g-summary").innerHTML = `<div class="grid g2"><div>${table(s.nodes)}</div><div>${table(s.relationships)}</div></div>`;
  const c = await api("/api/graph/cross-site-iocs");
  $("g-cross").innerHTML = `<p class="muted">tuned Cypher, ${c.ms} ms</p>` + table(c.rows, ["type", "value", "incidents", "site_ids"],
    { onclick: true, fmt: { value: (v) => `<code>${esc(String(v).slice(0, 48))}</code>`, site_ids: (v) => esc((v || []).map(siteName).join(", ")) } });
  bindRows($("g-cross"), c.rows, (r) => guard(async () => {
    const b = await api(`/api/graph/blast?key=${encodeURIComponent(r.key)}`);
    $("g-blast").innerHTML = `<div class="headline">IOC <code>${esc(r.value)}</code>: ${fmt(b.summary.incidents)} incidents, ${fmt(b.summary.direct_assets)} directly affected assets, ${fmt(b.summary.related_iocs)} related IOCs, ${fmt(b.summary.second_ring_assets)} assets within 4 hops (${b.ms} ms)</div>` +
      `<div class="scroll" style="max-height:300px">${table(b.sample, null, { fmt: { site: (v) => esc(siteName(v)) } })}</div>`;
  }));
});
$("g-refresh").onclick = loaders.graph;
$("g-relay").onclick = () => guard(async () => {
  const r = await post("/api/graph/relay");
  $("g-relay-out").textContent = "relayed: " + Object.entries(r.relayed).map(([k, v]) => `${k} ${v}`).join(", ");
  loaders.graph();
});

/* Audit -------------------------------------------------------------------------- */
$("aud-verify").onclick = () => guard(async () => {
  $("aud-verify-out").innerHTML = '<p class="muted">verifying...</p>';
  const r = await api(`/api/audit/verify?site=${$("aud-site").value}`);
  $("aud-verify-out").innerHTML = `<div class="headline">${r.intact ? tag("ok") + " chain intact" : tag("bad") + " broken at audit_id " + esc(r.first_broken_id)}: ${fmt(r.rows_checked)} rows re-hashed in ${r.ms} ms</div>`;
});
loaders.audit = () => guard(async () => {
  const rows = await api(`/api/audit/search?site=${$("aud-site").value}&actor=${encodeURIComponent($("aud-actor").value)}&action=${encodeURIComponent($("aud-action").value)}`);
  $("aud-table").innerHTML = table(rows, null, { fmt: { occurred_at: ts } });
});
$("aud-search").onclick = loaders.audit;

/* Reports ------------------------------------------------------------------------- */
const pct = (x) => (x * 100).toFixed(1) + "%";
const HEADLINES = {
  "00_load_summary": (d) => `Core rows <b>${fmt(d.counts.core_owned_rows.TOTAL_CORE_ROWS)}</b> (all incl. replicas ${fmt(d.counts.all_rows_incl_replicas_junctions)}). Top 1% hosts produce ${pct(d.generator_stats.top_1pct_hosts_alert_share)} of alerts; ${pct(d.generator_stats.irregular_delivery_share)} of deliveries late, duplicate or out of order; ${fmt(d.generator_stats.duplicates)} duplicates removed at ingestion. Build ${d.total_build_seconds}s.`,
  e01_query_optimization: (d) => d.comparison.map((r) => `${esc(r.query.split(" ")[0])} ${r.before_ms}->${r.after_ms} ms (x${r.speedup_x})`).join(" | ") +
    `<br>ingest_alert(): ${d.ingest.no_secondary_indexes.throughput_per_s}/s without indexes, ${d.ingest.all_indexes.throughput_per_s}/s with all, ${d.ingest.all_indexes_except_gin.throughput_per_s}/s without GIN`,
  e01b_index_write_cost: (d) => Object.entries(d).map(([k, v]) => `${esc(k)}: ${fmt(v.rows_per_s)} rows/s (x${v.slowdown_vs_no_index_x})`).join(" | "),
  e02_concurrency: (d) => `Claim race: naive ${d.claim_race[0].incidents_with_multiple_winners} incidents with multiple owners, safe ${d.claim_race[1].incidents_with_multiple_winners}. Containment: naive ${d.containment_race[0].hosts_with_duplicate_actions} duplicated hosts, safe ${d.containment_race[1].hosts_with_duplicate_actions}. Deadlocks: ${d.deadlock[0].deadlocks_detected}/${d.deadlock[0].transaction_pairs} unordered vs ${d.deadlock[1].deadlocks_detected} with ordered locking.`,
  e03_peak_load: (d) => d.phases.map((p) => `${esc(p.phase)} ${p.target_rate}/s: e2e p95 <b>${p.end_to_end_p95_ms} ms</b> ${p.meets_200ms_p95 ? tag("ok") : tag("bad")}`).join(" | ") +
    `<br>incidents claimed twice: ${d.incidents_claimed_twice}; duplicate live actions: ${d.assets_with_duplicate_live_actions}; errors: ${Object.keys(d.errors).length}`,
  e04_backup_restore: (d) => `pg_dump ${d.logical.pg_dump_seconds}s (${(d.logical.dump_bytes / 1048576).toFixed(1)} MB, x${d.logical.compression_ratio}), restore -j4 ${d.logical.pg_restore_seconds_j4}s, counts match ${d.logical.counts_match}, tamper detected at ${d.logical.tamper_detected_at}; basebackup ${d.physical.pg_basebackup_seconds}s`,
  e05_replication_lag: (d) => `Trickle p50/p95: KHI ${d.trickle_20_per_s.KHI.p50_ms}/${d.trickle_20_per_s.KHI.p95_ms} ms, DXB ${d.trickle_20_per_s.DXB.p50_ms}/${d.trickle_20_per_s.DXB.p95_ms} ms. Burst of ${fmt(d.burst_single_txn.iocs)}: visible after KHI ${d.burst_single_txn.all_rows_visible_after_ms.KHI} ms, DXB ${d.burst_single_txn.all_rows_visible_after_ms.DXB} ms. Restricted leak: ${d.sanitization.KHI.restricted_ioc_leaked || d.sanitization.DXB.restricted_ioc_leaked}`,
  e06_distributed_joins: (d) => ["kpi_naive", "kpi_pushdown", "kpi_remote_view", "campaign_naive", "campaign_semijoin", "campaign_remote_set"].filter((k) => d[k])
    .map((k) => `${k}: ${d[k].median_ms} ms (${fmt(Object.values(d[k].rows_shipped_per_foreign_scan).reduce((a, b) => a + b, 0))} rows shipped)`).join(" | ") + `<br>residency: ${esc(d.residency_probe)}`,
  e07_cross_site: (d) => { const t = d.two_phase_commit; return `Escalation inbox after crash and re-delivery: ${d.escalation.A1_crash_between_commit_and_ack.inbox_rows_at_receiver}/${d.escalation.A1_crash_between_commit_and_ack.requests}; partitioned receiver drained in ${d.escalation.A2_receiver_partitioned.drain_seconds_after_heal}s. 2PC: S1 ${JSON.stringify(t.S1_normal.action_rows_after)}, S2 (presumed abort) ${JSON.stringify(t.S2_crash_before_decision.action_rows_after)}, S3 (recovered commit) ${JSON.stringify(t.S3_crash_after_partial_commit.action_rows_after)}, S4 ${esc(t.S4_participant_unreachable.lahore_action.status)} -> ${esc(t.S4_participant_unreachable.lahore_action_after_heal)}`; },
  e08_neo4j_outbox: (d) => `Relayed ${fmt(d.relay.total)} events at ${d.relay.events_per_s}/s; replay of ${d.idempotent_replay.replayed_events} left graph unchanged: ${d.idempotent_replay.graph_unchanged}. ` + Object.entries(d.traversals).map(([k, v]) => `${esc(k.split(":")[0])}: ${v.ms} ms`).join(" | "),
  e09_what_if: (d) => `W1 Dubai down: local ingest ${d.W1_dubai_partition.lahore_local_ingest.succeeded}/200 + ${d.W1_dubai_partition.karachi_local_ingest.succeeded}/200, cross-site action ${tag(d.W1_dubai_partition.cross_site_action_status)}. W2 Lahore down: subscribers caught up in ${JSON.stringify(d.W2_lahore_publisher_down.seconds_until_subscriber_caught_up_after_restart)}s. W3 Neo4j down: ${d.W3_neo4j_down.approvals_committed_while_neo4j_down} approvals kept, ${d.W3_neo4j_down.drained_events} drained. W4 archive x${d.W4_retention_archive_restore.storage_reduction_x}, restore matches: ${d.W4_retention_archive_restore.restored_row_count_matches}`,
  e10_ai_verification: (d) => `Verifier accuracy <b>${pct(d.verifier_accuracy)}</b> on ${fmt(d.total_claims)} claims; tamper test: ${tag(d.tamper_test.after_tamper)} then ${tag(d.tamper_test.after_restore)} after restore`,
  e11_reports: (d) => d.overall_by_site.map((s) => `${esc(s.site_id)}: median MTTA ${s.mtta_median_min} min, FP ${pct(s.false_positive_rate)}, SLA ${pct(s.sla_attainment)}`).join(" | ") + `<br>Power BI CSVs: ${esc(d.files.join(", "))}`,
};
const TITLES = { "00_load_summary": "Data load and deduplication", e01_query_optimization: "E01 Query and index optimization",
  e01b_index_write_cost: "E01b Index write cost (ingest vs search)", e02_concurrency: "E02 Concurrency, ownership and deadlocks",
  e03_peak_load: "E03 Peak load: ransomware outbreak", e04_backup_restore: "E04 Backup and restore", e05_replication_lag: "E05 Replication lag",
  e06_distributed_joins: "E06 Distributed joins and residency", e07_cross_site: "E07 Cross-site escalation and 2PC recovery",
  e08_neo4j_outbox: "E08 Outbox to Neo4j, CRUD and traversals", e09_what_if: "E09 What-if scenarios", e10_ai_verification: "E10 AI claim verification",
  e11_reports: "E11 Power BI reports", run_log: "Last full run log" };

loaders.reports = () => guard(async () => {
  const [list, imgs] = await Promise.all([api("/api/results"), api("/api/charts")]);
  $("rep-charts").innerHTML = imgs.map((n) => `<div class="card"><h4>${esc(n)}</h4><img src="/charts/${encodeURIComponent(n)}?t=${Date.now()}" alt="${esc(n)}"></div>`).join("");
  const order = Object.keys(TITLES);
  list.sort((a, b) => (order.indexOf(a.name) + 99 * (order.indexOf(a.name) < 0)) - (order.indexOf(b.name) + 99 * (order.indexOf(b.name) < 0)));
  $("rep-list").innerHTML = list.map((r) => `<div class="card" style="margin-bottom:12px" id="rep-${esc(r.name)}">
      <div class="row" style="justify-content:space-between"><h3 style="margin:0">${esc(TITLES[r.name] || r.name)}</h3><span class="muted">${esc(r.modified)}</span></div>
      <div class="headline rep-head">loading...</div>
      <details class="raw"><summary>full results</summary><div class="rep-body"></div></details></div>`).join("");
  for (const r of list) {
    const card = $("rep-" + r.name);
    try {
      const d = await api(`/api/results/${r.name}`);
      const h = HEADLINES[r.name];
      card.querySelector(".rep-head").innerHTML = h ? h(d) : "See full results.";
      card.querySelector(".rep-body").innerHTML = renderAny(d);
    } catch (e) {
      card.querySelector(".rep-head").textContent = "could not render: " + e.message;
    }
  }
});

/* Control ------------------------------------------------------------------------- */
let jobTimer = null;
loaders.control = () => guard(async () => {
  const st = await refreshStatus();
  $("ctl-nodes").innerHTML = Object.entries(st.up).map(([k, up]) => `<div class="card"><h4>${k}</h4>
      <div class="row">${tag(up ? "ok" : "bad")} ${up ? "running" : "stopped"}</div>
      <div class="row"><button class="b ok sm ctl" data-a="start" data-n="${k}" ${up ? "disabled" : ""}>Start</button>
      <button class="b danger sm ctl" data-a="stop" data-n="${k}" ${up ? "" : "disabled"}>Stop</button></div></div>`).join("");
  document.querySelectorAll(".ctl").forEach((b) => (b.onclick = () => guard(async () => {
    b.disabled = true;
    b.textContent = "...";
    const r = await post(`/api/cluster/${b.dataset.a}/${b.dataset.n}`);
    toast(`${r.node} ${r.action}ed in ${r.seconds}s`);
    loaders.control();
  })));
  $("ctl-exps").innerHTML = META.experiments.map((e) => `<button class="b ghost sm runexp" data-e="${e}">${esc(e)}</button>`).join("");
  document.querySelectorAll(".runexp").forEach((b) => (b.onclick = () => guard(async () => {
    if (["e07_cross_site", "e09_what_if"].includes(b.dataset.e) && !confirm(`${b.dataset.e} stops and restarts nodes. Continue?`)) return;
    await post(`/api/experiments/${b.dataset.e}/run`);
    toast(`${b.dataset.e} started`);
    pollJobs();
  })));
  pollJobs();
});
async function pollJobs() {
  clearTimeout(jobTimer);
  const jobs = await api("/api/jobs");
  $("ctl-jobs").innerHTML = jobs.length ? jobs.map((j) => `<div class="card" style="margin-bottom:10px">
      <div class="row">${tag(j.state)} <b>${esc(j.name)}</b> <span class="muted">${j.seconds ? j.seconds + "s" : "running..."}</span></div>
      <div class="out">${esc(j.tail)}</div></div>`).join("") : '<p class="muted">No runs started from the dashboard yet.</p>';
  if (jobs.some((j) => j.state === "running")) jobTimer = setTimeout(pollJobs, 2000);
  else if (jobs.length) refreshStatus();
}

/* Boot -------------------------------------------------------------------------------- */
(async () => {
  META = await api("/api/meta");
  ["hourly-site", "inc-site", "ing-site", "aud-site"].forEach((id) => siteSelect($(id)));
  $("ing-cat").innerHTML = META.categories.map((c) => `<option>${c}</option>`).join("");
  $("ing-sev").innerHTML = META.severities.map((s) => `<option ${s === "high" ? "selected" : ""}>${s}</option>`).join("");
  $("hourly-site").onchange = () => guard(loadHourly);
  $("hourly-hours").onchange = () => guard(loadHourly);
  $("ing-site").onchange = () => guard(loadAssets);
  $("inc-q").addEventListener("keydown", (e) => e.key === "Enter" && loaders.incidents());
  loaders.overview();
  setInterval(() => guard(refreshStatus), 15000);
})();
