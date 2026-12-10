"""AI-SOAR distributed SOC dashboard - local web UI for the CSC 470 Assignment 4 cluster.

Run (from adb_assignment4/):  .venv\\Scripts\\python -m dashboard.app
Then open http://127.0.0.1:8050   (bound to localhost only)

Every write goes through the same stored procedures the experiments use
(ingest_alert, claim_incident, request_containment, approve_and_simulate, verify_ai_claim),
so the UI demonstrates the real database logic, not a re-implementation.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import psycopg
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src import cluster
from src.common import NEO4J_BOLT_PORT, RESULTS, ROOT, SITES, connect, load_secrets

STATIC = Path(__file__).parent / "static"
JOB_LOGS = ROOT / ".tools" / "dashboard_jobs"
EXPERIMENTS = [
    "e01_query_optimization", "e01b_index_write_cost", "e02_concurrency", "e03_peak_load",
    "e04_backup_restore", "e05_replication_lag", "e06_distributed_joins", "e07_cross_site",
    "e08_neo4j_outbox", "e09_what_if", "e10_ai_verification", "e11_reports",
]
CATEGORIES = ["ransomware", "brute_force", "reconnaissance", "web_attack", "denial_of_service",
              "botnet_c2", "infiltration", "exploit", "malware"]
ACTION_TYPES = ["isolate_host", "block_ip", "disable_user", "kill_process", "quarantine_file"]
SEVERITIES = ["info", "low", "medium", "high", "critical"]

app = FastAPI(title="AI-SOAR Distributed SOC Dashboard")
app.mount("/static", StaticFiles(directory=STATIC), name="static")
app.mount("/charts", StaticFiles(directory=RESULTS / "charts", check_dir=False), name="charts")


# ------------------------------------------------------------------ helpers
def site_of(code: str):
    code = code.upper()
    if code not in SITES:
        raise HTTPException(400, f"unknown site {code}; use LHR, KHI or DXB")
    return SITES[code]


def rows(c, q: str, params: tuple | dict = ()) -> list[dict[str, Any]]:
    cur = c.execute(q, params)
    cols = [d.name for d in cur.description]
    return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]


def db(code: str):
    """Connection to a site, translating 'node down' into a clear HTTP 503."""
    try:
        return connect(site_of(code), connect_timeout=3)
    except psycopg.OperationalError as exc:
        raise HTTPException(503, f"{code} node unavailable: {str(exc).splitlines()[0]}") from exc


def jsonable(obj: Any) -> Any:
    return json.loads(json.dumps(obj, default=str))


# ------------------------------------------------------------------ pages
@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/api/meta")
def meta() -> dict:
    return {"sites": [{"code": s.code, "id": s.site_id, "name": s.name, "port": s.port,
                       "residency_restricted": s.residency_restricted} for s in SITES.values()],
            "categories": CATEGORIES, "action_types": ACTION_TYPES, "severities": SEVERITIES,
            "experiments": EXPERIMENTS}


# ------------------------------------------------------------------ overview
@app.get("/api/status")
def status() -> dict:
    up = {s.code: cluster._port_open(s.port) for s in SITES.values()}
    up["NEO4J"] = cluster._port_open(NEO4J_BOLT_PORT)
    counts = {}
    for code, ok in up.items():
        if code == "NEO4J" or not ok:
            continue
        with db(code) as c:
            counts[code] = c.execute("""SELECT
                (SELECT count(*) FROM alert), (SELECT count(*) FROM incident),
                (SELECT count(*) FROM incident WHERE status IN ('new','triaged')),
                (SELECT count(*) FROM response_action), (SELECT count(*) FROM asset),
                (SELECT count(*) FROM audit_log),
                (SELECT count(*) FROM outbox_event WHERE published_at IS NULL),
                (SELECT count(*) FROM ioc_shared),
                pg_database_size('soc')""").fetchone()
    keys = ["alerts", "incidents", "open_incidents", "actions", "assets", "audit_rows",
            "outbox_pending", "shared_iocs", "db_bytes"]
    return {"up": up, "counts": {k: dict(zip(keys, v, strict=True)) for k, v in counts.items()}}


@app.get("/api/kpi")
def kpi() -> dict:
    """Global KPIs from Lahore via aggregate-at-source FDW views (2 rows cross the network)."""
    with db("LHR") as c:
        try:
            t0 = time.perf_counter()
            data = rows(c, """
                SELECT site_id, n AS incidents, round(fp::numeric / n, 4) AS fp_rate,
                       round((ack_sum / nullif(ack_n, 0))::numeric, 2) AS mtta_mean_min
                  FROM (SELECT * FROM soc.v_site_kpi
                        UNION ALL SELECT * FROM remote_khi.v_site_kpi
                        UNION ALL SELECT * FROM remote_dxb.v_site_kpi) x ORDER BY site_id""")
            return {"ok": True, "ms": round((time.perf_counter() - t0) * 1000, 1),
                    "rows": jsonable(data)}
        except psycopg.Error as exc:
            local = rows(c, """SELECT site_id, n AS incidents, round(fp::numeric / n, 4) AS fp_rate,
                       round((ack_sum / nullif(ack_n, 0))::numeric, 2) AS mtta_mean_min
                  FROM soc.v_site_kpi""")
            return {"ok": False, "error": str(exc).splitlines()[0], "rows": jsonable(local),
                    "note": "a remote site is unreachable - showing Lahore only (fails loudly, "
                            "never a silent partial answer)"}


@app.get("/api/alerts/hourly")
def alerts_hourly(site: str = "LHR", hours: int = 48) -> list[dict]:
    with db(site) as c:
        return jsonable(rows(c, """SELECT date_trunc('hour', ingested_at) AS hour, count(*) AS n
              FROM alert WHERE ingested_at > now() - make_interval(hours => %s)
             GROUP BY 1 ORDER BY 1""", (min(hours, 720),)))


# ------------------------------------------------------------------ reports
@app.get("/api/results")
def results_list() -> list[dict]:
    out = []
    for p in sorted(RESULTS.glob("*.json")):
        if p.name in ("00_ai_expected.json", "e03_latency_samples.json"):
            continue
        out.append({"name": p.stem, "bytes": p.stat().st_size,
                    "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(p.stat().st_mtime))})
    return out


@app.get("/api/results/{name}")
def result(name: str) -> Any:
    path = (RESULTS / f"{name}.json").resolve()
    if path.parent != RESULTS.resolve() or not path.exists():
        raise HTTPException(404, "no such result")
    return json.loads(path.read_text())


@app.get("/api/charts")
def charts() -> list[str]:
    d = RESULTS / "charts"
    return sorted(p.name for p in d.glob("*.png")) if d.exists() else []


# ------------------------------------------------------------------ incidents
@app.get("/api/analysts")
def analysts(site: str) -> list[dict]:
    with db(site) as c:
        return rows(c, "SELECT analyst_id, full_name, tier FROM analyst WHERE site_id=%s "
                       "AND active ORDER BY analyst_id", (site_of(site).site_id,))


@app.get("/api/assets")
def assets(site: str, limit: int = 40) -> list[dict]:
    with db(site) as c:
        return jsonable(rows(c, """SELECT a.asset_id, a.hostname, a.tenant_id, a.criticality,
                   host(a.ip_address) AS ip, count(al.*) AS alerts
              FROM asset a LEFT JOIN alert al ON al.asset_id = a.asset_id
             GROUP BY a.asset_id ORDER BY alerts DESC LIMIT %s""", (min(limit, 200),)))


@app.get("/api/incidents")
def incidents(site: str, status: str = "open", q: str = "", limit: int = 50) -> list[dict]:
    where = {"open": "status IN ('new','triaged')", "new": "status = 'new'",
             "contained": "status = 'contained'", "closed": "status = 'closed'",
             "all": "true"}.get(status, "status IN ('new','triaged')")
    with db(site) as c:
        return jsonable(rows(c, f"""SELECT i.incident_id, i.title, i.category, i.severity::text,
                   i.risk_score, i.status::text, i.verdict::text, i.owner_analyst_id,
                   i.created_at, i.acknowledged_at, a.hostname, i.version
              FROM incident i JOIN asset a USING (asset_id)
             WHERE {where} AND (%s = '' OR i.title ILIKE '%%' || %s || '%%'
                                OR i.incident_id::text = %s)
             ORDER BY i.created_at DESC LIMIT %s""", (q, q, q, min(limit, 500))))


@app.get("/api/incidents/{site}/{incident_id}")
def incident_detail(site: str, incident_id: int) -> dict:
    with db(site) as c:
        inc = rows(c, """SELECT i.*, a.hostname, host(a.ip_address) AS ip, a.criticality,
                   t.name AS tenant FROM incident i JOIN asset a USING (asset_id)
              JOIN tenant t ON t.tenant_id = i.tenant_id WHERE i.incident_id = %s""",
                   (incident_id,))
        if not inc:
            raise HTTPException(404, "incident not on this site")
        return jsonable({
            "incident": inc[0],
            "alerts": rows(c, """SELECT alert_id, source, event_time, ingested_at, severity::text,
                   payload FROM alert WHERE incident_id = %s ORDER BY event_time LIMIT 25""",
                           (incident_id,)),
            "alert_count": c.execute("SELECT count(*) FROM alert WHERE incident_id=%s",
                                     (incident_id,)).fetchone()[0],
            "iocs": rows(c, "SELECT ioc_id, ioc_type::text, value FROM v_incident_ioc "
                            "WHERE incident_id=%s", (incident_id,)),
            "actions": rows(c, """SELECT action_id, action_type::text, target, status::text,
                   requested_by, approved_by, requires_sites, idempotency_key, requested_at,
                   executed_at FROM response_action WHERE incident_id=%s ORDER BY action_id""",
                            (incident_id,)),
            "evidence": rows(c, """SELECT evidence_id, evidence_type, encode(sha256,'hex') AS sha256,
                   size_bytes, collected_at FROM evidence WHERE incident_id=%s""", (incident_id,)),
            "ai_claims": rows(c, """SELECT validation_id, model_name, claim_text, cited_evidence_id,
                   self_confidence, claim_state::text, verified_at FROM ai_validation
                   WHERE incident_id=%s ORDER BY validation_id""", (incident_id,)),
            "audit": rows(c, """SELECT audit_id, occurred_at, actor, action, details,
                   encode(row_hash,'hex') AS row_hash FROM audit_log
                   WHERE entity_type='incident' AND entity_id=%s
                   UNION ALL
                   SELECT l.audit_id, l.occurred_at, l.actor, l.action, l.details,
                          encode(l.row_hash,'hex') FROM audit_log l
                   JOIN response_action ra ON ra.action_id = l.entity_id
                   WHERE l.entity_type='response_action' AND ra.incident_id=%s
                   ORDER BY occurred_at""", (incident_id, incident_id)),
        })


class IngestReq(BaseModel):
    site: str
    asset_id: int
    category: str = "ransomware"
    severity: str = "high"
    source: str = "wazuh"
    source_ref: str | None = None


@app.post("/api/ingest")
def ingest(req: IngestReq) -> dict:
    if req.category not in CATEGORIES or req.severity not in SEVERITIES:
        raise HTTPException(400, "bad category/severity")
    if req.source not in ("wazuh", "suricata", "firewall"):
        raise HTTPException(400, "bad source")
    ref = req.source_ref or f"UI-{uuid.uuid4().hex[:12]}"
    with db(req.site) as c:
        a = c.execute("SELECT tenant_id FROM asset WHERE asset_id=%s", (req.asset_id,)).fetchone()
        if not a:
            raise HTTPException(404, "asset not on this site")
        payload = json.dumps({"sensor": req.source, "origin": "dashboard",
                              "mitre": {"ransomware": ["T1486"], "brute_force": ["T1110"]}
                              .get(req.category, [])})
        t0 = time.perf_counter()
        r = c.execute("SELECT * FROM ingest_alert(%s,%s,%s,%s,now(),%s,%s,%s::jsonb)",
                      (a[0], req.asset_id, req.source, ref, req.severity, req.category,
                       payload)).fetchone()
        ms = (time.perf_counter() - t0) * 1000
    return {"alert_id": r[0], "is_duplicate": r[1], "incident_id": r[2], "source_ref": ref,
            "latency_ms": round(ms, 2)}


class ClaimReq(BaseModel):
    site: str
    incident_id: int
    analyst_id: int


@app.post("/api/claim")
def claim(req: ClaimReq) -> dict:
    with db(req.site) as c:
        ok = c.execute("SELECT claim_incident(%s,%s)", (req.incident_id, req.analyst_id)
                       ).fetchone()[0]
        owner = c.execute("SELECT owner_analyst_id FROM incident WHERE incident_id=%s",
                          (req.incident_id,)).fetchone()
    return {"won": ok, "owner": owner[0] if owner else None}


@app.post("/api/claim-race")
def claim_race(req: ClaimReq) -> dict:
    """Demo: 8 analysts claim the same unowned incident at the same moment."""
    site = site_of(req.site)
    with db(req.site) as c:
        ids = [r[0] for r in c.execute("SELECT analyst_id FROM analyst WHERE site_id=%s "
                                       "ORDER BY analyst_id LIMIT 8", (site.site_id,))]
    results: dict[int, bool] = {}
    barrier = threading.Barrier(len(ids))

    def go(aid: int) -> None:
        with connect(site) as c:
            barrier.wait()
            results[aid] = c.execute("SELECT claim_incident(%s,%s)",
                                     (req.incident_id, aid)).fetchone()[0]

    th = [threading.Thread(target=go, args=(a,)) for a in ids]
    for t in th:
        t.start()
    for t in th:
        t.join(timeout=30)
    return {"attempts": len(ids), "winners": [a for a, ok in results.items() if ok],
            "losers": [a for a, ok in results.items() if not ok]}


class ContainReq(BaseModel):
    site: str
    incident_id: int
    action_type: str
    analyst_id: int
    target: str = "host"
    idempotency_key: str | None = None
    requires_sites: list[int] = Field(default_factory=list)


@app.post("/api/containment")
def containment(req: ContainReq) -> dict:
    if req.action_type not in ACTION_TYPES:
        raise HTTPException(400, "action type not allowed")
    key = req.idempotency_key or f"UI-{uuid.uuid4().hex[:10]}"
    with db(req.site) as c:
        try:
            r = c.execute("SELECT * FROM request_containment(%s,%s,%s,%s,%s,%s::smallint[])",
                          (req.incident_id, req.action_type, req.target, key, req.analyst_id,
                           req.requires_sites)).fetchone()
        except psycopg.Error as exc:
            raise HTTPException(400, str(exc).splitlines()[0]) from exc
    return {"action_id": r[0], "created": r[1], "status": r[2], "idempotency_key": key}


class ApproveReq(BaseModel):
    site: str
    action_id: int
    approver_id: int


@app.post("/api/approve")
def approve(req: ApproveReq) -> dict:
    with db(req.site) as c:
        ok = c.execute("SELECT approve_and_simulate(%s,%s)", (req.action_id, req.approver_id)
                       ).fetchone()[0]
        st = c.execute("SELECT status::text, requested_by FROM response_action WHERE action_id=%s",
                       (req.action_id,)).fetchone()
    reason = None
    if not ok and st:
        reason = ("four-eyes rule: approver must differ from requester"
                  if st[1] == req.approver_id else f"action is '{st[0]}', not 'requested'")
    return {"approved": ok, "status": st[0] if st else None, "reason": reason}


class VerifyReq(BaseModel):
    site: str
    validation_id: int


@app.post("/api/verify-claim")
def verify_claim(req: VerifyReq) -> dict:
    with db(req.site) as c:
        return {"state": c.execute("SELECT verify_ai_claim(%s)", (req.validation_id,)
                                   ).fetchone()[0]}


@app.get("/api/audit/verify")
def audit_verify(site: str) -> dict:
    with db(site) as c:
        t0 = time.perf_counter()
        broken = c.execute("SELECT verify_audit_chain()").fetchone()[0]
        n = c.execute("SELECT count(*) FROM audit_log").fetchone()[0]
    return {"rows_checked": n, "intact": broken is None, "first_broken_id": broken,
            "ms": round((time.perf_counter() - t0) * 1000, 1)}


@app.get("/api/audit/search")
def audit_search(site: str, actor: str = "", action: str = "", limit: int = 50) -> list[dict]:
    with db(site) as c:
        return jsonable(rows(c, """SELECT audit_id, occurred_at, actor, action, entity_type,
                   entity_id, details FROM audit_log
             WHERE (%s = '' OR actor = %s) AND (%s = '' OR action = %s)
             ORDER BY audit_id DESC LIMIT %s""", (actor, actor, action, action, min(limit, 500))))


# ------------------------------------------------------------------ distribution
@app.get("/api/replication")
def replication() -> dict:
    out: dict[str, Any] = {}
    try:
        with db("LHR") as c:
            out["publisher"] = jsonable(rows(c, """SELECT application_name, state,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) AS bytes_behind,
                   extract(epoch FROM replay_lag) * 1000 AS replay_lag_ms
              FROM pg_stat_replication ORDER BY 1"""))
            out["publications"] = rows(c, "SELECT pubname FROM pg_publication ORDER BY 1")
    except HTTPException as exc:
        out["publisher_error"] = exc.detail
    for code in ("KHI", "DXB"):
        try:
            with db(code) as c:
                out[code] = jsonable(rows(c, """SELECT subname, pid IS NOT NULL AS worker_running,
                       latest_end_time, (SELECT count(*) FROM ioc_shared) AS ioc_rows
                  FROM pg_stat_subscription WHERE relid IS NULL"""))
        except HTTPException as exc:
            out[code] = {"error": exc.detail}
    return out


@app.post("/api/replication/probe")
def replication_probe() -> dict:
    """Insert one shared IOC on Lahore and time its arrival on each subscriber."""
    ioc_id = 9_500_000_000 + int(time.time() * 1000) % 100_000_000
    with db("LHR") as c:
        c.execute("""INSERT INTO threat_indicator (ioc_id, ioc_type, value, confidence,
                 sharing_level, source_feed, first_seen, last_seen)
            VALUES (%s, 'domain', %s, 50, 'shared', 'dashboard-probe', now(), now())""",
                  (ioc_id, f"probe-{ioc_id}.test"))
        t_commit = time.perf_counter()
    lag = {}
    for code in ("KHI", "DXB"):
        try:
            with db(code) as c:
                while time.perf_counter() - t_commit < 10:
                    if c.execute("SELECT 1 FROM ioc_shared WHERE ioc_id=%s", (ioc_id,)).fetchone():
                        lag[code] = round((time.perf_counter() - t_commit) * 1000, 1)
                        break
                    time.sleep(0.002)
                else:
                    lag[code] = None
        except HTTPException as exc:
            lag[code] = exc.detail
    with db("LHR") as c:
        c.execute("DELETE FROM ioc_shared WHERE ioc_id=%s", (ioc_id,))
        c.execute("DELETE FROM threat_indicator WHERE ioc_id=%s", (ioc_id,))
    return {"ioc_id": ioc_id, "lag_ms": lag}


@app.get("/api/residency-probe")
def residency_probe() -> dict:
    with db("LHR") as c:
        try:
            c.execute("SELECT count(*) FROM remote_dxb_raw.alert_dedup")
            return {"blocked": False, "message": "raw Dubai data was readable (unexpected)"}
        except psycopg.Error as exc:
            return {"blocked": True, "message": str(exc).splitlines()[0]}


@app.get("/api/campaigns")
def campaigns() -> dict:
    """IOCs seen at all three sites (distributed join over FDW)."""
    with db("LHR") as c:
        t0 = time.perf_counter()
        try:
            data = rows(c, """
                WITH common AS (SELECT ioc_id FROM soc.v_site_ioc_set
                    INTERSECT SELECT ioc_id FROM remote_khi.v_site_ioc_set
                    INTERSECT SELECT ioc_id FROM remote_dxb.v_site_ioc_set)
                SELECT s.ioc_type::text, s.value, count(*) AS incidents
                  FROM common c JOIN soc.ioc_shared s USING (ioc_id)
                  JOIN soc.global_incident_ioc gi ON gi.ioc_id = c.ioc_id
                 GROUP BY 1, 2 ORDER BY incidents DESC LIMIT 15""")
        except psycopg.Error as exc:
            raise HTTPException(503, str(exc).splitlines()[0]) from exc
    return {"ms": round((time.perf_counter() - t0) * 1000, 1), "rows": data}


# ------------------------------------------------------------------ graph
def _neo():
    from neo4j import GraphDatabase
    return GraphDatabase.driver(f"bolt://127.0.0.1:{NEO4J_BOLT_PORT}",
                                auth=("neo4j", load_secrets()["NEO4J_PASSWORD"]),
                                connection_timeout=3)


def _cypher(q: str, **params) -> tuple[float, list[dict]]:
    try:
        with _neo() as drv, drv.session() as s:
            t0 = time.perf_counter()
            data = [r.data() for r in s.run(q, **params)]
            return round((time.perf_counter() - t0) * 1000, 1), data
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(503, f"Neo4j unavailable: {type(exc).__name__}") from exc


@app.get("/api/graph/summary")
def graph_summary() -> dict:
    ms, nodes = _cypher("MATCH (n) UNWIND labels(n) AS l RETURN l AS label, count(*) AS n "
                        "ORDER BY n DESC")
    _, rels = _cypher("MATCH ()-[r]->() RETURN type(r) AS type, count(*) AS n ORDER BY n DESC")
    return {"ms": ms, "nodes": nodes, "relationships": rels}


@app.get("/api/graph/cross-site-iocs")
def graph_cross_site() -> dict:
    ms, data = _cypher("""
        MATCH (o:IOC)<-[:INDICATES]-(i:Incident)-[:AT_SITE]->(s:Site)
        WITH o, count(DISTINCT s) AS sites, count(DISTINCT i) AS incidents,
             collect(DISTINCT s.site_id) AS site_ids
        WHERE sites >= 2
        RETURN o.key AS key, o.type AS type, o.value AS value, incidents, site_ids
        ORDER BY incidents DESC LIMIT 15""")
    return {"ms": ms, "rows": data}


@app.get("/api/graph/blast")
def graph_blast(key: str) -> dict:
    ms, data = _cypher("""
        MATCH (o:IOC {key: $k})<-[:INDICATES]-(i:Incident)-[:ON_ASSET]->(a:Asset)
        WITH collect(DISTINCT a) AS ring1, count(DISTINCT i) AS incidents
        UNWIND ring1 AS a
        OPTIONAL MATCH (a)<-[:ON_ASSET]-(:Incident)-[:INDICATES]->(o2:IOC)
        WITH ring1, incidents, collect(DISTINCT o2) AS iocs
        UNWIND iocs AS o2
        OPTIONAL MATCH (o2)<-[:INDICATES]-(:Incident)-[:ON_ASSET]->(a2:Asset)
        RETURN incidents, size(ring1) AS direct_assets, size(iocs) AS related_iocs,
               count(DISTINCT a2) AS second_ring_assets""", k=key)
    _, sample = _cypher("""
        MATCH (o:IOC {key: $k})<-[:INDICATES]-(i:Incident)-[:ON_ASSET]->(a:Asset),
              (i)-[:AT_SITE]->(s:Site)
        RETURN i.incident_id AS incident, i.category AS category, a.asset_id AS asset,
               a.criticality AS criticality, s.site_id AS site LIMIT 40""", k=key)
    return {"ms": ms, "summary": data[0] if data else {}, "sample": sample}


@app.post("/api/graph/relay")
def graph_relay() -> dict:
    """Push pending outbox events from all sites into Neo4j (idempotent)."""
    from experiments.e08_neo4j_outbox import driver, relay_site
    sent = {}
    try:
        drv = driver()
        for code, s in SITES.items():
            try:
                sent[code] = relay_site(drv, s)
            except psycopg.OperationalError:
                sent[code] = "site down"
        drv.close()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(503, f"relay failed: {type(exc).__name__}") from exc
    return {"relayed": sent}


# ------------------------------------------------------------------ cluster + jobs
@app.post("/api/cluster/{action}/{node}")
def cluster_action(action: str, node: str) -> dict:
    node = node.upper()
    if action not in ("start", "stop") or node not in (*SITES, "NEO4J"):
        raise HTTPException(400, "use start|stop and LHR|KHI|DXB|NEO4J")
    t0 = time.perf_counter()
    if node == "NEO4J":
        (cluster.start_neo4j if action == "start" else cluster.stop_neo4j)()
    else:
        (cluster.start_node if action == "start" else cluster.stop_node)(SITES[node])
    return {"node": node, "action": action, "seconds": round(time.perf_counter() - t0, 1)}


JOBS: dict[str, dict] = {}
_job_lock = threading.Lock()


@app.post("/api/experiments/{name}/run")
def run_experiment(name: str) -> dict:
    if name not in EXPERIMENTS:
        raise HTTPException(404, "unknown experiment")
    with _job_lock:
        if any(j["state"] == "running" for j in JOBS.values()):
            raise HTTPException(409, "another experiment is running; wait for it to finish")
        JOB_LOGS.mkdir(parents=True, exist_ok=True)
        job_id = uuid.uuid4().hex[:8]
        log = JOB_LOGS / f"{name}-{job_id}.log"
        fh = open(log, "w", encoding="utf-8")  # noqa: SIM115 - closed by the watcher
        proc = subprocess.Popen([sys.executable, "-u", "-m", f"experiments.{name}"],
                                cwd=str(ROOT), stdout=fh, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL)
        JOBS[job_id] = {"id": job_id, "name": name, "state": "running", "log": str(log),
                        "started": time.time(), "returncode": None}

    def watch() -> None:
        rc = proc.wait()
        fh.close()
        JOBS[job_id].update(state="done" if rc == 0 else "failed", returncode=rc,
                            seconds=round(time.time() - JOBS[job_id]["started"], 1))

    threading.Thread(target=watch, daemon=True).start()
    return {"job_id": job_id}


@app.get("/api/jobs")
def jobs() -> list[dict]:
    out = []
    for j in sorted(JOBS.values(), key=lambda x: -x["started"]):
        tail = ""
        try:
            tail = "".join(Path(j["log"]).read_text(encoding="utf-8", errors="replace")
                           .splitlines(keepends=True)[-40:])
        except OSError:
            pass
        out.append({**{k: v for k, v in j.items() if k != "log"}, "tail": tail})
    return out


def main() -> None:
    uvicorn.run(app, host="127.0.0.1", port=8050, log_level="warning")


if __name__ == "__main__":
    main()
