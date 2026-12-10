"""Create schemas on all three nodes, wire replication + FDW, and bulk-load the dataset.

Run (cluster must be started):  .venv\\Scripts\\python -m src.build
"""

from __future__ import annotations

import subprocess
import time

from psycopg import sql

from src.common import PG_BIN, SITES, SQL_DIR, Site, connect, load_secrets, pg_env, save_result
from src.generate import generate

FRAGMENTED_TABLES = ["asset", "alert", "incident", "response_action", "evidence",
                     "ai_validation", "audit_log", "outbox_event"]


def psql_file(site: Site, path) -> None:
    """Run a SQL file through psql with ON_ERROR_STOP."""
    res = subprocess.run([str(PG_BIN / "psql.exe"), "-h", "127.0.0.1", "-p", str(site.port),
                          "-U", "postgres", "-d", "soc", "-v", "ON_ERROR_STOP=1", "-q",
                          "-f", str(path)], env=pg_env(), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"{site.code}: {path.name} failed:\n{res.stderr}")


def fragment_node(site: Site) -> None:
    """Node identity, per-site id ranges, and horizontal-fragment CHECK constraints."""
    with connect(site) as c:
        c.execute("ALTER DATABASE soc SET search_path = soc, public")
        c.execute("INSERT INTO node_identity (site_id, site_code) VALUES (%s, %s)",
                  (site.site_id, site.code))
        for seq in ("alert_id_seq", "incident_id_seq", "action_id_seq", "audit_id_seq"):
            c.execute(sql.SQL("ALTER SEQUENCE {} RESTART WITH {}").format(
                sql.Identifier(seq), sql.Literal(site.id_base + 1)))
        for t in FRAGMENTED_TABLES:
            c.execute(sql.SQL("ALTER TABLE {} ADD CONSTRAINT {} CHECK (site_id = {})").format(
                sql.Identifier(t), sql.Identifier(f"{t}_fragment_{site.code.lower()}"),
                sql.Literal(site.site_id)))
        c.execute(sql.SQL("ALTER TABLE escalation_request ADD CONSTRAINT escalation_from_here "
                          "CHECK (from_site = {})").format(sql.Literal(site.site_id)))


def create_roles(site: Site, sec: dict[str, str]) -> None:
    with connect(site) as c:
        c.execute(sql.SQL("CREATE ROLE fdw_reader LOGIN PASSWORD {}").format(
            sql.Literal(sec["FDW_PASSWORD"])))
        c.execute("GRANT USAGE ON SCHEMA soc TO fdw_reader")
        c.execute("GRANT SELECT ON soc.v_incident_summary, soc.v_incident_ioc TO fdw_reader")
        if site.code == "LHR":
            c.execute(sql.SQL("CREATE ROLE replicator LOGIN REPLICATION PASSWORD {}").format(
                sql.Literal(sec["REPLICATOR_PASSWORD"])))
            c.execute("GRANT USAGE ON SCHEMA soc TO replicator")
            c.execute("GRANT SELECT ON soc.site, soc.tenant, soc.analyst, soc.ioc_shared "
                      "TO replicator")


def copy_rows(conn, table: str, columns: list[str], rows) -> int:
    stmt = sql.SQL("COPY {} ({}) FROM STDIN").format(
        sql.Identifier(table), sql.SQL(", ").join(map(sql.Identifier, columns)))
    n = 0
    with conn.cursor() as cur, cur.copy(stmt) as cp:
        for r in rows:
            cp.write_row(r)
            n += 1
    return n


def drop_everything() -> None:
    """Make the build re-runnable: drop subscriptions first, then publications/schema."""
    for code in ("KHI", "DXB"):
        with connect(SITES[code]) as c:
            for (name,) in c.execute("SELECT subname FROM pg_subscription").fetchall():
                c.execute(sql.SQL("ALTER SUBSCRIPTION {} DISABLE").format(sql.Identifier(name)))
                c.execute(sql.SQL("ALTER SUBSCRIPTION {} SET (slot_name = NONE)").format(
                    sql.Identifier(name)))
                c.execute(sql.SQL("DROP SUBSCRIPTION {}").format(sql.Identifier(name)))
    with connect(SITES["LHR"]) as c:
        for (slot,) in c.execute("SELECT slot_name FROM pg_replication_slots").fetchall():
            c.execute("SELECT pg_drop_replication_slot(%s)", (slot,))
        for (pub,) in c.execute("SELECT pubname FROM pg_publication").fetchall():
            c.execute(sql.SQL("DROP PUBLICATION {}").format(sql.Identifier(pub)))
    for s in SITES.values():
        with connect(s) as c:
            for (gid,) in c.execute("SELECT gid FROM pg_prepared_xacts").fetchall():
                c.execute(sql.SQL("ROLLBACK PREPARED {}").format(sql.Literal(gid)))
            c.execute("DROP SCHEMA IF EXISTS remote_khi CASCADE")
            c.execute("DROP SCHEMA IF EXISTS remote_dxb CASCADE")
            c.execute("DROP SCHEMA IF EXISTS remote_dxb_raw CASCADE")
            c.execute("DROP EXTENSION IF EXISTS postgres_fdw CASCADE")
            c.execute("DROP SCHEMA IF EXISTS soc CASCADE")
            for role in ("fdw_reader", "replicator"):
                if c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
                    c.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
                    c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def subscribe(site: Site, sec: dict[str, str]) -> None:
    lhr = SITES["LHR"]
    conn_str = (f"host=127.0.0.1 port={lhr.port} dbname=soc user=replicator "
                f"password={sec['REPLICATOR_PASSWORD']}")
    with connect(site) as c:
        c.execute(sql.SQL("CREATE SUBSCRIPTION {} CONNECTION {} PUBLICATION pub_reference, pub_ioc")
                  .format(sql.Identifier(f"sub_lhr_to_{site.code.lower()}"), sql.Literal(conn_str)))
        deadline = time.time() + 300
        while time.time() < deadline:
            pending = c.execute("SELECT count(*) FROM pg_subscription_rel "
                                "WHERE srsubstate <> 'r'").fetchone()[0]
            if pending == 0:
                return
            time.sleep(1)
    raise RuntimeError(f"{site.code}: initial table sync did not finish")


def setup_fdw(sec: dict[str, str]) -> None:
    """Lahore reads the *sanitized views* of Karachi and Dubai through postgres_fdw."""
    with connect(SITES["LHR"]) as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS postgres_fdw")
        for code in ("KHI", "DXB"):
            s = SITES[code]
            srv = code.lower()
            c.execute(sql.SQL("CREATE SERVER {} FOREIGN DATA WRAPPER postgres_fdw OPTIONS "
                              "(host '127.0.0.1', port {}, dbname 'soc', "
                              "use_remote_estimate 'true', fetch_size '10000', "
                              "extensions 'pgcrypto')").format(
                sql.Identifier(srv), sql.Literal(str(s.port))))
            c.execute(sql.SQL("CREATE USER MAPPING FOR postgres SERVER {} OPTIONS "
                              "(user 'fdw_reader', password {})").format(
                sql.Identifier(srv), sql.Literal(sec["FDW_PASSWORD"])))
            schema = f"remote_{srv}"
            c.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            c.execute(sql.SQL("IMPORT FOREIGN SCHEMA soc LIMIT TO (v_incident_summary, "
                              "v_incident_ioc, v_site_kpi, v_site_ioc_set) "
                              "FROM SERVER {} INTO {}").format(
                sql.Identifier(srv), sql.Identifier(schema)))
        # Residency probe: a foreign table pointing at Dubai's RAW alert table. The remote
        # role has no privilege on it, so any query must fail (tested in E06).
        c.execute("CREATE SCHEMA remote_dxb_raw")
        c.execute("IMPORT FOREIGN SCHEMA soc LIMIT TO (alert_dedup) FROM SERVER dxb "
                  "INTO remote_dxb_raw")
        c.execute("""
            CREATE VIEW soc.global_incident_summary AS
            SELECT * FROM soc.v_incident_summary
            UNION ALL SELECT * FROM remote_khi.v_incident_summary
            UNION ALL SELECT * FROM remote_dxb.v_incident_summary""")
        c.execute("""
            CREATE VIEW soc.global_incident_ioc AS
            SELECT * FROM soc.v_incident_ioc
            UNION ALL SELECT * FROM remote_khi.v_incident_ioc
            UNION ALL SELECT * FROM remote_dxb.v_incident_ioc""")


def load_site(site: Site, sd, ingest_stats: dict) -> dict:
    t0 = time.time()
    with connect(site, autocommit=False) as c:
        copy_rows(c, "asset", ["asset_id", "tenant_id", "site_id", "hostname", "ip_address",
                               "os_family", "criticality"], sd.assets)
        copy_rows(c, "incident", ["incident_id", "tenant_id", "site_id", "asset_id", "title",
                                  "category", "severity", "risk_score", "status", "verdict",
                                  "owner_analyst_id", "created_at", "first_alert_at",
                                  "acknowledged_at", "contained_at", "closed_at"], sd.incidents)
        copy_rows(c, "incident_ioc", ["incident_id", "ioc_id"], sd.incident_ioc)
        # ---- alert stream with duplicates: stage, then set-based dedup on ingestion ----
        c.execute("""CREATE UNLOGGED TABLE alert_staging (
            arrival_no int, alert_id bigint, tenant_id int, site_id smallint, asset_id bigint,
            source text, source_ref text, event_time timestamptz, ingested_at timestamptz,
            severity text, category text, incident_id bigint, payload jsonb)""")
        copy_rows(c, "alert_staging", ["arrival_no", "alert_id", "tenant_id", "site_id",
                                       "asset_id", "source", "source_ref", "event_time",
                                       "ingested_at", "severity", "category", "incident_id",
                                       "payload"], sd.alert_stream)
        st = c.execute("""
            WITH s AS (
              SELECT *, max(event_time) OVER (ORDER BY arrival_no
                          ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS prev_max
              FROM alert_staging)
            SELECT count(*),
                   count(*) - count(DISTINCT (tenant_id, source, source_ref)),
                   count(*) FILTER (WHERE ingested_at - event_time > interval '1 hour'),
                   count(*) FILTER (WHERE event_time < prev_max)
            FROM s""").fetchone()
        c.execute("""
            INSERT INTO alert_dedup (tenant_id, dedup_hash, alert_id, first_ingested_at,
                                     duplicate_count)
            SELECT tenant_id, digest(source || ':' || source_ref, 'sha256'), min(alert_id),
                   min(ingested_at), count(*) - 1
              FROM alert_staging GROUP BY tenant_id, source, source_ref""")
        c.execute("""
            INSERT INTO alert (alert_id, tenant_id, site_id, asset_id, source, source_ref,
                               event_time, ingested_at, severity, category, incident_id, payload)
            SELECT alert_id, tenant_id, site_id, asset_id, source, source_ref, event_time,
                   ingested_at, severity::soc.severity_t, category, incident_id, payload
              FROM (SELECT DISTINCT ON (tenant_id, source, source_ref) *
                      FROM alert_staging ORDER BY tenant_id, source, source_ref, arrival_no) w
             ORDER BY arrival_no   -- physical order = arrival order, as in a live system""")
        c.execute("DROP TABLE alert_staging")
        ingest_stats[site.code] = {"delivered": st[0], "duplicates_removed": st[1],
                                   "late_over_1h": st[2], "out_of_order": st[3]}
        copy_rows(c, "response_action", ["action_id", "incident_id", "site_id", "asset_id",
                                         "action_type", "target", "idempotency_key", "status",
                                         "requested_by", "approved_by", "requires_sites",
                                         "dry_run", "requested_at", "executed_at"], sd.actions)
        copy_rows(c, "evidence", ["evidence_id", "incident_id", "site_id", "evidence_type",
                                  "sha256", "size_bytes", "collected_at"], sd.evidence)
        copy_rows(c, "evidence_payload", ["evidence_id", "classification", "raw_content"],
                  sd.evidence_payload)
        copy_rows(c, "ai_validation", ["validation_id", "incident_id", "site_id", "model_name",
                                       "claim_text", "cited_evidence_id", "claimed_sha256",
                                       "self_confidence", "created_at"], sd.ai_validation)
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_chain")
        copy_rows(c, "audit_log", ["audit_id", "site_id", "occurred_at", "actor", "action",
                                   "entity_type", "entity_id", "details"], sd.audit)
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_chain")
        copy_rows(c, "outbox_event", ["site_id", "aggregate_type", "aggregate_id",
                                      "event_type", "payload", "created_at"], sd.outbox)
        for seq, table, col in (("alert_id_seq", "alert", "alert_id"),
                                ("incident_id_seq", "incident", "incident_id"),
                                ("action_id_seq", "response_action", "action_id"),
                                ("audit_id_seq", "audit_log", "audit_id")):
            c.execute(sql.SQL("SELECT setval({}, (SELECT max({}) FROM {}))").format(
                sql.Literal(seq), sql.Identifier(col), sql.Identifier(table)))
        c.commit()
    with connect(site) as c:
        c.execute("CALL rebuild_audit_chain()")
        c.execute("VACUUM ANALYZE")
    return {"seconds": round(time.time() - t0, 1)}


def count_rows() -> dict:
    out = {}
    q = """SELECT 'site', count(*) FROM site UNION ALL SELECT 'tenant', count(*) FROM tenant
      UNION ALL SELECT 'analyst', count(*) FROM analyst
      UNION ALL SELECT 'threat_indicator', count(*) FROM threat_indicator
      UNION ALL SELECT 'ioc_shared', count(*) FROM ioc_shared
      UNION ALL SELECT 'asset', count(*) FROM asset UNION ALL SELECT 'alert', count(*) FROM alert
      UNION ALL SELECT 'alert_dedup', count(*) FROM alert_dedup
      UNION ALL SELECT 'incident', count(*) FROM incident
      UNION ALL SELECT 'incident_ioc', count(*) FROM incident_ioc
      UNION ALL SELECT 'response_action', count(*) FROM response_action
      UNION ALL SELECT 'evidence', count(*) FROM evidence
      UNION ALL SELECT 'evidence_payload', count(*) FROM evidence_payload
      UNION ALL SELECT 'ai_validation', count(*) FROM ai_validation
      UNION ALL SELECT 'audit_log', count(*) FROM audit_log
      UNION ALL SELECT 'outbox_event', count(*) FROM outbox_event"""
    for code, s in SITES.items():
        with connect(s) as c:
            out[code] = dict(c.execute(q).fetchall())
    owned = ["asset", "alert", "incident", "response_action", "evidence", "ai_validation",
             "audit_log", "outbox_event"]
    core = {t: sum(out[c][t] for c in SITES) for t in owned}
    core.update({"site": out["LHR"]["site"], "tenant": out["LHR"]["tenant"],
                 "analyst": out["LHR"]["analyst"],
                 "threat_indicator": out["LHR"]["threat_indicator"]})
    core["TOTAL_CORE_ROWS"] = sum(core.values())
    all_rows = sum(sum(v.values()) for v in out.values())
    return {"per_node": out, "core_owned_rows": core, "all_rows_incl_replicas_junctions": all_rows}


def main() -> None:
    sec = load_secrets()
    t0 = time.time()
    print("generating data ...")
    ds = generate()
    print(f"  done in {time.time() - t0:.1f}s; resetting nodes ...")
    drop_everything()
    for s in SITES.values():
        psql_file(s, SQL_DIR / "01_schema.sql")
        psql_file(s, SQL_DIR / "02_functions.sql")
        fragment_node(s)
        create_roles(s, sec)
        psql_file(s, SQL_DIR / "05_site_aggregate_views.sql")
    lhr = SITES["LHR"]
    psql_file(lhr, SQL_DIR / "03_lahore_publisher.sql")
    with connect(lhr, autocommit=False) as c:
        copy_rows(c, "site", ["site_id", "site_code", "name", "region", "timezone",
                              "data_residency_restricted"], ds.sites)
        copy_rows(c, "tenant", ["tenant_id", "site_id", "name", "sector", "sla_minutes"],
                  ds.tenants)
        copy_rows(c, "analyst", ["analyst_id", "site_id", "full_name", "tier", "active"],
                  ds.analysts)
        copy_rows(c, "threat_indicator", ["ioc_id", "ioc_type", "value", "confidence",
                                          "sharing_level", "source_feed", "source_context",
                                          "first_seen", "last_seen"], ds.iocs)
        c.commit()
    print("  reference data + IOCs on LHR; subscribing KHI and DXB ...")
    for code in ("KHI", "DXB"):
        subscribe(SITES[code], sec)
    ingest_stats: dict = {}
    timings = {}
    for code, s in SITES.items():
        print(f"  loading {code} ...")
        timings[code] = load_site(s, ds.per_site[code], ingest_stats)
    setup_fdw(sec)
    counts = count_rows()
    summary = {"generator_stats": ds.stats, "ingestion_dedup": ingest_stats,
               "load_timings": timings, "counts": counts,
               "total_build_seconds": round(time.time() - t0, 1)}
    save_result("00_load_summary", summary)
    save_result("00_ai_expected", {str(k): v for sd in ds.per_site.values()
                                   for k, v in sd.ai_expected.items()})
    print(f"core rows: {counts['core_owned_rows']['TOTAL_CORE_ROWS']:,}  "
          f"(all rows incl. replicas/junctions: {counts['all_rows_incl_replicas_junctions']:,})")
    print(f"build finished in {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()
