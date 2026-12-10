"""E09 - Four what-if scenarios (each measured, then the system is returned to normal).

W1 Dubai partitioned: local work everywhere continues; cross-site containment that needs
   Dubai does not execute (consistency over availability), it waits as pending.
W2 Lahore (IOC publisher) down: Karachi/Dubai keep ingesting with their last IOC copy;
   on recovery the subscriptions reconnect and catch up.
W3 Neo4j down: approvals still commit in PostgreSQL; outbox events accumulate and drain
   (exactly once in effect) when Neo4j returns.
W4 Retention: detach the oldest alert partition, archive it to gzip, drop it; then restore
   it from the archive and re-attach (cost vs history).
"""

from __future__ import annotations

import gzip
import json
import random
import time

import psycopg

from experiments.e08_neo4j_outbox import driver, graph_counts, relay_site
from src.cluster import start_neo4j, start_node, stop_neo4j, stop_node
from src.common import SITES, TOOLS, connect, conninfo, percentile, save_result

LHR, KHI, DXB = SITES["LHR"], SITES["KHI"], SITES["DXB"]


def ingest_burst(site, n: int, tag: str) -> dict:
    """Ingest n alerts on a site; returns success count and latency."""
    ok, lat = 0, []
    with connect(site) as c:
        assets = c.execute("SELECT asset_id, tenant_id FROM asset ORDER BY random() LIMIT 50"
                           ).fetchall()
        for i in range(n):
            a, t = random.choice(assets)
            t0 = time.perf_counter()
            try:
                c.execute("SELECT * FROM ingest_alert(%s,%s,'suricata',%s,now(),'medium',"
                          "'reconnaissance','{\"what_if\": true}'::jsonb)", (t, a, f"{tag}-{i}"))
                ok += 1
            except psycopg.Error:
                pass
            lat.append((time.perf_counter() - t0) * 1000)
    return {"attempted": n, "succeeded": ok, "p95_ms": round(percentile(lat, 95), 2)}


def reachable(site) -> bool:
    try:
        psycopg.connect(conninfo(site), connect_timeout=2).close()
        return True
    except psycopg.OperationalError:
        return False


def w1_dubai_partition() -> dict:
    stop_node(DXB)
    t0 = time.time()
    out = {"dubai_reachable": reachable(DXB),
           "lahore_local_ingest": ingest_burst(LHR, 200, "W1-LHR"),
           "karachi_local_ingest": ingest_burst(KHI, 200, "W1-KHI")}
    with connect(LHR) as c:
        inc, owner = c.execute("SELECT incident_id, owner_analyst_id FROM incident WHERE "
                               "status='triaged' AND owner_analyst_id IS NOT NULL "
                               "ORDER BY incident_id DESC LIMIT 1").fetchone()
        r = c.execute("SELECT * FROM request_containment(%s,'block_ip','ioc:campaign',%s,%s,'{3}')",
                      (inc, f"W1-{int(t0)}", owner)).fetchone()
        out["cross_site_action_status"] = r[2]
        try:
            c.execute("SELECT count(*) FROM remote_dxb.v_incident_summary")
            out["global_report_during_partition"] = "answered (unexpected)"
        except psycopg.Error as exc:
            out["global_report_during_partition"] = "unavailable: " + str(exc).splitlines()[0][:120]
        out["lahore_local_report_rows"] = c.execute(
            "SELECT count(*) FROM v_incident_summary").fetchone()[0]
    start_node(DXB)
    out["partition_seconds"] = round(time.time() - t0, 1)
    with connect(LHR) as c:
        out["global_report_after_heal_rows"] = c.execute(
            "SELECT count(*) FROM global_incident_summary").fetchone()[0]
    return out


def w2_publisher_down() -> dict:
    stop_node(LHR)
    t0 = time.time()
    out = {"karachi_ingest_while_lahore_down": ingest_burst(KHI, 300, "W2-KHI"),
           "dubai_ingest_while_lahore_down": ingest_burst(DXB, 300, "W2-DXB")}
    with connect(KHI) as c:
        out["karachi_ioc_copy_rows_still_usable"] = c.execute(
            "SELECT count(*) FROM ioc_shared").fetchone()[0]
    start_node(LHR)
    out["outage_seconds"] = round(time.time() - t0, 1)
    with connect(LHR) as c:
        c.execute("""INSERT INTO threat_indicator (ioc_id, ioc_type, value, confidence,
                 sharing_level, source_feed, first_seen, last_seen)
            SELECT 9100000000 + g, 'domain', 'w2-' || g || '.test', 60, 'shared', 'w2-test',
                   now(), now() FROM generate_series(1, 1000) g""")
        t_commit = time.perf_counter()
    caught = {}
    for code in ("KHI", "DXB"):
        with connect(SITES[code]) as c:
            while time.perf_counter() - t_commit < 120:
                if c.execute("SELECT count(*) FROM ioc_shared WHERE ioc_id > 9100000000"
                             ).fetchone()[0] >= 1000:
                    break
                time.sleep(0.05)
            caught[code] = round(time.perf_counter() - t_commit, 2)
    out["seconds_until_subscriber_caught_up_after_restart"] = caught
    with connect(LHR) as c:
        c.execute("DELETE FROM ioc_shared WHERE ioc_id > 9100000000")
        c.execute("DELETE FROM threat_indicator WHERE ioc_id > 9100000000")
    return out


def w3_neo4j_down() -> dict:
    drv = driver()
    before = graph_counts(drv)
    drv.close()
    stop_neo4j()
    out = {}
    with connect(KHI) as c:
        # Self-contained: open 50 fresh containment requests on hosts with no live
        # kill_process action, so the scenario does not depend on earlier runs.
        tag = f"W3-{int(time.time())}"
        for inc, owner in c.execute("""SELECT DISTINCT ON (i.asset_id) i.incident_id,
                   i.owner_analyst_id FROM incident i
             WHERE i.owner_analyst_id IS NOT NULL AND NOT EXISTS (
                   SELECT 1 FROM response_action ra WHERE ra.asset_id = i.asset_id
                      AND ra.action_type = 'kill_process'
                      AND ra.status IN ('requested','approved','pending_coordination'))
             ORDER BY i.asset_id, i.incident_id DESC LIMIT 50""").fetchall():
            c.execute("SELECT * FROM request_containment(%s,'kill_process','proc',%s,%s)",
                      (inc, f"{tag}-{inc}", owner))
        # approve them -> each approval writes an outbox event in the same transaction
        ids = [r[0] for r in c.execute("SELECT action_id FROM response_action WHERE "
                                       "idempotency_key LIKE %s AND status = 'requested'",
                                       (tag + "-%",))]
        approver = {}
        for aid in ids:
            req = c.execute("SELECT requested_by FROM response_action WHERE action_id=%s",
                            (aid,)).fetchone()[0]
            approver[aid] = c.execute("SELECT min(analyst_id) FROM analyst WHERE site_id=2 AND "
                                      "analyst_id <> %s", (req,)).fetchone()[0]
        approved = sum(c.execute("SELECT approve_and_simulate(%s,%s)", (a, approver[a])
                                 ).fetchone()[0] for a in ids)
        out["approvals_committed_while_neo4j_down"] = approved
        out["pending_outbox_events"] = c.execute(
            "SELECT count(*) FROM outbox_event WHERE published_at IS NULL").fetchone()[0]
    try:
        d = driver()
        relay_site(d, KHI)
        out["relay_while_down"] = "unexpectedly succeeded"
    except Exception as exc:  # noqa: BLE001
        out["relay_while_down"] = "failed as expected: " + type(exc).__name__
    with connect(KHI) as c:
        out["pending_after_failed_relay"] = c.execute(
            "SELECT count(*) FROM outbox_event WHERE published_at IS NULL").fetchone()[0]
    t0 = time.time()
    start_neo4j()
    drv = driver()
    drained = relay_site(drv, KHI)
    out["drained_events"] = drained
    out["recovery_seconds_incl_neo4j_start"] = round(time.time() - t0, 1)
    after = graph_counts(drv)
    out["graph_incident_nodes_before_after"] = [before["nodes"].get("Incident"),
                                                after["nodes"].get("Incident")]
    out["graph_event_nodes_before_after"] = [before["nodes"].get("Event"),
                                             after["nodes"].get("Event")]
    drv.close()
    return out


def w4_retention() -> dict:
    out = {}
    part = "alert_2026_09"
    archive = TOOLS / "archive" / f"lhr_{part}.csv.gz"
    archive.parent.mkdir(parents=True, exist_ok=True)
    with connect(LHR) as c:
        rows = c.execute(f"SELECT count(*) FROM {part}").fetchone()[0]
        size = c.execute(f"SELECT pg_total_relation_size('{part}')").fetchone()[0]
        t0 = time.perf_counter()
        # (CONCURRENTLY is not allowed while a DEFAULT partition exists)
        c.execute(f"ALTER TABLE alert DETACH PARTITION {part}")
        out["detach_seconds"] = round(time.perf_counter() - t0, 2)
        t0 = time.perf_counter()
        with gzip.open(archive, "wb", compresslevel=6) as f, c.cursor() as cur:
            with cur.copy(f"COPY {part} TO STDOUT WITH (FORMAT csv)") as cp:
                for chunk in cp:
                    f.write(chunk)
        out["archive_seconds"] = round(time.perf_counter() - t0, 2)
        c.execute(f"DROP TABLE {part}")
        out["september_rows_in_hot_store_after_drop"] = c.execute(
            "SELECT count(*) FROM alert WHERE event_time < '2026-10-01'").fetchone()[0]
        # restore from archive
        t0 = time.perf_counter()
        c.execute(f"CREATE TABLE {part} (LIKE alert INCLUDING DEFAULTS INCLUDING CONSTRAINTS)")
        with gzip.open(archive, "rb") as f, c.cursor() as cur:
            with cur.copy(f"COPY {part} FROM STDIN WITH (FORMAT csv)") as cp:
                while chunk := f.read(1 << 20):
                    cp.write(chunk)
        c.execute(f"ALTER TABLE alert ATTACH PARTITION {part} "
                  "FOR VALUES FROM ('2026-09-01') TO ('2026-10-01')")
        out["restore_and_attach_seconds"] = round(time.perf_counter() - t0, 2)
        out["rows_after_restore"] = c.execute(
            "SELECT count(*) FROM alert WHERE event_time < '2026-10-01'").fetchone()[0]
        c.execute(f"ANALYZE {part}")
    out.update({"partition": part, "rows": rows, "hot_storage_bytes_incl_indexes": size,
                "archive_bytes": archive.stat().st_size,
                "storage_reduction_x": round(size / archive.stat().st_size, 1),
                "restored_row_count_matches": out["rows_after_restore"] == rows})
    return out


def main() -> None:
    random.seed(470)
    res = {"W1_dubai_partition": w1_dubai_partition(),
           "W2_lahore_publisher_down": w2_publisher_down(),
           "W3_neo4j_down": w3_neo4j_down(),
           "W4_retention_archive_restore": w4_retention()}
    save_result("e09_what_if", res)
    print(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    main()
