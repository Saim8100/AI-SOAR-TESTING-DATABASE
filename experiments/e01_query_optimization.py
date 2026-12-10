"""E01 - Query and index optimization + the ingest-vs-search trade-off (Lahore node).

1. Run six workload queries with only PK/UNIQUE indexes; record plan + median runtime.
2. Measure single-alert ingest latency (ingest_alert) without secondary indexes.
3. Apply sql/04_indexes.sql on all nodes; re-run queries and the ingest test.
4. Drop only the GIN index and re-run the ingest test to isolate its write cost.
"""

from __future__ import annotations

import json
import statistics
import time

from src.common import SITES, SQL_DIR, connect, percentile, save_result
from src.build import psql_file

RUNS = 5
INGEST_N = 1500


def queries(c) -> dict[str, str]:
    hot_asset = c.execute("SELECT asset_id FROM alert GROUP BY asset_id "
                          "ORDER BY count(*) DESC LIMIT 1").fetchone()[0]
    busy_tenant = c.execute("SELECT tenant_id FROM incident WHERE status IN ('new','triaged') "
                            "GROUP BY 1 ORDER BY count(*) DESC LIMIT 1").fetchone()[0]
    some_incident = c.execute("SELECT entity_id FROM audit_log WHERE entity_type='incident' "
                              "GROUP BY 1 ORDER BY count(*) DESC LIMIT 1").fetchone()[0]
    return {
        "Q1 asset timeline (hot host, last 30 days, top 50)":
            f"SELECT alert_id, event_time, severity, category FROM alert "
            f"WHERE asset_id = {hot_asset} AND event_time >= '2026-11-01' "
            f"ORDER BY event_time DESC LIMIT 50",
        "Q2 JSONB threat hunt (SSH brute force evidence)":
            "SELECT count(*) FROM alert WHERE payload @> '{\"mitre\": [\"T1110\"], \"dst_port\": 22}'",
        "Q3 48-hour time-window category histogram":
            "SELECT category, count(*) FROM alert WHERE event_time >= '2026-10-10' "
            "AND event_time < '2026-10-12' GROUP BY category",
        "Q4 open-incident queue for busiest tenant":
            f"SELECT incident_id, risk_score FROM incident WHERE tenant_id = {busy_tenant} "
            f"AND status IN ('new','triaged') ORDER BY risk_score DESC LIMIT 20",
        "Q5 audit history of one incident":
            f"SELECT audit_id, occurred_at, actor, action FROM audit_log "
            f"WHERE entity_type = 'incident' AND entity_id = {some_incident} ORDER BY occurred_at",
        "Q6 November regional response-time report":
            "SELECT site_id, verdict, count(*), "
            "avg(extract(epoch FROM acknowledged_at - created_at)/60) AS mtta_min, "
            "avg(extract(epoch FROM contained_at - created_at)/60) AS mttc_min "
            "FROM incident WHERE created_at >= '2026-11-01' GROUP BY site_id, verdict",
    }


def _plan_nodes(plan: dict) -> list[str]:
    out = [plan["Node Type"] + (f" on {plan['Index Name']}" if "Index Name" in plan else "")]
    for child in plan.get("Plans", []):
        out.extend(_plan_nodes(child))
    return out


def measure(c, qs: dict[str, str]) -> dict:
    res = {}
    for name, q in qs.items():
        times, plan = [], None
        for _ in range(RUNS):
            raw = c.execute(f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {q}").fetchone()[0]
            doc = raw[0] if isinstance(raw, list) else json.loads(raw)[0]
            times.append(doc["Execution Time"])
            plan = doc["Plan"]
        res[name] = {"median_ms": round(statistics.median(times), 3),
                     "plan": " > ".join(dict.fromkeys(_plan_nodes(plan))),
                     "shared_hit_blocks": plan.get("Shared Hit Blocks"),
                     "shared_read_blocks": plan.get("Shared Read Blocks")}
    return res


def ingest_test(label: str) -> dict:
    """INGEST_N calls of ingest_alert (autocommit, one per call); cleans up afterwards."""
    with connect(SITES["LHR"]) as c:
        assets = c.execute("SELECT asset_id, tenant_id FROM asset ORDER BY asset_id "
                           "LIMIT 200").fetchall()
        max_inc = c.execute("SELECT max(incident_id) FROM incident").fetchone()[0]
        max_alert = c.execute("SELECT last_value FROM alert_id_seq").fetchone()[0]
        lat = []
        t_all = time.perf_counter()
        for i in range(INGEST_N):
            a, t = assets[i % len(assets)]
            payload = json.dumps({"sensor": "wazuh", "mitre": ["T1486"], "dst_port": 445,
                                  "test": "E01"})
            t0 = time.perf_counter()
            c.execute("SELECT * FROM ingest_alert(%s, %s, 'wazuh', %s, "
                      "now() - interval '1 minute', %s, 'ransomware', %s::jsonb)",
                      (t, a, f"E01-{label}-{i}", "high" if i % 4 == 0 else "medium", payload))
            lat.append((time.perf_counter() - t0) * 1000)
        total = time.perf_counter() - t_all
        # cleanup so the dataset stays exactly as generated
        c.execute("DELETE FROM alert WHERE source_ref LIKE 'E01-%'")
        c.execute("DELETE FROM alert_dedup WHERE alert_id > %s", (max_alert,))
        c.execute("DELETE FROM incident WHERE incident_id > %s", (max_inc,))
        c.execute("SELECT setval('incident_id_seq', %s)", (max_inc,))
    return {"n": INGEST_N, "throughput_per_s": round(INGEST_N / total, 1),
            "p50_ms": round(percentile(lat, 50), 2), "p95_ms": round(percentile(lat, 95), 2),
            "p99_ms": round(percentile(lat, 99), 2)}


def index_sizes(c) -> list[dict]:
    rows = c.execute("""
        SELECT i.indexrelid::regclass::text AS index, am.amname,
               pg_size_pretty(sum(pg_relation_size(p.indexrelid))) AS size,
               sum(pg_relation_size(p.indexrelid)) AS bytes
          FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid
          JOIN pg_am am ON am.oid = ic.relam
          LEFT JOIN pg_inherits inh ON inh.inhparent = i.indexrelid
          LEFT JOIN pg_index p ON p.indexrelid = coalesce(inh.inhrelid, i.indexrelid)
         WHERE ic.relnamespace = 'soc'::regnamespace
           AND i.indrelid IN (SELECT oid FROM pg_class WHERE relnamespace='soc'::regnamespace
                              AND relkind IN ('r','p'))
           AND ic.relname ~ '(_idx|_gin|_brin)$'
         GROUP BY 1, 2 ORDER BY bytes DESC""").fetchall()
    return [{"index": r[0], "type": r[1], "size": r[2]} for r in rows]


def main() -> None:
    lhr = SITES["LHR"]
    with connect(lhr) as c:
        c.execute("ANALYZE")
        qs = queries(c)
        before = measure(c, qs)
    ingest_before = ingest_test("noidx")
    for s in SITES.values():
        psql_file(s, SQL_DIR / "04_indexes.sql")
    with connect(lhr) as c:
        after = measure(c, qs)
        sizes = index_sizes(c)
    ingest_after = ingest_test("allidx")
    with connect(lhr) as c:
        c.execute("DROP INDEX alert_payload_gin")
    ingest_no_gin = ingest_test("nogin")
    psql_file(lhr, SQL_DIR / "04_indexes.sql")   # restore GIN
    table = []
    for name in qs:
        b, a = before[name]["median_ms"], after[name]["median_ms"]
        table.append({"query": name, "before_ms": b, "after_ms": a,
                      "speedup_x": round(b / a, 1) if a else None,
                      "plan_before": before[name]["plan"], "plan_after": after[name]["plan"]})
    result = {"queries": qs, "comparison": table, "index_sizes_lhr": sizes,
              "ingest": {"no_secondary_indexes": ingest_before, "all_indexes": ingest_after,
                         "all_indexes_except_gin": ingest_no_gin}}
    save_result("e01_query_optimization", result)
    for row in table:
        print(f"{row['query'][:48]:48s} {row['before_ms']:>10.2f} ms -> {row['after_ms']:>8.2f} ms "
              f"(x{row['speedup_x']})")
    print("ingest:", json.dumps(result["ingest"], indent=1))


if __name__ == "__main__":
    main()
