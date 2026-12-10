"""E01b - Controlled write cost of each index type (ingest speed vs search speed).

Single-alert latency (E01) is dominated by per-call overhead and is noisy, so here the
write cost is isolated: insert the same 60,000 real alert rows into a scratch table with
(a) no index, (b) the btree indexes, (c) btree + BRIN, (d) btree + BRIN + GIN.
Three repetitions each; median reported. Runs on Lahore; the scratch table is dropped.
"""

from __future__ import annotations

import json
import statistics
import time

from src.common import SITES, connect, save_result

ROWS = 60_000
REPS = 3
CONFIGS = {
    "a_no_index": [],
    "b_btree": ["CREATE INDEX ON scratch_alert (asset_id, event_time DESC)",
                "CREATE INDEX ON scratch_alert (incident_id)"],
    "c_btree_brin": ["CREATE INDEX ON scratch_alert (asset_id, event_time DESC)",
                     "CREATE INDEX ON scratch_alert (incident_id)",
                     "CREATE INDEX ON scratch_alert USING brin (event_time)"],
    "d_btree_brin_gin": ["CREATE INDEX ON scratch_alert (asset_id, event_time DESC)",
                         "CREATE INDEX ON scratch_alert (incident_id)",
                         "CREATE INDEX ON scratch_alert USING brin (event_time)",
                         "CREATE INDEX ON scratch_alert USING gin (payload jsonb_path_ops)"],
}


def main() -> None:
    res = {}
    with connect(SITES["LHR"]) as c:
        c.execute("DROP TABLE IF EXISTS src_sample, scratch_alert")
        c.execute(f"CREATE UNLOGGED TABLE src_sample AS SELECT * FROM alert "
                  f"ORDER BY ingested_at LIMIT {ROWS}")
        for name, ddl in CONFIGS.items():
            times = []
            for _ in range(REPS):
                c.execute("DROP TABLE IF EXISTS scratch_alert")
                c.execute("CREATE TABLE scratch_alert (LIKE alert)")
                for d in ddl:
                    c.execute(d)
                c.execute("CHECKPOINT")
                t0 = time.perf_counter()
                c.execute("INSERT INTO scratch_alert SELECT * FROM src_sample")
                times.append(time.perf_counter() - t0)
            size = c.execute("SELECT pg_indexes_size('scratch_alert')").fetchone()[0]
            med = statistics.median(times)
            res[name] = {"median_seconds": round(med, 3), "rows_per_s": round(ROWS / med),
                         "index_bytes": size}
        c.execute("DROP TABLE IF EXISTS src_sample, scratch_alert")
    base = res["a_no_index"]["median_seconds"]
    for v in res.values():
        v["slowdown_vs_no_index_x"] = round(v["median_seconds"] / base, 2)
    save_result("e01b_index_write_cost", res)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
