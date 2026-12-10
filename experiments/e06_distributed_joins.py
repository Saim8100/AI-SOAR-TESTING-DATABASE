"""E06 - Distributed queries from Lahore over postgres_fdw (sanitized views only).

A. Global regional KPI report
   naive    : aggregate over the UNION ALL global view -> every remote row is shipped
   pushdown : UNION ALL of per-site aggregates -> GROUP BY runs on each remote node
B. Cross-site IOC campaign detection (distributed join)
   naive    : join global_incident_ioc with global_incident_summary at Lahore
   semijoin : each site reduces to DISTINCT ioc_id remotely, Lahore intersects the sets
C. Data residency: reading Dubai raw tables through FDW must fail (permission denied).
"""

from __future__ import annotations

import json
import statistics
import time

from src.common import SITES, connect, save_result

RUNS = 5

KPI_NAIVE = """
SELECT site_id, count(*) AS incidents,
       round(avg((verdict = 'false_positive')::int)::numeric, 4) AS fp_rate,
       round(avg(extract(epoch FROM acknowledged_at - created_at) / 60)::numeric, 2) AS mtta_min
  FROM soc.global_incident_summary GROUP BY site_id ORDER BY site_id"""

_KPI_BRANCH = """SELECT site_id, count(*) AS n,
       sum((verdict = 'false_positive')::int) AS fp,
       sum(extract(epoch FROM acknowledged_at - created_at) / 60) AS ack_sum,
       count(acknowledged_at) AS ack_n FROM {src} GROUP BY site_id"""
KPI_PUSHDOWN = f"""
SELECT site_id, n AS incidents, round(fp::numeric / n, 4) AS fp_rate,
       round((ack_sum / nullif(ack_n, 0))::numeric, 2) AS mtta_min FROM (
  {_KPI_BRANCH.format(src='soc.v_incident_summary')}
  UNION ALL {_KPI_BRANCH.format(src='remote_khi.v_incident_summary')}
  UNION ALL {_KPI_BRANCH.format(src='remote_dxb.v_incident_summary')}) x ORDER BY site_id"""

# aggregate-at-source: each site exposes v_site_kpi (one row); only 3 rows cross the network
KPI_REMOTE_VIEW = """
SELECT site_id, n AS incidents, round(fp::numeric / n, 4) AS fp_rate,
       round((ack_sum / nullif(ack_n, 0))::numeric, 2) AS mtta_min FROM (
  SELECT * FROM soc.v_site_kpi
  UNION ALL SELECT * FROM remote_khi.v_site_kpi
  UNION ALL SELECT * FROM remote_dxb.v_site_kpi) x ORDER BY site_id"""

CAMPAIGN_REMOTE_SET = """
WITH common AS (SELECT ioc_id FROM soc.v_site_ioc_set
                INTERSECT SELECT ioc_id FROM remote_khi.v_site_ioc_set
                INTERSECT SELECT ioc_id FROM remote_dxb.v_site_ioc_set)
SELECT s.value, 3 AS sites, count(*) AS incidents
  FROM common c JOIN soc.ioc_shared s USING (ioc_id)
  JOIN soc.global_incident_ioc gi ON gi.ioc_id = c.ioc_id
 GROUP BY s.value ORDER BY incidents DESC, s.value LIMIT 20"""

CAMPAIGN_NAIVE = """
SELECT i.value, count(DISTINCT s.site_id) AS sites, count(*) AS incidents
  FROM soc.global_incident_ioc i JOIN soc.global_incident_summary s USING (incident_id)
 GROUP BY i.value HAVING count(DISTINCT s.site_id) = 3
 ORDER BY incidents DESC, i.value LIMIT 20"""

CAMPAIGN_SEMIJOIN = """
WITH l AS (SELECT DISTINCT ioc_id FROM soc.v_incident_ioc),
     k AS (SELECT DISTINCT ioc_id FROM remote_khi.v_incident_ioc),
     d AS (SELECT DISTINCT ioc_id FROM remote_dxb.v_incident_ioc),
     common AS (SELECT ioc_id FROM l INTERSECT SELECT ioc_id FROM k INTERSECT SELECT ioc_id FROM d)
SELECT s.value, 3 AS sites, count(*) AS incidents
  FROM common c JOIN soc.ioc_shared s USING (ioc_id)
  JOIN soc.global_incident_ioc gi ON gi.ioc_id = c.ioc_id
 GROUP BY s.value ORDER BY incidents DESC, s.value LIMIT 20"""


def timed(c, q: str) -> tuple[float, list]:
    times, rows = [], []
    for _ in range(RUNS):
        t0 = time.perf_counter()
        rows = c.execute(q).fetchall()
        times.append((time.perf_counter() - t0) * 1000)
    return round(statistics.median(times), 1), rows


def remote_rows(c, q: str) -> dict:
    """Rows actually returned by each Foreign Scan (= rows shipped over the network)."""
    plan = c.execute(f"EXPLAIN (ANALYZE, VERBOSE, FORMAT JSON) {q}").fetchone()[0][0]["Plan"]
    out: dict[str, int] = {}

    def walk(p: dict) -> None:
        if p["Node Type"] == "Foreign Scan":
            key = p.get("Relation Name") or p.get("Remote SQL", "")[:60]
            out[key] = out.get(key, 0) + int(p["Actual Rows"] * p.get("Actual Loops", 1))
            out.setdefault("_remote_sql_samples", [])
        for ch in p.get("Plans", []):
            walk(ch)

    walk(plan)
    out.pop("_remote_sql_samples", None)
    return out


def remote_sql(c, q: str) -> list[str]:
    plan = c.execute(f"EXPLAIN (VERBOSE, FORMAT JSON) {q}").fetchone()[0][0]["Plan"]
    found: list[str] = []

    def walk(p: dict) -> None:
        if "Remote SQL" in p:
            found.append(p["Remote SQL"])
        for ch in p.get("Plans", []):
            walk(ch)

    walk(plan)
    return found


def main() -> None:
    res: dict = {}
    with connect(SITES["LHR"]) as c:
        for name, q in (("kpi_naive", KPI_NAIVE), ("kpi_pushdown", KPI_PUSHDOWN),
                        ("kpi_remote_view", KPI_REMOTE_VIEW),
                        ("campaign_naive", CAMPAIGN_NAIVE),
                        ("campaign_semijoin", CAMPAIGN_SEMIJOIN),
                        ("campaign_remote_set", CAMPAIGN_REMOTE_SET)):
            ms, rows = timed(c, q)
            res[name] = {"median_ms": ms, "rows_shipped_per_foreign_scan": remote_rows(c, q),
                         "remote_sql": remote_sql(c, q), "result_preview": rows[:5],
                         "result_rows": len(rows)}
        naive_kpi = timed(c, KPI_NAIVE)[1]
        res["kpi_results_equal"] = (naive_kpi == timed(c, KPI_PUSHDOWN)[1]
                                    == timed(c, KPI_REMOTE_VIEW)[1])
        a = {r[0] for r in timed(c, CAMPAIGN_NAIVE)[1]}
        b = {r[0] for r in timed(c, CAMPAIGN_SEMIJOIN)[1]}
        d = {r[0] for r in timed(c, CAMPAIGN_REMOTE_SET)[1]}
        res["campaign_overlap_naive_vs_semijoin"] = len(a & b)
        res["campaign_overlap_naive_vs_remote_set"] = len(a & d)
        try:
            c.execute("SELECT count(*) FROM remote_dxb_raw.alert_dedup")
            res["residency_probe"] = "UNEXPECTED: raw Dubai data readable"
        except Exception as exc:  # noqa: BLE001
            res["residency_probe"] = "blocked: " + str(exc).splitlines()[0][:200]
    save_result("e06_distributed_joins", res)
    for k in ("kpi_naive", "kpi_pushdown", "kpi_remote_view", "campaign_naive",
              "campaign_semijoin", "campaign_remote_set"):
        print(k, res[k]["median_ms"], "ms", res[k]["rows_shipped_per_foreign_scan"])
    print(json.dumps({k: res[k] for k in ("kpi_results_equal", "residency_probe")}, indent=1))


if __name__ == "__main__":
    main()
