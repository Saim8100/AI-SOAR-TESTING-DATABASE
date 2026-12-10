"""E11 - Power BI-ready exports and charts for the report.

CSV star schema in results/powerbi/ (fact_incident + dimensions + regional KPI table),
built from Lahore through the sanitized global views (no restricted data is exported).
PNG charts in results/charts/.
"""

from __future__ import annotations

import json

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from src.common import RESULTS, SITES, connect, save_result  # noqa: E402

OUT = RESULTS / "powerbi"
CHARTS = RESULTS / "charts"
SITE_NAMES = {1: "Lahore", 2: "Karachi", 3: "Dubai"}


def frame(c, q: str) -> pd.DataFrame:
    cur = c.execute(q)
    return pd.DataFrame(cur.fetchall(), columns=[d.name for d in cur.description])


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    CHARTS.mkdir(parents=True, exist_ok=True)
    with connect(SITES["LHR"]) as c:
        fact = frame(c, """SELECT incident_id, site_id, tenant_id, category, severity::text,
               risk_score::float, status::text, verdict::text, asset_criticality,
               created_at, acknowledged_at, contained_at, closed_at,
               extract(epoch FROM acknowledged_at - created_at)/60 AS mtta_min,
               extract(epoch FROM contained_at - created_at)/60 AS mttc_min
          FROM soc.global_incident_summary""")
        dim_site = frame(c, "SELECT site_id, site_code, name, region, timezone, "
                            "data_residency_restricted FROM soc.site")
        dim_tenant = frame(c, "SELECT tenant_id, site_id, name, sector, sla_minutes FROM soc.tenant")
    for col in ("created_at", "acknowledged_at", "contained_at", "closed_at"):
        fact[col] = pd.to_datetime(fact[col], utc=True)
    fact["month"] = fact["created_at"].dt.strftime("%Y-%m")
    fact["mtta_min"] = fact["mtta_min"].astype(float)
    fact["mttc_min"] = fact["mttc_min"].astype(float)
    fact = fact.merge(dim_tenant[["tenant_id", "sla_minutes"]], on="tenant_id")
    fact["within_sla"] = fact["mtta_min"] <= fact["sla_minutes"]
    closed = fact[fact["verdict"] != "undetermined"]
    kpi = (fact.groupby(["site_id", "month"])
           .agg(incidents=("incident_id", "count"),
                mtta_median_min=("mtta_min", "median"),
                mtta_p90_min=("mtta_min", lambda s: s.quantile(0.9)),
                mttc_median_min=("mttc_min", "median"),
                sla_attainment=("within_sla", "mean"))
           .reset_index())
    fp = (closed.groupby(["site_id", "month"])["verdict"]
          .apply(lambda v: (v == "false_positive").mean()).rename("false_positive_rate").reset_index())
    kpi = kpi.merge(fp, on=["site_id", "month"], how="left")
    kpi["site"] = kpi["site_id"].map(SITE_NAMES)
    kpi = kpi.round(3)

    fact.drop(columns=["sla_minutes"]).to_csv(OUT / "fact_incident.csv", index=False)
    dim_site.to_csv(OUT / "dim_site.csv", index=False)
    dim_tenant.to_csv(OUT / "dim_tenant.csv", index=False)
    kpi.to_csv(OUT / "regional_kpi_monthly.csv", index=False)

    overall = (fact.groupby("site_id").agg(incidents=("incident_id", "count"),
                                           mtta_median_min=("mtta_min", "median"),
                                           mttc_median_min=("mttc_min", "median"),
                                           sla_attainment=("within_sla", "mean")))
    overall["false_positive_rate"] = closed.groupby("site_id")["verdict"].apply(
        lambda v: (v == "false_positive").mean())
    overall.index = overall.index.map(SITE_NAMES)
    overall = overall.round(3)

    # charts -------------------------------------------------------------------------
    fig, ax = plt.subplots(1, 2, figsize=(10, 3.6))
    overall["mtta_median_min"].plot.bar(ax=ax[0], color="#4C78A8")
    ax[0].set_title("Median time to acknowledge (min)")
    ax[0].set_xlabel("")
    overall["false_positive_rate"].plot.bar(ax=ax[1], color="#E45756")
    ax[1].set_title("False-positive rate (closed incidents)")
    ax[1].set_xlabel("")
    for a in ax:
        a.tick_params(axis="x", rotation=0)
    fig.tight_layout()
    fig.savefig(CHARTS / "regional_kpis.png", dpi=150)
    plt.close(fig)

    e01 = json.loads((RESULTS / "e01_query_optimization.json").read_text())
    cmp_ = pd.DataFrame(e01["comparison"])
    cmp_["q"] = cmp_["query"].str.split(" ").str[0]
    fig, ax = plt.subplots(figsize=(7, 3.6))
    cmp_.set_index("q")[["before_ms", "after_ms"]].plot.bar(ax=ax, logy=True,
                                                            color=["#BAB0AC", "#54A24B"])
    ax.set_ylabel("median ms (log)")
    ax.set_title("E01 query latency before / after indexing (Lahore)")
    ax.tick_params(axis="x", rotation=0)
    fig.tight_layout()
    fig.savefig(CHARTS / "e01_indexes.png", dpi=150)
    plt.close(fig)

    lat_path = RESULTS / "e03_latency_samples.json"
    if lat_path.exists():
        lat = json.loads(lat_path.read_text())
        fig, ax = plt.subplots(figsize=(7, 3.6))
        data = [lat[p] for p in ("baseline", "outbreak", "stress") if p in lat]
        ax.boxplot(data, tick_labels=[p for p in ("baseline", "outbreak", "stress") if p in lat],
                   showfliers=False)
        ax.axhline(200, color="#E45756", linestyle="--", label="200 ms target")
        ax.set_ylabel("end-to-end ingest latency (ms)")
        ax.set_title("E03 ransomware outbreak: 10 / 150 / 300 alerts per second")
        ax.legend()
        fig.tight_layout()
        fig.savefig(CHARTS / "e03_peak_latency.png", dpi=150)
        plt.close(fig)

    res = {"files": sorted(p.name for p in OUT.iterdir()),
           "fact_rows": len(fact), "overall_by_site": overall.reset_index().to_dict("records"),
           "charts": sorted(p.name for p in CHARTS.iterdir())}
    save_result("e11_reports", res)
    print(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    main()
