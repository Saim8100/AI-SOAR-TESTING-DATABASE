"""Run the whole case study end to end: start cluster, build + load, experiments E01-E11.

    .venv\\Scripts\\python -m src.run_all            # everything
    .venv\\Scripts\\python -m src.run_all --skip-build
Each experiment writes results/<name>.json; this script writes results/run_log.json.
"""

from __future__ import annotations

import importlib
import sys
import time
import traceback

from src import cluster
from src.common import save_result

EXPERIMENTS = [
    "experiments.e01_query_optimization",   # must run first: adds the secondary indexes
    "experiments.e01b_index_write_cost",
    "experiments.e02_concurrency",
    "experiments.e03_peak_load",
    "experiments.e04_backup_restore",
    "experiments.e05_replication_lag",
    "experiments.e06_distributed_joins",
    "experiments.e07_cross_site",
    "experiments.e08_neo4j_outbox",          # must precede E09 (W3 needs the graph)
    "experiments.e09_what_if",
    "experiments.e10_ai_verification",
    "experiments.e11_reports",
]


def main(argv: list[str]) -> None:
    log = []
    cluster.main(["start"])
    if "--skip-build" not in argv:
        from src import build
        t0 = time.time()
        build.main()
        log.append({"step": "build", "seconds": round(time.time() - t0, 1), "ok": True})
    for name in EXPERIMENTS:
        t0 = time.time()
        print(f"\n===== {name} =====", flush=True)
        try:
            importlib.import_module(name).main()
            log.append({"step": name, "seconds": round(time.time() - t0, 1), "ok": True})
        except Exception:  # noqa: BLE001 - record and continue with the next experiment
            traceback.print_exc()
            log.append({"step": name, "seconds": round(time.time() - t0, 1), "ok": False,
                        "error": traceback.format_exc()[-1500:]})
        cluster.main(["start"])  # make sure every node is up again for the next step
    save_result("run_log", log)
    print("\n".join(f"{x['step']:40s} {'OK ' if x['ok'] else 'ERR'} {x['seconds']}s" for x in log))


if __name__ == "__main__":
    main(sys.argv[1:])
