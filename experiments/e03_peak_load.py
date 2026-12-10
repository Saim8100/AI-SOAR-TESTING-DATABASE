"""E03 - Peak-load scenario: simulated ransomware outbreak on the Lahore node.

Open-loop load generator (alerts are scheduled at a fixed rate whether or not the database
keeps up, so queueing shows up in end-to-end latency instead of being hidden):
  phase baseline : 10 alerts/s  for 30 s
  phase outbreak : 150 alerts/s for 180 s   (scaled stand-in for the 2-3 hour peak)
  phase stress   : 300 alerts/s for 60 s    (2x target, to find headroom)
70% of outbreak alerts hit 10 hot hosts; 5% are duplicate re-deliveries.
Concurrently: 8 analysts claim new incidents; 6 workers fire duplicate isolate_host
requests at the hot hosts. Target: ingest latency < 200 ms (p95), measured, not assumed.
"""

from __future__ import annotations

import json
import queue
import random
import threading
import time
from collections import defaultdict

from src.common import SITES, connect, percentile, save_result
from src.datasets import build_flow_pool

LHR = SITES["LHR"]
PHASES = [("baseline", 10, 30), ("outbreak", 150, 180), ("stress", 300, 60)]
WORKERS = 32
DUP_RATE = 0.05


def main() -> None:
    rnd = random.Random(470)
    pool = build_flow_pool()
    flows = pool[pool["category"].isin(["infiltration", "botnet_c2", "malware"])].sample(
        5000, random_state=470).to_dict("records")
    with connect(LHR) as c:
        hot = c.execute("SELECT a.asset_id, a.tenant_id FROM alert al JOIN asset a USING (asset_id) "
                        "GROUP BY 1, 2 ORDER BY count(*) DESC LIMIT 10").fetchall()
        others = c.execute("SELECT asset_id, tenant_id FROM asset ORDER BY random() "
                           "LIMIT 400").fetchall()
        analysts = [r[0] for r in c.execute("SELECT analyst_id FROM analyst WHERE site_id = 1")]
        start_incident = c.execute("SELECT max(incident_id) FROM incident").fetchone()[0]

    jobs: queue.Queue = queue.Queue()
    results: dict[str, list] = defaultdict(list)       # phase -> [(service_ms, e2e_ms, dup)]
    errors: dict[str, int] = defaultdict(int)
    stop = threading.Event()
    lock = threading.Lock()

    ready = threading.Semaphore(0)

    def ingest_worker() -> None:
        with connect(LHR) as c:
            c.execute("SELECT 1")                    # connection fully established + warm
            ready.release()
            while True:
                job = jobs.get()
                if job is None:
                    return
                phase, sched, args = job
                t0 = time.perf_counter()
                try:
                    r = c.execute("SELECT * FROM ingest_alert(%s,%s,%s,%s,now(),%s,'ransomware',"
                                  "%s::jsonb)", args).fetchone()
                    t1 = time.perf_counter()
                    with lock:
                        results[phase].append(((t1 - t0) * 1000, (t1 - sched) * 1000, r[1]))
                except Exception as exc:  # noqa: BLE001 - count and keep going
                    with lock:
                        errors[f"{phase}:{type(exc).__name__}"] += 1

    claims = {"won": 0, "lost": 0}
    containment = {"created": 0, "deduplicated": 0}

    def analyst_worker(aid: int) -> None:
        with connect(LHR) as c:
            while not stop.is_set():
                rows = c.execute("SELECT incident_id FROM incident WHERE incident_id > %s AND "
                                 "owner_analyst_id IS NULL ORDER BY risk_score DESC LIMIT 5",
                                 (start_incident,)).fetchall()
                for (inc,) in rows:
                    ok = c.execute("SELECT claim_incident(%s,%s)", (inc, aid)).fetchone()[0]
                    with lock:
                        claims["won" if ok else "lost"] += 1
                time.sleep(0.2)

    def containment_worker(w: int) -> None:
        with connect(LHR) as c:
            while not stop.is_set():
                row = c.execute("SELECT incident_id, owner_analyst_id FROM incident WHERE "
                                "incident_id > %s AND owner_analyst_id IS NOT NULL "
                                "ORDER BY random() LIMIT 1", (start_incident,)).fetchone()
                if row:
                    r = c.execute("SELECT * FROM request_containment(%s,'isolate_host','host',"
                                  "%s,%s)", (row[0], f"E03-{row[0]}-w{w}-{time.time_ns()}",
                                             row[1])).fetchone()
                    with lock:
                        containment["created" if r[1] else "deduplicated"] += 1
                time.sleep(0.1)

    lock_samples = []

    def lock_sampler() -> None:
        with connect(LHR) as c:
            while not stop.is_set():
                n = c.execute("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' "
                              "AND datname='soc'").fetchone()[0]
                lock_samples.append(n)
                time.sleep(1)

    threads = [threading.Thread(target=ingest_worker, daemon=True) for _ in range(WORKERS)]
    threads += [threading.Thread(target=analyst_worker, args=(a,), daemon=True)
                for a in analysts[:8]]
    threads += [threading.Thread(target=containment_worker, args=(w,), daemon=True)
                for w in range(6)]
    threads.append(threading.Thread(target=lock_sampler, daemon=True))
    for t in threads:
        t.start()
    for _ in range(WORKERS):                         # don't start the clock before the pool is up
        ready.acquire(timeout=60)
    time.sleep(1)

    seq = 0
    sent_refs: list[tuple] = []
    phase_info = []
    for phase, rate, seconds in PHASES:
        t_start = time.perf_counter()
        n = rate * seconds
        for k in range(n):
            sched = t_start + k / rate
            delay = sched - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
            if sent_refs and rnd.random() < DUP_RATE:
                args = rnd.choice(sent_refs)                 # duplicate re-delivery
            else:
                asset, tenant = rnd.choice(hot) if (phase != "baseline" and rnd.random() < 0.7) \
                    else rnd.choice(others)
                f = flows[seq % len(flows)]
                seq += 1
                sev = "critical" if rnd.random() < 0.3 else "high" if rnd.random() < 0.5 else "medium"
                payload = json.dumps({"sensor": "wazuh", "mitre": ["T1486"], "scenario": "E03",
                                      "flow": {"fwd_bytes": int(f["fwd_bytes"]),
                                               "bwd_bytes": int(f["bwd_bytes"]),
                                               "label": f["orig_label"], "dataset": f["dataset"]}})
                args = (tenant, asset, "wazuh", f"E03-{seq}", sev, payload)
                sent_refs.append(args)
            jobs.put((phase, sched, args))
        phase_info.append({"phase": phase, "target_rate": rate, "seconds": seconds,
                           "scheduled": n, "send_loop_s": round(time.perf_counter() - t_start, 1)})
        print(f"phase {phase} dispatched ({n} alerts), queue={jobs.qsize()}", flush=True)
    for _ in range(WORKERS):
        jobs.put(None)
    for t in threads[:WORKERS]:
        t.join(timeout=600)
    stop.set()
    time.sleep(0.5)

    summary = []
    for p in phase_info:
        data = results[p["phase"]]
        svc = [d[0] for d in data]
        e2e = [d[1] for d in data]
        summary.append({**p, "completed": len(data),
                        "duplicates_detected": sum(1 for d in data if d[2]),
                        "achieved_rate_per_s": round(len(data) / p["seconds"], 1),
                        "service_p50_ms": round(percentile(svc, 50), 2),
                        "service_p95_ms": round(percentile(svc, 95), 2),
                        "service_p99_ms": round(percentile(svc, 99), 2),
                        "end_to_end_p95_ms": round(percentile(e2e, 95), 2),
                        "end_to_end_p99_ms": round(percentile(e2e, 99), 2),
                        "max_ms": round(max(e2e), 2) if e2e else None,
                        "meets_200ms_p95": percentile(e2e, 95) < 200})
    with connect(LHR) as c:
        new_inc = c.execute("SELECT count(*) FROM incident WHERE incident_id > %s",
                            (start_incident,)).fetchone()[0]
        double_owned = c.execute("""SELECT count(*) FROM (SELECT entity_id FROM audit_log
            WHERE action='claim' AND entity_id > %s GROUP BY 1 HAVING count(*) > 1) x""",
                                 (start_incident,)).fetchone()[0]
        dup_live = c.execute("""SELECT count(*) FROM (SELECT asset_id FROM response_action
            WHERE status IN ('requested','approved','pending_coordination')
            GROUP BY asset_id, action_type HAVING count(*) > 1) x""").fetchone()[0]
    res = {"phases": summary, "errors": dict(errors), "incidents_opened": new_inc,
           "claims": claims, "incidents_claimed_twice": double_owned,
           "containment_requests": containment, "assets_with_duplicate_live_actions": dup_live,
           "lock_waiters_max": max(lock_samples) if lock_samples else 0,
           "lock_waiters_avg": round(sum(lock_samples) / max(1, len(lock_samples)), 2),
           "workers": WORKERS}
    save_result("e03_peak_load", res)
    # per-second series for the chart
    save_result("e03_latency_samples", {p: [round(d[1], 2) for d in results[p]] for p in results})
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
