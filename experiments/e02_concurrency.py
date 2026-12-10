"""E02 - Concurrency control, conflicting ownership, duplicate actions, deadlocks (Lahore).

A. Incident claim race: 16 analysts race for the same 150 incidents.
   naive  = read owner, think, then UPDATE unconditionally (lost update / double ownership)
   safe   = claim_incident(): single conditional UPDATE (compare-and-set)
B. Duplicate containment: 20 workers request isolate_host for the same 40 hosts.
   naive  = check-then-insert into a table without a uniqueness rule
   safe   = request_containment(): partial UNIQUE index + idempotency key
C. Deadlock: two transactions lock the same two incidents in opposite order (PG detects
   and aborts one); fixed version locks rows in a global order (ORDER BY id FOR UPDATE).
D. Optimistic concurrency: version column check rejects a stale write.
"""

from __future__ import annotations

import random
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import psycopg
from psycopg import errors

from src.common import SITES, connect, save_result

LHR = SITES["LHR"]
N_INCIDENTS, N_ANALYSTS = 150, 16


def make_test_incidents(c, n: int, tag: str) -> list[int]:
    """Fresh, unowned incidents cloned from existing ones (one per distinct asset)."""
    rows = c.execute(f"""
        INSERT INTO incident (incident_id, tenant_id, site_id, asset_id, title, category,
                              severity, risk_score, created_at, first_alert_at)
        SELECT nextval('incident_id_seq'), tenant_id, site_id, asset_id, '{tag}', category,
               severity, risk_score, now(), now()
          FROM (SELECT DISTINCT ON (asset_id) * FROM incident ORDER BY asset_id) x
         LIMIT {n} RETURNING incident_id""").fetchall()
    return [r[0] for r in rows]


def claim_race(mode: str, incidents: list[int], analysts: list[int]) -> dict:
    wins: Counter = Counter()
    lock = threading.Lock()

    def worker(analyst: int) -> None:
        order = incidents[:]
        random.Random(analyst).shuffle(order)
        with connect(LHR) as c:
            for inc in order:
                if mode == "safe":
                    ok = c.execute("SELECT claim_incident(%s, %s)", (inc, analyst)).fetchone()[0]
                else:
                    owner = c.execute("SELECT owner_analyst_id FROM incident WHERE incident_id=%s",
                                      (inc,)).fetchone()[0]
                    ok = owner is None
                    if ok:
                        time.sleep(0.002)  # analyst "thinks" (UI round trip)
                        c.execute("UPDATE incident SET owner_analyst_id=%s, acknowledged_at=now(),"
                                  " status='triaged' WHERE incident_id=%s", (analyst, inc))
                if ok:
                    with lock:
                        wins[inc] += 1

    t0 = time.perf_counter()
    with ThreadPoolExecutor(len(analysts)) as ex:
        list(ex.map(worker, analysts))
    elapsed = time.perf_counter() - t0
    multi = {k: v for k, v in wins.items() if v > 1}
    with connect(LHR) as c:
        owned = c.execute("SELECT count(*) FROM incident WHERE incident_id = ANY(%s) "
                          "AND owner_analyst_id IS NOT NULL", (incidents,)).fetchone()[0]
    return {"mode": mode, "incidents": len(incidents), "analysts": len(analysts),
            "successful_claims_reported": sum(wins.values()),
            "incidents_with_multiple_winners": len(multi),
            "max_winners_on_one_incident": max(wins.values()) if wins else 0,
            "incidents_owned_at_end": owned, "seconds": round(elapsed, 2)}


def containment_race(mode: str, incidents: list[int], requesters: list[int]) -> dict:
    created: Counter = Counter()
    lock = threading.Lock()
    if mode == "naive":
        with connect(LHR) as c:
            c.execute("DROP TABLE IF EXISTS naive_action")
            c.execute("CREATE TABLE naive_action (asset_id bigint, action_type text, by int)")

    def worker(w: int) -> None:
        order = incidents[:]
        random.Random(w).shuffle(order)
        with connect(LHR) as c:
            for inc in order:
                if mode == "safe":
                    # different key per worker: only the partial unique index prevents dupes
                    r = c.execute("SELECT * FROM request_containment(%s, 'isolate_host', %s, %s, %s)",
                                  (inc, f"host-of-{inc}", f"E02-{inc}-w{w}",
                                   requesters[w % len(requesters)])).fetchone()
                    made = r[1]
                else:
                    asset = c.execute("SELECT asset_id FROM incident WHERE incident_id=%s",
                                      (inc,)).fetchone()[0]
                    exists = c.execute("SELECT 1 FROM naive_action WHERE asset_id=%s AND "
                                       "action_type='isolate_host'", (asset,)).fetchone()
                    made = exists is None
                    if made:
                        time.sleep(0.002)
                        c.execute("INSERT INTO naive_action VALUES (%s, 'isolate_host', %s)",
                                  (asset, w))
                if made:
                    with lock:
                        created[inc] += 1

    with ThreadPoolExecutor(20) as ex:
        list(ex.map(worker, range(20)))
    with connect(LHR) as c:
        if mode == "safe":
            stored = c.execute("SELECT count(*) FROM response_action WHERE incident_id = ANY(%s) "
                               "AND action_type='isolate_host'", (incidents,)).fetchone()[0]
            # idempotent retry: same key returns the same action, no new row
            inc = incidents[0]
            key = c.execute("SELECT idempotency_key FROM response_action WHERE incident_id=%s",
                            (inc,)).fetchone()[0]
            r1 = c.execute("SELECT * FROM request_containment(%s,'isolate_host','x',%s,%s)",
                           (inc, key, requesters[0])).fetchone()
            retry = {"action_id": r1[0], "created": r1[1]}
        else:
            stored = c.execute("SELECT count(*) FROM naive_action").fetchone()[0]
            retry = None
            c.execute("DROP TABLE naive_action")
    return {"mode": mode, "hosts": len(incidents), "workers": 20,
            "actions_created": sum(created.values()), "rows_stored": stored,
            "hosts_with_duplicate_actions": sum(1 for v in created.values() if v > 1),
            "idempotent_retry": retry}


def deadlock_test(ordered: bool, pairs: list[tuple[int, int]], rounds: int = 60) -> dict:
    deadlocks = 0
    commits = 0
    lock = threading.Lock()
    barrier = threading.Barrier(2, timeout=60)

    def tx(first_is_a: bool) -> None:
        nonlocal deadlocks, commits
        with psycopg.connect(_ci(), autocommit=False) as c:
            for a, b in pairs[:rounds]:
                ids = (a, b) if first_is_a else (b, a)
                barrier.wait()
                try:
                    if ordered:
                        c.execute("SELECT incident_id FROM incident WHERE incident_id = ANY(%s) "
                                  "ORDER BY incident_id FOR UPDATE", (list(ids),))
                        for i in ids:
                            c.execute("UPDATE incident SET risk_score = least(100, risk_score+0.01)"
                                      " WHERE incident_id=%s", (i,))
                    else:
                        c.execute("UPDATE incident SET risk_score = least(100, risk_score+0.01) "
                                  "WHERE incident_id=%s", (ids[0],))
                        time.sleep(0.05)
                        c.execute("UPDATE incident SET risk_score = least(100, risk_score+0.01) "
                                  "WHERE incident_id=%s", (ids[1],))
                    c.commit()
                    with lock:
                        commits += 1
                except errors.DeadlockDetected:
                    c.rollback()
                    with lock:
                        deadlocks += 1

    t0 = time.perf_counter()
    th = [threading.Thread(target=tx, args=(flag,)) for flag in (True, False)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    return {"ordered_locking": ordered, "transaction_pairs": rounds, "commits": commits,
            "deadlocks_detected": deadlocks, "seconds": round(time.perf_counter() - t0, 2)}


def _ci() -> str:
    from src.common import conninfo
    return conninfo(LHR) + " options='-c search_path=soc,public'"


def optimistic_test(inc: int) -> dict:
    with connect(LHR) as a, connect(LHR) as b:
        va = a.execute("SELECT version FROM incident WHERE incident_id=%s", (inc,)).fetchone()[0]
        vb = b.execute("SELECT version FROM incident WHERE incident_id=%s", (inc,)).fetchone()[0]
        r1 = a.execute("UPDATE incident SET severity='critical', version=version+1 "
                       "WHERE incident_id=%s AND version=%s", (inc, va)).rowcount
        r2 = b.execute("UPDATE incident SET severity='low', version=version+1 "
                       "WHERE incident_id=%s AND version=%s", (inc, vb)).rowcount
        final = a.execute("SELECT severity, version FROM incident WHERE incident_id=%s",
                          (inc,)).fetchone()
    return {"first_writer_rows": r1, "stale_writer_rows": r2,
            "final_severity": final[0], "final_version": final[1]}


def main() -> None:
    with connect(LHR) as c:
        analysts = [r[0] for r in c.execute("SELECT analyst_id FROM analyst WHERE site_id=1 "
                                            "ORDER BY analyst_id LIMIT %s", (N_ANALYSTS,))]
        naive_inc = make_test_incidents(c, N_INCIDENTS, "E02 naive claim race")
        safe_inc = make_test_incidents(c, N_INCIDENTS, "E02 safe claim race")
    res = {"claim_race": [claim_race("naive", naive_inc, analysts),
                          claim_race("safe", safe_inc, analysts)]}
    with connect(LHR) as c:
        # containment targets: incidents on hosts with no live isolate_host yet
        cont = [r[0] for r in c.execute("""
            SELECT i.incident_id FROM incident i WHERE i.title = 'E02 safe claim race'
               AND NOT EXISTS (SELECT 1 FROM response_action ra WHERE ra.asset_id = i.asset_id
                   AND ra.action_type='isolate_host'
                   AND ra.status IN ('requested','approved','pending_coordination'))
             LIMIT 40""")]
    res["containment_race"] = [containment_race("naive", cont, analysts),
                               containment_race("safe", cont, analysts)]
    pairs = [(naive_inc[i], naive_inc[i + 1]) for i in range(0, 120, 2)]
    res["deadlock"] = [deadlock_test(False, pairs), deadlock_test(True, pairs)]
    res["optimistic_version_check"] = optimistic_test(safe_inc[-1])
    save_result("e02_concurrency", res)
    import json
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
