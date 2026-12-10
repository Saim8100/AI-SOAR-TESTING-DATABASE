"""E07 - Cross-site escalation (durable request/ack) and two-phase-commit recovery.

Escalation (Karachi -> Lahore / Dubai):
  A1 50 escalations; 10 deliveries "crash" after the receiver committed but before the
     sender recorded the ack. Re-delivery must not create duplicates (idempotent inbox).
  A2 Dubai is down: escalations stay 'pending' (attempts++); after Dubai returns they drain.
Coordinated containment across Lahore + Dubai with PREPARE TRANSACTION (2PC):
  S1 normal commit on both sites
  S2 coordinator crashes after PREPARE, before deciding -> in-doubt txns hold row locks;
     recovery applies presumed-abort (no decision logged) -> ROLLBACK PREPARED on both
  S3 decision 'commit' logged, Lahore committed, crash before Dubai commits; Dubai is
     restarted (prepared txn survives restart); recovery commits Dubai
  S4 Dubai unreachable -> nothing executes; Lahore keeps a 'pending_coordination' action;
     after Dubai returns, the coordinator completes it with 2PC.
"""

from __future__ import annotations

import json
import time
import uuid

import psycopg

from src.cluster import start_node, stop_node
from src.common import SITES, connect, conninfo, save_result

LHR, KHI, DXB = SITES["LHR"], SITES["KHI"], SITES["DXB"]


# ----------------------------------------------------------------- escalation
def create_escalations(to: str, n: int, tag: str) -> list[str]:
    with connect(KHI) as c:
        rows = c.execute(f"""
            INSERT INTO escalation_request (incident_id, from_site, to_site, reason, summary)
            SELECT incident_id, 2, {SITES[to].site_id}, %s,
                   jsonb_build_object('incident_id', incident_id, 'category', category,
                                      'severity', severity, 'risk', risk_score)
              FROM incident WHERE severity = 'critical' ORDER BY incident_id LIMIT %s
            RETURNING request_id::text""", (tag, n)).fetchall()
    return [r[0] for r in rows]


def deliver(crash_on: set[str] | None = None) -> dict:
    """Deliver pending escalations from Karachi. Receiver insert is idempotent."""
    crash_on = crash_on or set()
    stats = {"delivered": 0, "failed": 0, "simulated_crashes": 0}
    with connect(KHI, autocommit=False) as c:
        pending = c.execute("""SELECT request_id::text, incident_id, to_site, summary
            FROM escalation_request WHERE status = 'pending'
            ORDER BY created_at FOR UPDATE SKIP LOCKED""").fetchall()
        for rid, inc, to_site, summary in pending:
            target = next(s for s in SITES.values() if s.site_id == to_site)
            try:
                with psycopg.connect(conninfo(target), autocommit=True, connect_timeout=2) as t:
                    t.execute("INSERT INTO soc.escalation_inbox (request_id, from_site, "
                              "incident_ref, summary) VALUES (%s, 2, %s, %s) "
                              "ON CONFLICT (request_id) DO NOTHING",
                              (rid, inc, json.dumps(summary)))
                if rid in crash_on:
                    stats["simulated_crashes"] += 1
                    continue                       # receiver committed; sender never acks
                c.execute("UPDATE escalation_request SET status='acked', acked_at=now(), "
                          "attempts=attempts+1 WHERE request_id=%s", (rid,))
                stats["delivered"] += 1
            except psycopg.OperationalError as exc:
                c.execute("UPDATE escalation_request SET attempts=attempts+1, last_error=%s "
                          "WHERE request_id=%s", (str(exc).splitlines()[0][:200], rid))
                stats["failed"] += 1
        c.commit()
    return stats


def inbox_count(site, ids: list[str]) -> int:
    with connect(site) as c:
        return c.execute("SELECT count(*) FROM escalation_inbox WHERE request_id = ANY(%s::uuid[])",
                         (ids,)).fetchone()[0]


def escalation_tests() -> dict:
    out = {}
    ids = create_escalations("LHR", 50, "E07-A1")
    first = deliver(crash_on=set(ids[:10]))
    second = deliver()
    with connect(KHI) as c:
        acked = c.execute("SELECT count(*) FROM escalation_request WHERE request_id = ANY(%s::uuid[])"
                          " AND status='acked'", (ids,)).fetchone()[0]
    out["A1_crash_between_commit_and_ack"] = {
        "requests": len(ids), "first_pass": first, "redelivery_pass": second,
        "acked": acked, "inbox_rows_at_receiver": inbox_count(LHR, ids)}

    stop_node(DXB)
    ids = create_escalations("DXB", 20, "E07-A2")
    during = deliver()
    with connect(KHI) as c:
        pend = c.execute("SELECT count(*), max(attempts) FROM escalation_request WHERE "
                         "request_id = ANY(%s::uuid[]) AND status='pending'", (ids,)).fetchone()
    start_node(DXB)
    t0 = time.perf_counter()
    after = deliver()
    out["A2_receiver_partitioned"] = {
        "requests": len(ids), "while_down": during, "pending_while_down": pend[0],
        "max_attempts": pend[1], "after_heal": after,
        "drain_seconds_after_heal": round(time.perf_counter() - t0, 2),
        "inbox_rows_at_receiver": inbox_count(DXB, ids)}
    return out


# ----------------------------------------------------------------- 2PC
def shared_pair() -> tuple[int, int, int, str]:
    """A Lahore incident and a Dubai incident that share an IOC (a cross-site campaign)."""
    with connect(LHR) as c:
        r = c.execute("""SELECT l.incident_id, d.incident_id, s.ioc_id, s.value
              FROM soc.v_incident_ioc l JOIN remote_dxb.v_incident_ioc d USING (ioc_id)
              JOIN soc.ioc_shared s USING (ioc_id)
              JOIN soc.incident li ON li.incident_id = l.incident_id
             WHERE li.status <> 'closed' LIMIT 1""").fetchone()
        if r is None:
            r = c.execute("""SELECT l.incident_id, d.incident_id, s.ioc_id, s.value
                  FROM soc.v_incident_ioc l JOIN remote_dxb.v_incident_ioc d USING (ioc_id)
                  JOIN soc.ioc_shared s USING (ioc_id) LIMIT 1""").fetchone()
    return r


def participant_work(conn, site, incident: int, ioc_value: str, gid: str) -> None:
    """Local part of the coordinated block_ip: action row + incident lock + audit."""
    conn.execute("BEGIN")
    owner = conn.execute("SELECT coalesce(owner_analyst_id, (SELECT min(analyst_id) FROM "
                         "soc.analyst WHERE site_id=%s)) FROM soc.incident WHERE incident_id=%s",
                         (site.site_id, incident)).fetchone()[0]
    approver = conn.execute("SELECT min(analyst_id) FROM soc.analyst WHERE site_id=%s AND "
                            "analyst_id <> %s", (site.site_id, owner)).fetchone()[0]
    conn.execute("""INSERT INTO soc.response_action (action_id, incident_id, site_id, asset_id,
                 action_type, target, idempotency_key, status, requested_by, approved_by,
                 requires_sites, requested_at, executed_at)
           SELECT nextval('soc.action_id_seq'), incident_id, site_id, asset_id, 'block_ip', %s,
                  %s, 'simulated', %s, %s, '{1,3}', now(), now()
             FROM soc.incident WHERE incident_id = %s""",
                 (f"ioc:{ioc_value}", f"{gid}:{site.code}", owner, approver, incident))
    conn.execute("UPDATE soc.incident SET version = version + 1 WHERE incident_id = %s",
                 (incident,))
    conn.execute("SELECT soc.write_audit('coordinator', '2pc_block_ip', 'incident', %s, %s)",
                 (incident, json.dumps({"gid": gid})))
    conn.execute(f"PREPARE TRANSACTION '{gid}'")


def recover() -> dict:
    """Coordinator recovery: resolve every in-doubt 2PC branch from the decision log."""
    actions = []
    with connect(LHR) as log:
        for site in (LHR, DXB):
            with connect(site) as c:
                for (gid,) in c.execute("SELECT gid FROM pg_prepared_xacts WHERE gid LIKE "
                                        "'soar2pc:%' AND database = 'soc'").fetchall():
                    d = log.execute("SELECT decision FROM coordinator_log WHERE gid = %s",
                                    (gid.rsplit(":", 1)[0],)).fetchone()
                    decision = d[0] if d else "abort"       # presumed abort
                    c.execute(f"{'COMMIT' if decision == 'commit' else 'ROLLBACK'} PREPARED '{gid}'")
                    actions.append({"site": site.code, "gid": gid, "applied": decision})
        log.execute("UPDATE coordinator_log SET completed_at = now() WHERE completed_at IS NULL")
    return {"resolved": actions}


def rows_for(gid: str) -> dict:
    out = {}
    for site in (LHR, DXB):
        with connect(site) as c:
            out[site.code] = c.execute("SELECT count(*) FROM response_action WHERE "
                                       "idempotency_key LIKE %s", (gid + ":%",)).fetchone()[0]
    return out


def run_2pc(lhr_inc: int, dxb_inc: int, ioc: str, mode: str) -> dict:
    gid = f"soar2pc:{uuid.uuid4().hex[:12]}"
    out: dict = {"gid": gid}
    cl = psycopg.connect(conninfo(LHR), autocommit=True)
    cd = psycopg.connect(conninfo(DXB), autocommit=True)
    participant_work(cl, LHR, lhr_inc, ioc, f"{gid}:LHR")
    participant_work(cd, DXB, dxb_inc, ioc, f"{gid}:DXB")
    out["prepared"] = True
    if mode == "normal":
        with connect(LHR) as log:
            log.execute("INSERT INTO coordinator_log (gid, participants, decision) VALUES "
                        "(%s, '{1,3}', 'commit')", (gid,))
        cl.execute(f"COMMIT PREPARED '{gid}:LHR'")
        cd.execute(f"COMMIT PREPARED '{gid}:DXB'")
        with connect(LHR) as log:
            log.execute("UPDATE coordinator_log SET completed_at=now() WHERE gid=%s", (gid,))
    elif mode == "crash_before_decision":
        cl.close()
        cd.close()                                        # coordinator dies
        # an analyst tries to touch the locked incident while the txn is in doubt
        with connect(DXB) as c:
            c.execute("SET lock_timeout = '1500ms'")
            try:
                c.execute("UPDATE incident SET risk_score = risk_score WHERE incident_id=%s",
                          (dxb_inc,))
                out["in_doubt_blocks_other_writers"] = False
            except psycopg.errors.LockNotAvailable:
                out["in_doubt_blocks_other_writers"] = True
        with connect(DXB) as c:
            out["prepared_xacts_before_recovery"] = c.execute(
                "SELECT count(*) FROM pg_prepared_xacts WHERE gid LIKE %s", (gid + "%",)).fetchone()[0]
        out["recovery"] = recover()
    elif mode == "crash_after_partial_commit":
        with connect(LHR) as log:
            log.execute("INSERT INTO coordinator_log (gid, participants, decision) VALUES "
                        "(%s, '{1,3}', 'commit')", (gid,))
        cl.execute(f"COMMIT PREPARED '{gid}:LHR'")
        cl.close()
        cd.close()                                        # crash before Dubai commit
        stop_node(DXB)
        start_node(DXB)                                   # prepared state is durable
        with connect(DXB) as c:
            out["prepared_xacts_after_dubai_restart"] = c.execute(
                "SELECT count(*) FROM pg_prepared_xacts WHERE gid LIKE %s", (gid + "%",)).fetchone()[0]
        out["recovery"] = recover()
    for c in (cl, cd):
        if not c.closed:
            c.close()
    out["action_rows_after"] = rows_for(gid)
    return out


def participant_down(lhr_inc: int, dxb_inc: int, ioc: str) -> dict:
    out = {}
    stop_node(DXB)
    with connect(LHR) as c:
        owner = c.execute("SELECT coalesce(owner_analyst_id, 1) FROM incident WHERE incident_id=%s",
                          (lhr_inc,)).fetchone()[0]
        try:
            psycopg.connect(conninfo(DXB), connect_timeout=2).close()
            out["dubai_reachable"] = True
        except psycopg.OperationalError:
            out["dubai_reachable"] = False
        r = c.execute("SELECT * FROM request_containment(%s, 'block_ip', %s, %s, %s, '{3}')",
                      (lhr_inc, f"ioc:{ioc}", f"E07-S4-{uuid.uuid4().hex[:8]}", owner)).fetchone()
        out["lahore_action"] = {"action_id": r[0], "status": r[2]}
    start_node(DXB)
    # coordinator retry loop finds the pending action and completes it with 2PC
    gid = f"soar2pc:{uuid.uuid4().hex[:12]}"
    cl = psycopg.connect(conninfo(LHR), autocommit=True)
    cd = psycopg.connect(conninfo(DXB), autocommit=True)
    cl.execute("BEGIN")
    cl.execute("UPDATE soc.response_action SET status='simulated', executed_at=now(), "
               "approved_by=(SELECT min(analyst_id) FROM soc.analyst WHERE site_id=1 AND "
               "analyst_id <> requested_by) WHERE action_id=%s", (r[0],))
    cl.execute(f"PREPARE TRANSACTION '{gid}:LHR'")
    participant_work(cd, DXB, dxb_inc, ioc, f"{gid}:DXB")
    with connect(LHR) as log:
        log.execute("INSERT INTO coordinator_log (gid, participants, decision) VALUES "
                    "(%s, '{1,3}', 'commit')", (gid,))
    cl.execute(f"COMMIT PREPARED '{gid}:LHR'")
    cd.execute(f"COMMIT PREPARED '{gid}:DXB'")
    cl.close()
    cd.close()
    with connect(LHR) as c:
        out["lahore_action_after_heal"] = c.execute(
            "SELECT status FROM response_action WHERE action_id=%s", (r[0],)).fetchone()[0]
    out["dubai_rows_after_heal"] = rows_for(gid)["DXB"]
    return out


def main() -> None:
    res = {"escalation": escalation_tests()}
    lhr_inc, dxb_inc, _ioc_id, ioc = shared_pair()
    res["two_phase_commit"] = {
        "pair": {"lahore_incident": lhr_inc, "dubai_incident": dxb_inc, "shared_ioc": ioc},
        "S1_normal": run_2pc(lhr_inc, dxb_inc, ioc, "normal"),
        "S2_crash_before_decision": run_2pc(lhr_inc, dxb_inc, ioc, "crash_before_decision"),
        "S3_crash_after_partial_commit": run_2pc(lhr_inc, dxb_inc, ioc, "crash_after_partial_commit"),
        "S4_participant_unreachable": participant_down(lhr_inc, dxb_inc, ioc),
    }
    save_result("e07_cross_site", res)
    print(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    main()
