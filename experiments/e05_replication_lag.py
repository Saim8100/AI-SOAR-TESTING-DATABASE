"""E05 - Logical replication lag (Lahore publishes sanitized IOCs to Karachi and Dubai).

A. Trickle: 200 single-IOC commits at ~20/s; subscribers poll every 2 ms; per-IOC lag.
B. Burst: 20,000 IOCs in one transaction; time until each subscriber has all of them,
   with pg_stat_replication / slot lag sampled on the publisher.
C. Sanitization check: restricted IOCs and private columns never reach subscribers.
All test IOCs are deleted afterwards (the DELETE also replicates).
"""

from __future__ import annotations

import threading
import time

from src.common import SITES, connect, percentile, save_result

LHR, KHI, DXB = SITES["LHR"], SITES["KHI"], SITES["DXB"]
TEST_BASE = 9_000_000_000           # test ioc ids live far outside generated ranges


def insert_ioc(c, ioc_id: int, shared: bool = True) -> None:
    c.execute("INSERT INTO threat_indicator (ioc_id, ioc_type, value, confidence, sharing_level,"
              " source_feed, source_context, first_seen, last_seen) VALUES "
              "(%s, 'domain', %s, 80, %s, 'e05-test', %s, now(), now())",
              (ioc_id, f"e05-{ioc_id}.test", "shared" if shared else "restricted",
               "PRIVATE: client name redacted" if not shared else None))


def trickle(n: int = 200, rate: float = 20.0) -> dict:
    commit_t: dict[int, float] = {}
    seen: dict[str, dict[int, float]] = {"KHI": {}, "DXB": {}}
    done = threading.Event()

    def poller(code: str) -> None:
        with connect(SITES[code]) as c:
            while not done.is_set() or len(seen[code]) < n:
                rows = c.execute("SELECT ioc_id FROM ioc_shared WHERE ioc_id >= %s",
                                 (TEST_BASE,)).fetchall()
                now = time.perf_counter()
                for (i,) in rows:
                    seen[code].setdefault(i, now)
                if done.is_set() and len(seen[code]) >= n:
                    break
                time.sleep(0.002)

    threads = [threading.Thread(target=poller, args=(c,)) for c in ("KHI", "DXB")]
    for t in threads:
        t.start()
    with connect(LHR) as c:
        for k in range(n):
            ioc_id = TEST_BASE + k
            insert_ioc(c, ioc_id)                  # autocommit: one commit per IOC
            commit_t[ioc_id] = time.perf_counter()
            time.sleep(1 / rate)
    done.set()
    for t in threads:
        t.join(timeout=120)
    out = {}
    for code in ("KHI", "DXB"):
        lags = [(seen[code][i] - commit_t[i]) * 1000 for i in commit_t if i in seen[code]]
        out[code] = {"received": len(lags), "p50_ms": round(percentile(lags, 50), 1),
                     "p95_ms": round(percentile(lags, 95), 1),
                     "p99_ms": round(percentile(lags, 99), 1), "max_ms": round(max(lags), 1)}
    return out


def burst(n: int = 20_000) -> dict:
    base = TEST_BASE + 100_000
    samples = []
    stop = threading.Event()

    def sampler() -> None:
        with connect(LHR) as c:
            while not stop.is_set():
                r = c.execute("""SELECT application_name,
                       pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) AS bytes_behind,
                       extract(epoch FROM replay_lag) * 1000 AS replay_lag_ms
                  FROM pg_stat_replication""").fetchall()
                samples.append([(a, int(b or 0), float(m or 0)) for a, b, m in r])
                time.sleep(0.1)

    st = threading.Thread(target=sampler)
    st.start()
    with connect(LHR, autocommit=False) as c:
        with c.cursor() as cur:
            cur.execute("""INSERT INTO threat_indicator (ioc_id, ioc_type, value, confidence,
                     sharing_level, source_feed, first_seen, last_seen)
                SELECT %s + g, 'sha256', md5(g::text) || md5((g * 7)::text), 70, 'shared',
                       'e05-test', now(), now() FROM generate_series(1, %s) g""", (base, n))
        t_commit_start = time.perf_counter()
        c.commit()
        t_commit = time.perf_counter()
    arrival = {}
    for code in ("KHI", "DXB"):
        with connect(SITES[code]) as c:
            while True:
                got = c.execute("SELECT count(*) FROM ioc_shared WHERE ioc_id > %s", (base,)
                                ).fetchone()[0]
                if got >= n:
                    arrival[code] = round((time.perf_counter() - t_commit) * 1000, 1)
                    break
                if time.perf_counter() - t_commit > 300:
                    arrival[code] = None
                    break
                time.sleep(0.01)
    stop.set()
    st.join()
    peak = max((b for s in samples for (_a, b, _m) in s), default=0)
    peak_lag = max((m for s in samples for (_a, _b, m) in s), default=0)
    return {"iocs": n, "publisher_commit_ms": round((t_commit - t_commit_start) * 1000, 1),
            "all_rows_visible_after_ms": arrival, "peak_bytes_behind": peak,
            "peak_reported_replay_lag_ms": round(peak_lag, 1)}


def sanitization_check() -> dict:
    with connect(LHR) as c:
        insert_ioc(c, TEST_BASE + 99_999, shared=False)
    time.sleep(2)
    out = {}
    for code in ("KHI", "DXB"):
        with connect(SITES[code]) as c:
            leaked = c.execute("SELECT count(*) FROM ioc_shared WHERE ioc_id = %s",
                               (TEST_BASE + 99_999,)).fetchone()[0]
            cols = [r[0] for r in c.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema='soc' "
                "AND table_name='ioc_shared' ORDER BY ordinal_position")]
            ti = c.execute("SELECT count(*) FROM threat_indicator").fetchone()[0]
            shared_total = c.execute("SELECT count(*) FROM ioc_shared WHERE ioc_id < %s",
                                     (TEST_BASE,)).fetchone()[0]
        out[code] = {"restricted_ioc_leaked": bool(leaked), "replicated_columns": cols,
                     "threat_indicator_rows_on_node": ti, "shared_iocs_on_node": shared_total}
    with connect(LHR) as c:
        out["LHR_threat_indicator_total"] = c.execute(
            "SELECT count(*) FROM threat_indicator WHERE ioc_id < %s", (TEST_BASE,)).fetchone()[0]
        out["LHR_shared_total"] = c.execute(
            "SELECT count(*) FROM ioc_shared WHERE ioc_id < %s", (TEST_BASE,)).fetchone()[0]
    return out


def cleanup() -> None:
    with connect(LHR) as c:
        c.execute("DELETE FROM ioc_shared WHERE ioc_id >= %s", (TEST_BASE,))
        c.execute("DELETE FROM threat_indicator WHERE ioc_id >= %s", (TEST_BASE,))


def main() -> None:
    cleanup()
    res = {"trickle_20_per_s": trickle(), "burst_single_txn": burst(),
           "sanitization": sanitization_check()}
    cleanup()
    time.sleep(3)
    with connect(KHI) as c:
        res["cleanup_replicated_to_KHI"] = c.execute(
            "SELECT count(*) = 0 FROM ioc_shared WHERE ioc_id >= %s", (TEST_BASE,)).fetchone()[0]
    save_result("e05_replication_lag", res)
    import json
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
