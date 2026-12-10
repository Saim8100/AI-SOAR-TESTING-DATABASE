"""E04 - Backup and restore.

1. Logical: pg_dump -Fc of the Lahore 'soc' database, pg_restore -j4 into soc_restore,
   verify row counts and the audit hash chain, then prove tamper-evidence on the copy.
2. Physical: pg_basebackup (compressed tar, WAL included) of the Karachi node.
"""

from __future__ import annotations

import shutil
import subprocess
import time

from src.common import PG_BIN, SITES, TOOLS, connect, pg_env, save_result

BACKUPS = TOOLS / "backups"
TABLES = ["alert", "incident", "response_action", "audit_log", "evidence", "threat_indicator"]


def run(cmd: list[str]) -> float:
    t0 = time.perf_counter()
    res = subprocess.run(cmd, env=pg_env(), capture_output=True, text=True,
                         stdin=subprocess.DEVNULL)
    if res.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed: {res.stderr[-2000:]}")
    return round(time.perf_counter() - t0, 2)


def counts(dbname: str) -> dict:
    with connect(SITES["LHR"], dbname=dbname) as c:
        return {t: c.execute(f"SELECT count(*) FROM soc.{t}").fetchone()[0] for t in TABLES}


def main() -> None:
    lhr, khi = SITES["LHR"], SITES["KHI"]
    if BACKUPS.exists():
        shutil.rmtree(BACKUPS)
    BACKUPS.mkdir(parents=True)
    dump = BACKUPS / "lhr_soc.dump"
    base = ["-h", "127.0.0.1", "-U", "postgres"]

    dump_s = run([str(PG_BIN / "pg_dump.exe"), *base, "-p", str(lhr.port), "-Fc", "-Z", "6",
                  "-f", str(dump), "soc"])
    with connect(lhr, dbname="postgres") as c:
        c.execute("DROP DATABASE IF EXISTS soc_restore")
        c.execute("CREATE DATABASE soc_restore")
        db_size = c.execute("SELECT pg_database_size('soc')").fetchone()[0]
    # --no-subscriptions/--no-publications: a restored copy must not join replication
    restore_s = run([str(PG_BIN / "pg_restore.exe"), *base, "-p", str(lhr.port), "-d",
                     "soc_restore", "-j", "4", "--no-publications", "--no-subscriptions",
                     str(dump)])
    src_counts, dst_counts = counts("soc"), counts("soc_restore")
    with connect(lhr, dbname="soc_restore") as c:
        c.execute("SET search_path = soc, public")
        chain_ok = c.execute("SELECT verify_audit_chain()").fetchone()[0]
        # tamper with one audit row (an attacker with table access) and re-verify
        victim = c.execute("SELECT audit_id FROM audit_log ORDER BY audit_id "
                           "OFFSET 5000 LIMIT 1").fetchone()[0]
        c.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_no_update")
        c.execute("UPDATE audit_log SET actor = 'analyst:999' WHERE audit_id = %s", (victim,))
        c.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_no_update")
        detected = c.execute("SELECT verify_audit_chain()").fetchone()[0]
        try:
            c.execute("DELETE FROM audit_log WHERE audit_id = %s", (victim,))
            delete_blocked = False
        except Exception as exc:  # noqa: BLE001
            delete_blocked = str(exc).splitlines()[0]
    with connect(lhr, dbname="postgres") as c:
        c.execute("DROP DATABASE soc_restore")

    base_dir = BACKUPS / "khi_basebackup"
    base_s = run([str(PG_BIN / "pg_basebackup.exe"), *base, "-p", str(khi.port), "-D",
                  str(base_dir), "-Ft", "-z", "-X", "fetch", "--checkpoint=fast"])
    base_bytes = sum(f.stat().st_size for f in base_dir.iterdir())
    with connect(khi, dbname="postgres") as c:
        khi_size = c.execute("SELECT sum(pg_database_size(datname)) FROM pg_database").fetchone()[0]

    res = {
        "logical": {"database_bytes": db_size, "dump_bytes": dump.stat().st_size,
                    "compression_ratio": round(db_size / dump.stat().st_size, 1),
                    "pg_dump_seconds": dump_s, "pg_restore_seconds_j4": restore_s,
                    "row_counts_source": src_counts, "row_counts_restored": dst_counts,
                    "counts_match": src_counts == dst_counts,
                    "audit_chain_intact_after_restore": chain_ok is None,
                    "tampered_audit_id": victim, "tamper_detected_at": detected,
                    "delete_on_audit_log": delete_blocked or "NOT BLOCKED"},
        "physical": {"cluster_bytes": khi_size, "basebackup_bytes": base_bytes,
                     "pg_basebackup_seconds": base_s},
    }
    save_result("e04_backup_restore", res)
    import json
    print(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    main()
