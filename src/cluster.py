"""Manage the local distributed cluster: 3 PostgreSQL nodes (LHR/KHI/DXB) + Neo4j.

Usage (from adb_assignment4/):
    .venv\\Scripts\\python -m src.cluster init      # initdb x3, configure, neo4j password
    .venv\\Scripts\\python -m src.cluster start     # start everything
    .venv\\Scripts\\python -m src.cluster stop      # stop everything
    .venv\\Scripts\\python -m src.cluster status
    .venv\\Scripts\\python -m src.cluster start-node DXB / stop-node DXB
    .venv\\Scripts\\python -m src.cluster start-neo4j / stop-neo4j
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time

from src.common import (DATA_DIR, JAVA_HOME, NEO4J_BOLT_PORT, NEO4J_HOME, NEO4J_HTTP_PORT,
                        PG_BIN, SITES, TOOLS, Site, load_secrets, pg_env)

NEO4J_PID_FILE = TOOLS / "neo4j.pid"

PG_CONF = """
# ---- AI-SOAR ADB assignment node settings ----
listen_addresses = '127.0.0.1'
port = {port}
max_connections = 200
shared_buffers = 256MB
work_mem = 16MB
maintenance_work_mem = 256MB
wal_level = logical                 # needed for logical replication of shared IOCs
max_wal_senders = 10
max_replication_slots = 10
max_prepared_transactions = 50      # two-phase commit for cross-site containment
max_wal_size = 2GB
checkpoint_timeout = 10min
shared_preload_libraries = 'pg_stat_statements'
track_io_timing = on
deadlock_timeout = 200ms
log_lock_waits = on
logging_collector = on
log_directory = 'log'
log_filename = 'postgresql.log'
log_min_duration_statement = 2000
lc_messages = 'C'
"""


def _run(cmd: list[str], check: bool = True, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, env=kw.pop("env", pg_env()),
                          capture_output=True, text=True, **kw)


def _port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def init_node(site: Site) -> None:
    """initdb a node with scram auth and append our configuration."""
    if (site.data_dir / "PG_VERSION").exists():
        print(f"[skip] {site.code} already initialised")
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    pw = load_secrets()["PG_PASSWORD"]
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".pw") as f:
        f.write(pw)
        pwfile = f.name
    try:
        _run([str(PG_BIN / "initdb.exe"), "-D", str(site.data_dir), "-U", "postgres",
              "--auth=scram-sha-256", f"--pwfile={pwfile}", "-E", "UTF8", "--no-locale"])
    finally:
        os.unlink(pwfile)
    with open(site.data_dir / "postgresql.conf", "a", encoding="utf-8") as conf:
        conf.write(PG_CONF.format(port=site.port))
    print(f"[ok] initialised {site.code} on port {site.port}")


def start_node(site: Site) -> None:
    if _port_open(site.port):
        print(f"[skip] {site.code} already running")
        return
    # Do NOT capture output: on Windows the postmaster inherits pg_ctl's handles, so a pipe
    # would never reach EOF and subprocess.run would block forever.
    with open(site.data_dir.parent / f"{site.code.lower()}_pg_ctl_stdout.log", "a") as out:
        subprocess.run([str(PG_BIN / "pg_ctl.exe"), "start", "-D", str(site.data_dir), "-w",
                        "-t", "60", "-l", str(site.data_dir / "pg_ctl.log")],
                       env=pg_env(), stdout=out, stderr=subprocess.STDOUT,
                       stdin=subprocess.DEVNULL, check=True,
                       creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    print(f"[ok] started {site.code} ({site.port})")


def stop_node(site: Site, mode: str = "fast") -> None:
    if not _port_open(site.port):
        print(f"[skip] {site.code} not running")
        return
    _run([str(PG_BIN / "pg_ctl.exe"), "stop", "-D", str(site.data_dir), "-m", mode, "-w"])
    print(f"[ok] stopped {site.code}")


def create_database(site: Site) -> None:
    out = _run([str(PG_BIN / "psql.exe"), "-h", "127.0.0.1", "-p", str(site.port), "-U",
                "postgres", "-d", "postgres", "-tAc",
                "SELECT 1 FROM pg_database WHERE datname='soc'"])
    if out.stdout.strip() != "1":
        _run([str(PG_BIN / "createdb.exe"), "-h", "127.0.0.1", "-p", str(site.port),
              "-U", "postgres", "soc"])


# ---------------------------------------------------------------------- Neo4j
def _neo4j_env() -> dict[str, str]:
    env = dict(os.environ)
    env["JAVA_HOME"] = str(JAVA_HOME)
    env["NEO4J_HOME"] = str(NEO4J_HOME)
    env["PATH"] = str(JAVA_HOME / "bin") + os.pathsep + env.get("PATH", "")
    return env


def init_neo4j() -> None:
    conf = NEO4J_HOME / "conf" / "neo4j.conf"
    text = conf.read_text(encoding="utf-8")
    marker = "# ---- AI-SOAR ADB assignment ----"
    if marker not in text:
        conf.write_text(text + f"""
{marker}
server.default_listen_address=127.0.0.1
server.bolt.listen_address=:{NEO4J_BOLT_PORT}
server.http.listen_address=:{NEO4J_HTTP_PORT}
server.memory.heap.initial_size=512m
server.memory.heap.max_size=1g
server.memory.pagecache.size=256m
dbms.usage_report.enabled=false
""", encoding="utf-8")
    if not (NEO4J_HOME / "data" / "dbms" / "auth.ini").exists():
        pw = load_secrets()["NEO4J_PASSWORD"]
        res = subprocess.run([str(NEO4J_HOME / "bin" / "neo4j-admin.bat"), "dbms",
                              "set-initial-password", pw], env=_neo4j_env(),
                             capture_output=True, text=True)
        print("[neo4j] set-initial-password:", res.returncode, res.stdout.strip()[-200:],
              res.stderr.strip()[-300:])
    print("[ok] neo4j configured")


def start_neo4j(wait_s: int = 120) -> None:
    if _port_open(NEO4J_BOLT_PORT):
        print("[skip] neo4j already running")
        return
    log = open(TOOLS / "neo4j-console.log", "w", encoding="utf-8")  # noqa: SIM115
    flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    proc = subprocess.Popen([str(NEO4J_HOME / "bin" / "neo4j.bat"), "console"],
                            env=_neo4j_env(), stdout=log, stderr=subprocess.STDOUT,
                            creationflags=flags, cwd=str(NEO4J_HOME))
    NEO4J_PID_FILE.write_text(str(proc.pid))
    deadline = time.time() + wait_s
    while time.time() < deadline:
        if _port_open(NEO4J_BOLT_PORT):
            print(f"[ok] neo4j started (bolt {NEO4J_BOLT_PORT}, http {NEO4J_HTTP_PORT})")
            return
        time.sleep(2)
    raise RuntimeError("neo4j did not open its bolt port; see .tools/neo4j-console.log")


def stop_neo4j() -> None:
    """Kill the java process listening on the bolt port (console mode has no service)."""
    out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True)
    pids = {line.split()[-1] for line in out.stdout.splitlines()
            if f"127.0.0.1:{NEO4J_BOLT_PORT}" in line and "LISTENING" in line}
    if NEO4J_PID_FILE.exists():
        pids.add(NEO4J_PID_FILE.read_text().strip())
    for pid in pids:
        subprocess.run(["taskkill", "/PID", pid, "/T", "/F"], capture_output=True)
    NEO4J_PID_FILE.unlink(missing_ok=True)
    print("[ok] neo4j stopped" if pids else "[skip] neo4j not running")


def status() -> dict[str, bool]:
    st = {s.code: _port_open(s.port) for s in SITES.values()}
    st["NEO4J"] = _port_open(NEO4J_BOLT_PORT)
    for k, v in st.items():
        print(f"{k:6s} {'UP' if v else 'down'}")
    return st


def main(argv: list[str]) -> None:
    cmd = argv[0] if argv else "status"
    if cmd == "init":
        for s in SITES.values():
            init_node(s)
            start_node(s)
            create_database(s)
        init_neo4j()
    elif cmd == "start":
        for s in SITES.values():
            start_node(s)
        start_neo4j()
    elif cmd == "stop":
        stop_neo4j()
        for s in SITES.values():
            stop_node(s)
    elif cmd == "start-node":
        start_node(SITES[argv[1]])
    elif cmd == "stop-node":
        stop_node(SITES[argv[1]], argv[2] if len(argv) > 2 else "fast")
    elif cmd == "start-neo4j":
        start_neo4j()
    elif cmd == "stop-neo4j":
        stop_neo4j()
    else:
        status()


if __name__ == "__main__":
    main(sys.argv[1:])
