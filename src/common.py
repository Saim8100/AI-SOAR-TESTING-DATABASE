"""Shared configuration: node topology, paths, credentials and connection helpers."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parent.parent          # adb_assignment4/
REPO = ROOT.parent                                      # ai_soar/
TOOLS = ROOT / ".tools"
PG_BIN = TOOLS / "pgsql" / "bin"
NEO4J_HOME = TOOLS / "neo4j"
JAVA_HOME = TOOLS / "jdk"
DATA_DIR = TOOLS / "data"
SQL_DIR = ROOT / "sql"
RESULTS = ROOT / "results"
DATASETS = REPO / "data"
SECRETS_FILE = TOOLS / "secrets.env"

DB_NAME = "soc"
SEED = 470_04  # fixed "group-number" seed (CSC 470, assignment 4)


@dataclass(frozen=True)
class Site:
    """One SOC site = one logical PostgreSQL node."""

    site_id: int
    code: str
    name: str
    port: int
    region: str
    timezone: str
    residency_restricted: bool

    @property
    def data_dir(self) -> Path:
        return DATA_DIR / self.code.lower()

    @property
    def id_base(self) -> int:
        """Globally unique id ranges per site: LHR 1e9.., KHI 2e9.., DXB 3e9.."""
        return self.site_id * 1_000_000_000


SITES: dict[str, Site] = {
    "LHR": Site(1, "LHR", "Lahore Head SOC", 5441, "Punjab, PK", "Asia/Karachi", False),
    "KHI": Site(2, "KHI", "Karachi Southern SOC", 5442, "Sindh, PK", "Asia/Karachi", False),
    "DXB": Site(3, "DXB", "Dubai Gulf SOC", 5443, "Dubai, AE", "Asia/Dubai", True),
}
SITE_BY_ID = {s.site_id: s for s in SITES.values()}
NEO4J_BOLT_PORT = 7697
NEO4J_HTTP_PORT = 7484


def load_secrets() -> dict[str, str]:
    """Read (or create on first use) random local passwords. Never committed."""
    if not SECRETS_FILE.exists():
        TOOLS.mkdir(parents=True, exist_ok=True)
        values = {
            "PG_PASSWORD": secrets.token_urlsafe(18),
            "REPLICATOR_PASSWORD": secrets.token_urlsafe(18),
            "FDW_PASSWORD": secrets.token_urlsafe(18),
            "NEO4J_PASSWORD": secrets.token_urlsafe(18),
        }
        SECRETS_FILE.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    out: dict[str, str] = {}
    for line in SECRETS_FILE.read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def conninfo(site: Site, dbname: str = DB_NAME, user: str = "postgres",
             password: str | None = None) -> str:
    """libpq connection string for a site node (always 127.0.0.1)."""
    pw = password if password is not None else load_secrets()["PG_PASSWORD"]
    return f"host=127.0.0.1 port={site.port} dbname={dbname} user={user} password={pw}"


def connect(site: Site | str, dbname: str = DB_NAME, autocommit: bool = True,
            **kwargs) -> psycopg.Connection:
    """Open a psycopg connection to a site node with search_path=soc."""
    s = SITES[site] if isinstance(site, str) else site
    conn = psycopg.connect(conninfo(s, dbname), autocommit=autocommit,
                           options="-c search_path=soc,public", **kwargs)
    return conn


def pg_env() -> dict[str, str]:
    """Environment for running PostgreSQL command-line tools."""
    env = dict(os.environ)
    env["PGPASSWORD"] = load_secrets()["PG_PASSWORD"]
    env["PATH"] = str(PG_BIN) + os.pathsep + env.get("PATH", "")
    return env


def save_result(name: str, data: object) -> Path:
    """Write an experiment result as pretty JSON into results/."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{name}.json"
    path.write_text(json.dumps(data, indent=2, default=str))
    return path


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile (p in 0..100)."""
    if not values:
        return float("nan")
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, round(p / 100 * len(ordered) + 0.5) - 1))
    return ordered[k]
