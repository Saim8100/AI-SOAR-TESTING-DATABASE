"""Build a unified 'flow pool' from the three public IDS datasets in ../data.

- archive/      CICIDS2017 MachineLearningCVE CSVs (8 days)
- archive (1)/  CSE-CIC-IDS2018 CICFlowMeter parquet files (10 days)
- archive (2)/  UNSW-NB15 training + testing parquet

Each real flow record becomes the network evidence inside one synthetic SOC alert. The
dataset label gives ground truth (attack vs benign) and the alert category.
Run:  .venv\\Scripts\\python -m src.datasets      (cached to .tools/cache/flow_pool.parquet)
"""

from __future__ import annotations

import glob
import time

import numpy as np
import pandas as pd

from src.common import DATASETS, SEED, TOOLS

CIC17_DIR = DATASETS / "archive" / "MachineLearningCSV" / "MachineLearningCSV" / "MachineLearningCVE"
CIC18_DIR = DATASETS / "archive (1)"
UNSW_DIR = DATASETS / "archive (2)"
CACHE = TOOLS / "cache" / "flow_pool.parquet"

ATTACK_CAP_PER_LABEL = 12_000   # per file, per label (stratified, keeps rare attacks)
BENIGN_CAP_PER_FILE = 8_000

# category -> (MITRE ATT&CK technique, base severity)
CATEGORY_META: dict[str, tuple[str, str]] = {
    "denial_of_service": ("T1498", "high"),
    "reconnaissance": ("T1046", "medium"),
    "brute_force": ("T1110", "high"),
    "web_attack": ("T1190", "high"),
    "botnet_c2": ("T1071", "critical"),
    "infiltration": ("T1078", "critical"),
    "exploit": ("T1203", "high"),
    "malware": ("T1105", "critical"),
    "ransomware": ("T1486", "critical"),
}

SERVICE_PORT = {"http": 80, "dns": 53, "ftp": 21, "ftp-data": 20, "smtp": 25, "ssh": 22,
                "pop3": 110, "snmp": 161, "ssl": 443, "irc": 6667, "radius": 1812, "dhcp": 67}


def normalize_label(label: str) -> tuple[str, bool]:
    """Map heterogeneous dataset labels to (category, is_attack)."""
    lab = str(label).strip().lower()
    if lab in ("benign", "normal", ""):
        return "benign", False
    if "web" in lab or "xss" in lab or "sql" in lab:
        return "web_attack", True
    if "patator" in lab or "brute" in lab:
        return "brute_force", True
    if "dos" in lab or "hoic" in lab or "loic" in lab:
        return "denial_of_service", True
    if "portscan" in lab or "recon" in lab or "fuzzers" in lab or "analysis" in lab:
        return "reconnaissance", True
    if lab.startswith("bot"):
        return "botnet_c2", True
    if "infil" in lab:
        return "infiltration", True
    if lab in ("backdoor", "backdoors", "worms", "shellcode"):
        return "malware", True
    if lab in ("exploits", "generic", "heartbleed"):
        return "exploit", True
    return "exploit", True


def _stratified(df: pd.DataFrame, rng: np.random.Generator) -> pd.DataFrame:
    parts = []
    for label, grp in df.groupby("orig_label", observed=True):
        cap = BENIGN_CAP_PER_FILE if normalize_label(label)[0] == "benign" else ATTACK_CAP_PER_LABEL
        if len(grp) > cap:
            grp = grp.sample(n=cap, random_state=int(rng.integers(1 << 31)))
        parts.append(grp)
    return pd.concat(parts, ignore_index=True)


def _load_cic17(rng: np.random.Generator) -> pd.DataFrame:
    want = {"Destination Port": "dst_port", "Flow Duration": "duration_us",
            "Total Fwd Packets": "fwd_pkts", "Total Backward Packets": "bwd_pkts",
            "Total Length of Fwd Packets": "fwd_bytes",
            "Total Length of Bwd Packets": "bwd_bytes", "Flow Bytes/s": "bytes_per_s",
            "Label": "orig_label"}
    frames = []
    for path in sorted(glob.glob(str(CIC17_DIR / "*.csv"))):
        df = pd.read_csv(path, usecols=lambda c: c.strip() in want, encoding="latin-1",
                         low_memory=False)
        df.columns = [want[c.strip()] for c in df.columns]
        df["protocol"] = np.where(df["dst_port"].isin([53, 123, 137, 161]), "udp", "tcp")
        df["dataset"] = "CICIDS2017"
        df["source_file"] = path.rsplit("\\", 1)[-1]
        frames.append(_stratified(df, rng))
    return pd.concat(frames, ignore_index=True)


def _load_cic18(rng: np.random.Generator) -> pd.DataFrame:
    want = {"Protocol": "protocol_num", "Flow Duration": "duration_us",
            "Total Fwd Packets": "fwd_pkts", "Total Backward Packets": "bwd_pkts",
            "Fwd Packets Length Total": "fwd_bytes", "Bwd Packets Length Total": "bwd_bytes",
            "Flow Bytes/s": "bytes_per_s", "Label": "orig_label"}
    frames = []
    for path in sorted(glob.glob(str(CIC18_DIR / "*.parquet"))):
        df = pd.read_parquet(path, columns=list(want)).rename(columns=want)
        df["protocol"] = df["protocol_num"].map({6: "tcp", 17: "udp", 0: "hopopt"}).fillna("other")
        df = df.drop(columns=["protocol_num"])
        df["dst_port"] = -1  # not present in this export; filled per category later
        df["dataset"] = "CSE-CIC-IDS2018"
        df["source_file"] = path.rsplit("\\", 1)[-1]
        frames.append(_stratified(df, rng))
    return pd.concat(frames, ignore_index=True)


def _load_unsw(rng: np.random.Generator) -> pd.DataFrame:
    frames = []
    for name in ("UNSW_NB15_training-set.parquet", "UNSW_NB15_testing-set.parquet"):
        df = pd.read_parquet(UNSW_DIR / name, columns=["dur", "proto", "service", "spkts",
                                                         "dpkts", "sbytes", "dbytes", "rate",
                                                         "attack_cat"])
        out = pd.DataFrame({
            "duration_us": (df["dur"].astype(float) * 1e6),
            "fwd_pkts": df["spkts"], "bwd_pkts": df["dpkts"],
            "fwd_bytes": df["sbytes"], "bwd_bytes": df["dbytes"],
            "bytes_per_s": df["rate"].astype(float),
            "orig_label": df["attack_cat"].astype(str),
            "protocol": df["proto"].astype(str),
            "dst_port": df["service"].astype(str).map(SERVICE_PORT).fillna(-1).astype(int),
        })
        out["dataset"] = "UNSW-NB15"
        out["source_file"] = name
        frames.append(_stratified(out, rng))
    return pd.concat(frames, ignore_index=True)


def build_flow_pool(force: bool = False) -> pd.DataFrame:
    """Load (or build and cache) the unified flow pool."""
    if CACHE.exists() and not force:
        return pd.read_parquet(CACHE)
    rng = np.random.default_rng(SEED)
    t0 = time.time()
    pool = pd.concat([_load_cic17(rng), _load_cic18(rng), _load_unsw(rng)], ignore_index=True)
    pool["orig_label"] = pool["orig_label"].astype(str).str.replace("�", "-").str.strip()
    norm = pool["orig_label"].map(normalize_label)
    pool["category"] = norm.map(lambda t: t[0])
    pool["is_attack"] = norm.map(lambda t: t[1])
    for col in ("fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "dst_port"):
        pool[col] = pd.to_numeric(pool[col], errors="coerce").fillna(0).clip(lower=-1).astype("int64")
    for col in ("duration_us", "bytes_per_s"):
        pool[col] = pd.to_numeric(pool[col], errors="coerce").replace([np.inf, -np.inf], 0).fillna(0)
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    pool.to_parquet(CACHE, index=False)
    print(f"flow pool: {len(pool):,} rows in {time.time() - t0:.1f}s -> {CACHE}")
    return pool


if __name__ == "__main__":
    p = build_flow_pool(force=True)
    print(p.groupby(["dataset", "category"]).size().to_string())
