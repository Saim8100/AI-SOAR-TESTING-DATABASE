"""Deterministic synthetic SOC data generator (seeded), driven by real IDS flow records.

Targets (proposal section 2), all counted once on their owning node:
  alerts 300,000 | incidents 40,000 | response actions 25,000 | assets 5,000
  IOCs 60,000 | audit 150,000 | tenants 40 | analysts 60 | evidence+AI validation 10,000
  outbox 10,000 | sites 3                                    total = 600,103
Skew: top 1% of hosts (50) produce ~40% of alerts.
Input stream: >= 5% late / duplicate / out-of-order deliveries; dedup happens at ingestion.

NOTE: regional differences (FP rate, response speed) are generator *parameters* chosen to
make the reports interesting; they are not findings about real SOCs.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import numpy as np
import pandas as pd

from src.common import SEED, SITES, SITE_BY_ID
from src.datasets import CATEGORY_META, build_flow_pool

N_TENANTS, N_ANALYSTS, N_ASSETS = 40, 60, 5_000
N_ALERTS, N_INCIDENTS, N_ACTIONS = 300_000, 40_000, 25_000
N_IOCS, N_AUDIT, N_EVIDENCE, N_AI, N_OUTBOX = 60_000, 150_000, 6_000, 4_000, 10_000
HOT_HOST_SHARE, HOT_HOST_FRACTION = 0.40, 0.01
DUPLICATE_RATE, LATE_RATE, OOO_RATE = 0.03, 0.025, 0.02   # of unique alerts

START = datetime(2026, 9, 1, tzinfo=UTC)
END = datetime(2026, 12, 1, tzinfo=UTC)

TENANTS_PER_SITE = {"LHR": 18, "KHI": 14, "DXB": 8}
ANALYSTS_PER_SITE = {"LHR": 25, "KHI": 20, "DXB": 15}
# generator parameters per site: false-positive share, median minutes to acknowledge
SITE_PROFILE = {"LHR": (0.26, 11.0), "KHI": (0.31, 16.0), "DXB": (0.37, 22.0)}
SECTORS = [("banking", 15), ("telecom", 30), ("healthcare", 15), ("energy", 20),
           ("government", 30), ("retail", 60), ("education", 60), ("logistics", 45)]
SEV_ORDER = ["info", "low", "medium", "high", "critical"]
SOURCE_BY_CAT = {"denial_of_service": "firewall", "reconnaissance": "suricata",
                 "brute_force": "wazuh", "web_attack": "suricata", "botnet_c2": "suricata",
                 "infiltration": "wazuh", "exploit": "suricata", "malware": "wazuh",
                 "ransomware": "wazuh"}
FP_LOOKALIKE = ["reconnaissance", "brute_force", "web_attack", "denial_of_service"]
DEFAULT_PORT = {"denial_of_service": 80, "reconnaissance": 0, "brute_force": 22,
                "web_attack": 443, "botnet_c2": 8080, "infiltration": 445, "exploit": 445,
                "malware": 443, "benign": 443}


@dataclass
class SiteData:
    """All rows owned by one site node, ready for COPY."""

    assets: list[tuple] = field(default_factory=list)
    incidents: list[tuple] = field(default_factory=list)
    incident_ioc: list[tuple] = field(default_factory=list)
    alert_stream: list[tuple] = field(default_factory=list)   # includes duplicates
    actions: list[tuple] = field(default_factory=list)
    evidence: list[tuple] = field(default_factory=list)
    evidence_payload: list[tuple] = field(default_factory=list)
    ai_validation: list[tuple] = field(default_factory=list)
    ai_expected: dict[int, str] = field(default_factory=dict)
    audit: list[tuple] = field(default_factory=list)
    outbox: list[tuple] = field(default_factory=list)


@dataclass
class Dataset:
    sites: list[tuple]
    tenants: list[tuple]
    analysts: list[tuple]
    iocs: list[tuple]
    per_site: dict[str, SiteData]
    stats: dict


def _ts(rng: np.random.Generator, n: int) -> np.ndarray:
    """Event times over the window with a diurnal (working-hours heavier) pattern."""
    span = (END - START).total_seconds() - 6 * 3600
    base = rng.uniform(0, span, n)
    hour_shift = rng.normal(0, 3600 * 3, n) * (rng.random(n) < 0.5)
    return np.clip(base + hour_shift, 0, span)


def _sha(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def generate() -> Dataset:  # noqa: C901 - one linear recipe, easier to audit in one place
    rng = np.random.default_rng(SEED)
    pool = build_flow_pool()
    pool_by_cat = {c: list(g.itertuples(index=False)) for c, g in pool.groupby("category")}
    attack_cats = [c for c in pool_by_cat if c != "benign"]
    # sqrt-tempered category mix so rare attacks still appear
    cat_w = np.sqrt(np.array([len(pool_by_cat[c]) for c in attack_cats], dtype=float))
    cat_w /= cat_w.sum()

    # ---------------- reference data -------------------------------------------------
    sites = [(s.site_id, s.code, s.name, s.region, s.timezone, s.residency_restricted)
             for s in SITES.values()]
    tenants, tenant_site = [], {}
    tid = 1
    for code, n in TENANTS_PER_SITE.items():
        for _ in range(n):
            sector, sla = SECTORS[(tid * 7) % len(SECTORS)]
            tenants.append((tid, SITES[code].site_id, f"Client-{tid:02d} {sector.title()}",
                            sector, sla))
            tenant_site[tid] = code
            tid += 1
    analysts, analysts_by_site = [], defaultdict(list)
    aid = 1
    for code, n in ANALYSTS_PER_SITE.items():
        for k in range(n):
            tier = 1 if k < n * 0.5 else (2 if k < n * 0.85 else 3)
            analysts.append((aid, SITES[code].site_id, f"Analyst {code}-{k + 1:02d}", tier, True))
            analysts_by_site[code].append(aid)
            aid += 1

    # ---------------- assets + host skew --------------------------------------------
    per_site: dict[str, SiteData] = {c: SiteData() for c in SITES}
    tenant_sizes = rng.dirichlet(np.full(N_TENANTS, 2.0)) * (N_ASSETS - 20 * N_TENANTS)
    counts = (tenant_sizes.astype(int) + 20)
    counts[-1] += N_ASSETS - counts.sum()
    roles = [("ws", 1, 0.62), ("srv", 4, 0.18), ("web", 3, 0.1), ("db", 5, 0.06), ("dc", 5, 0.04)]
    asset_rows = []  # (asset_id, tenant, site_code, hostname, crit)
    site_counter = defaultdict(int)
    for t_idx, n in enumerate(counts, start=1):
        code = tenant_site[t_idx]
        for k in range(int(n)):
            r = roles[rng.choice(len(roles), p=[x[2] for x in roles])]
            site_counter[code] += 1
            asset_id = SITES[code].id_base + site_counter[code]
            crit = r[1] if r[0] != "ws" else int(rng.integers(1, 3))
            host = f"c{t_idx:02d}-{r[0]}-{k + 1:04d}"
            ip = f"10.{t_idx}.{(k // 250) % 256}.{k % 250 + 1}"
            os_family = "windows" if r[0] in ("ws", "dc") or rng.random() < 0.3 else "linux"
            per_site[code].assets.append((asset_id, t_idx, SITES[code].site_id, host, ip,
                                          os_family, crit))
            asset_rows.append((asset_id, t_idx, code, host, crit))
    n_hot = int(N_ASSETS * HOT_HOST_FRACTION)
    order = rng.permutation(N_ASSETS)
    weights = np.empty(N_ASSETS)
    weights[order[:n_hot]] = HOT_HOST_SHARE / n_hot
    weights[order[n_hot:]] = (1 - HOT_HOST_SHARE) / (N_ASSETS - n_hot)
    hot_assets = {asset_rows[i][0] for i in order[:n_hot]}

    # ---------------- IOCs (Lahore master) ------------------------------------------
    iocs, shared_ids = [], []
    tlds = ["com", "net", "org", "info", "xyz", "top", "ru", "cn", "io"]
    seen = set()
    ioc_id = 0
    while len(iocs) < N_IOCS:
        kind = rng.choice(["ipv4", "domain", "sha256", "url"], p=[0.45, 0.25, 0.2, 0.1])
        if kind == "ipv4":
            val = f"{rng.integers(11, 223)}.{rng.integers(0, 256)}.{rng.integers(0, 256)}.{rng.integers(1, 255)}"
        elif kind == "domain":
            val = f"{''.join(rng.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), 10))}.{rng.choice(tlds)}"
        elif kind == "sha256":
            val = rng.bytes(32).hex()
        else:
            val = f"http://{''.join(rng.choice(list('abcdefghijklmnopqrstuvwxyz'), 8))}.{rng.choice(tlds)}/{rng.integers(1000, 99999)}/payload"
        if (kind, val) in seen:
            continue
        seen.add((kind, val))
        ioc_id += 1
        shared = rng.random() < 0.75
        first = START - timedelta(days=int(rng.integers(0, 365)))
        iocs.append((SITES["LHR"].id_base + ioc_id, kind, val, int(rng.integers(30, 101)),
                     "shared" if shared else "restricted",
                     str(rng.choice(["misp-community", "otx", "internal-hunt", "vendor-feed"])),
                     None if shared else f"internal note: observed at client {rng.integers(1, 41)}",
                     first, first + timedelta(days=int(rng.integers(0, 400)))))
        if shared:
            shared_ids.append(SITES["LHR"].id_base + ioc_id)
    shared_ids_arr = np.array(shared_ids)
    ioc_pop = 1.0 / np.arange(1, len(shared_ids_arr) + 1) ** 0.9   # Zipf: some IOCs recur
    ioc_pop /= ioc_pop.sum()

    # ---------------- incidents + alerts -------------------------------------------
    inc_asset_idx = rng.choice(N_ASSETS, size=N_INCIDENTS, p=weights)
    inc_alerts = np.minimum(1 + rng.geometric(0.22, N_INCIDENTS), 60)
    scale = (N_ALERTS * 0.72) / inc_alerts.sum()                     # ~72% correlated
    inc_alerts = np.maximum(1, np.round(inc_alerts * scale)).astype(int)
    n_uncorrelated = N_ALERTS - int(inc_alerts.sum())
    inc_times = _ts(rng, N_INCIDENTS)
    seq = defaultdict(int)
    alert_seq = defaultdict(int)
    alerts_unique: dict[str, list[tuple]] = defaultdict(list)
    incident_meta = {}  # incident_id -> dict
    sev_bump = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

    def flow_payload(flow, cat, src, technique, sev):
        port = int(flow.dst_port) if int(flow.dst_port) >= 0 else DEFAULT_PORT.get(cat, 443)
        return {
            "sensor": src,
            "rule": {"id": f"{src[:3]}-{abs(hash(cat)) % 90000 + 10000}", "name": cat.replace('_', ' '),
                     "level": sev_bump[sev] * 3 + 3},
            "mitre": [technique],
            "src_ip": f"{rng.integers(11, 223)}.{rng.integers(0, 256)}.{rng.integers(0, 256)}.{rng.integers(1, 255)}",
            "dst_port": port, "protocol": flow.protocol,
            "flow": {"duration_ms": round(float(flow.duration_us) / 1000, 3),
                     "fwd_pkts": int(flow.fwd_pkts), "bwd_pkts": int(flow.bwd_pkts),
                     "fwd_bytes": int(flow.fwd_bytes), "bwd_bytes": int(flow.bwd_bytes),
                     "bytes_per_s": round(float(flow.bytes_per_s), 2)},
            "dataset": {"name": flow.dataset, "label": flow.orig_label, "file": flow.source_file},
        }

    def sample_flow(cat):
        g = pool_by_cat[cat]
        return g[int(rng.integers(len(g)))]

    for i in range(N_INCIDENTS):
        asset_id, t_idx, code, host, crit = asset_rows[inc_asset_idx[i]]
        site = SITES[code]
        fp_rate, ack_median = SITE_PROFILE[code]
        is_fp = rng.random() < fp_rate
        if is_fp:
            cat = str(rng.choice(FP_LOOKALIKE))
            flow_cat = "benign"
        else:
            cat = str(rng.choice(attack_cats, p=cat_w))
            flow_cat = cat
        technique, base_sev = CATEGORY_META[cat]
        sev_i = SEV_ORDER.index(base_sev) + int(rng.choice([-1, 0, 0, 0, 1]))
        if is_fp:
            sev_i -= 1
        sev = SEV_ORDER[int(np.clip(sev_i, 1, 4))]
        first_alert = START + timedelta(seconds=float(inc_times[i]))
        created = first_alert + timedelta(seconds=float(rng.uniform(20, 300)))
        seq[code] += 1
        inc_id = site.id_base + seq[code]
        # lifecycle
        age_days = (END - created).total_seconds() / 86400
        sev_factor = {"low": 2.2, "medium": 1.5, "high": 1.0, "critical": 0.6}[sev]
        ack = created + timedelta(minutes=float(rng.lognormal(np.log(ack_median * sev_factor), 0.6)))
        open_prob = 0.6 if age_days < 2 else (0.15 if age_days < 7 else 0.01)
        state = "closed"
        if rng.random() < open_prob:
            state = str(rng.choice(["new", "triaged", "contained"], p=[0.35, 0.4, 0.25]))
        if is_fp and state == "contained":
            state = "triaged"
        owner = int(rng.choice(analysts_by_site[code])) if state != "new" else None
        ack_at = ack if state != "new" else None
        contained = (ack + timedelta(minutes=float(rng.lognormal(np.log(40), 0.7)))
                     if (not is_fp and state in ("contained", "closed")) else None)
        closed = None
        if state == "closed":
            closed = (contained or ack) + timedelta(hours=float(rng.lognormal(np.log(6), 0.8)))
        verdict = ("false_positive" if is_fp else "true_positive") if state == "closed" else (
            "true_positive" if state == "contained" else "undetermined")
        risk = float(np.clip(crit * 12 + sev_bump[sev] * 10 + rng.normal(0, 6), 1, 100))
        title = f"{cat.replace('_', ' ').title()} on {host}"
        per_site[code].incidents.append((inc_id, t_idx, site.site_id, asset_id, title, cat, sev,
                                         round(risk, 2), state, verdict, owner, created,
                                         first_alert, ack_at, contained, closed))
        incident_meta[inc_id] = dict(code=code, asset=asset_id, tenant=t_idx, cat=cat, fp=is_fp,
                                     state=state, owner=owner, created=created, ack=ack_at,
                                     contained=contained, closed=closed, sev=sev, crit=crit,
                                     technique=technique)
        # IOC links
        k = int(rng.integers(1, 4)) if not is_fp else int(rng.random() < 0.3)
        if k:
            chosen = set(rng.choice(shared_ids_arr, size=k, p=ioc_pop).tolist())
            per_site[code].incident_ioc.extend((inc_id, int(c)) for c in chosen)
        # alerts
        src = SOURCE_BY_CAT[cat]
        for j in range(int(inc_alerts[i])):
            flow = sample_flow(flow_cat)
            et = first_alert + timedelta(seconds=float(0 if j == 0 else rng.uniform(1, 3500)))
            a_sev = sev if j == 0 else SEV_ORDER[int(np.clip(SEV_ORDER.index(sev) - rng.integers(0, 2), 0, 4))]
            alert_seq[code] += 1
            ref = f"{code}-{src}-{alert_seq[code]:07d}"
            alerts_unique[code].append([site.id_base + alert_seq[code], t_idx, site.site_id,
                                        asset_id, src, ref, et, a_sev, cat, inc_id,
                                        flow_payload(flow, cat, src, technique, a_sev)])

    # uncorrelated low-severity noise alerts (also skewed to hot hosts)
    noise_idx = rng.choice(N_ASSETS, size=n_uncorrelated, p=weights)
    noise_t = _ts(rng, n_uncorrelated)
    for n_i in range(n_uncorrelated):
        asset_id, t_idx, code, host, crit = asset_rows[noise_idx[n_i]]
        site = SITES[code]
        benign = rng.random() < 0.7
        cat = str(rng.choice(FP_LOOKALIKE)) if benign else str(rng.choice(["reconnaissance", "denial_of_service"]))
        flow = sample_flow("benign" if benign else cat)
        src = SOURCE_BY_CAT[cat]
        sev = str(rng.choice(["info", "low", "medium"], p=[0.5, 0.4, 0.1]))
        alert_seq[code] += 1
        ref = f"{code}-{src}-{alert_seq[code]:07d}"
        alerts_unique[code].append([site.id_base + alert_seq[code], t_idx, site.site_id, asset_id,
                                    src, ref, START + timedelta(seconds=float(noise_t[n_i])), sev,
                                    cat, None,
                                    flow_payload(flow, cat, src, CATEGORY_META[cat][0], sev)])

    # ---------------- delivery stream: delays, late, duplicates, out-of-order --------
    stream_stats = defaultdict(int)
    for code, rows in alerts_unique.items():
        stream = []
        for r in rows:
            et = r[6]
            u = rng.random()
            if u < LATE_RATE:
                ing = et + timedelta(hours=float(rng.uniform(1, 48)))
                stream_stats["late"] += 1
            else:
                ing = et + timedelta(seconds=float(rng.uniform(0.3, 8)))
            stream.append((ing, r))
            if rng.random() < DUPLICATE_RATE:
                stream.append((ing + timedelta(seconds=float(rng.uniform(1, 900))), r))
                stream_stats["duplicates"] += 1
        stream.sort(key=lambda x: x[0])
        # out-of-order: swap a fraction of neighbours so arrival order != event order
        n_swap = int(len(rows) * OOO_RATE)
        idx = rng.choice(len(stream) - 1, size=n_swap, replace=False)
        for k in idx:
            stream[k], stream[k + 1] = stream[k + 1], stream[k]
        stream_stats["swapped_neighbours"] += n_swap
        for arrival_no, (ing, r) in enumerate(stream):
            per_site[code].alert_stream.append((arrival_no, r[0], r[1], r[2], r[3], r[4], r[5],
                                                r[6], ing, r[7], r[8], r[9], json.dumps(r[10])))
    stream_stats["unique_alerts"] = sum(len(v) for v in alerts_unique.values())
    stream_stats["delivered_rows"] = sum(len(s.alert_stream) for s in per_site.values())

    # ---------------- response actions (25k) ----------------------------------------
    tp_ids = [k for k, m in incident_meta.items() if not m["fp"] and m["state"] != "new"]
    rng.shuffle(tp_ids)
    action_types = ["isolate_host", "block_ip", "disable_user", "kill_process", "quarantine_file"]
    cat_actions = {"denial_of_service": ["block_ip"], "reconnaissance": ["block_ip"],
                   "brute_force": ["disable_user", "block_ip"], "web_attack": ["block_ip"],
                   "botnet_c2": ["isolate_host", "block_ip"], "infiltration": ["isolate_host", "disable_user"],
                   "exploit": ["isolate_host", "kill_process"], "malware": ["quarantine_file", "isolate_host"],
                   "ransomware": ["isolate_host"]}
    act_seq = defaultdict(int)
    live = set()
    i = 0
    n_actions = 0
    while n_actions < N_ACTIONS:
        inc_id = tp_ids[i % len(tp_ids)]
        rnd = i // len(tp_ids)
        i += 1
        m = incident_meta[inc_id]
        options = cat_actions[m["cat"]] + action_types
        a_type = options[rnd % len(options)]
        code = m["code"]
        site = SITES[code]
        req_by = m["owner"]
        others = [a for a in analysts_by_site[code] if a != req_by]
        approver = int(rng.choice(others))
        requested = (m["ack"] or m["created"]) + timedelta(minutes=float(rng.uniform(2, 30)))
        if m["state"] in ("contained", "closed"):
            status = str(rng.choice(["simulated", "rejected", "cancelled"], p=[0.9, 0.06, 0.04]))
        else:
            status = str(rng.choice(["requested", "pending_coordination", "simulated"], p=[0.5, 0.2, 0.3]))
        if status in ("requested", "pending_coordination"):
            if (m["asset"], a_type) in live:
                status = "cancelled"
            else:
                live.add((m["asset"], a_type))
        requires = []
        if status == "pending_coordination" or rng.random() < 0.02:
            requires = [s.site_id for s in SITES.values() if s.code != code][:1 + int(rng.random() < 0.3)]
        executed = requested + timedelta(minutes=float(rng.uniform(1, 20))) if status == "simulated" else None
        act_seq[code] += 1
        action_id = site.id_base + act_seq[code]
        target = {"block_ip": "ip", "disable_user": "user"}.get(a_type, "host")
        per_site[code].actions.append((action_id, inc_id, site.site_id, m["asset"], a_type,
                                       f"{target}:{m['asset']}", f"{inc_id}:{a_type}:{rnd}", status,
                                       req_by, approver if status in ("simulated", "rejected") else None,
                                       requires, True, requested, executed))
        m.setdefault("actions", []).append((action_id, a_type, status, requested, executed, req_by, approver))
        n_actions += 1

    # ---------------- evidence (6k) + AI validations (4k) ---------------------------
    ev_incidents = rng.choice(tp_ids, size=N_EVIDENCE, replace=True)
    ev_seq = defaultdict(int)
    ev_by_incident = defaultdict(list)
    ev_by_site = defaultdict(list)
    ev_types = ["pcap_summary", "process_tree", "log_excerpt", "file_hash", "netflow"]
    for inc_id in ev_incidents:
        m = incident_meta[int(inc_id)]
        code = m["code"]
        site = SITES[code]
        ev_seq[code] += 1
        ev_id = site.id_base + ev_seq[code]
        flow = sample_flow(m["cat"] if m["cat"] in pool_by_cat else "benign")
        raw = (f"[{m['created'].isoformat()}] incident={inc_id} asset={m['asset']} "
               f"category={m['cat']} technique={m['technique']} dataset={flow.dataset} "
               f"label={flow.orig_label} proto={flow.protocol} fwd_pkts={int(flow.fwd_pkts)} "
               f"bwd_pkts={int(flow.bwd_pkts)} fwd_bytes={int(flow.fwd_bytes)} "
               f"bwd_bytes={int(flow.bwd_bytes)} nonce={rng.integers(1 << 40)}")
        etype = str(rng.choice(ev_types))
        per_site[code].evidence.append((ev_id, int(inc_id), site.site_id, etype, _sha(raw),
                                        len(raw), m["created"] + timedelta(minutes=5)))
        per_site[code].evidence_payload.append((ev_id, "restricted", raw))
        ev_by_incident[int(inc_id)].append((ev_id, _sha(raw)))
        ev_by_site[code].append((ev_id, int(inc_id), _sha(raw)))
    ai_seq = defaultdict(int)
    ev_inc_list = list(ev_by_incident)
    for k in range(N_AI):
        inc_id = ev_inc_list[k % len(ev_inc_list)]
        m = incident_meta[inc_id]
        code = m["code"]
        site = SITES[code]
        ai_seq[code] += 1
        vid = site.id_base + ai_seq[code]
        own_ev = ev_by_incident[inc_id]
        u = rng.random()
        if u < 0.70:                                   # grounded: right evidence, right hash
            ev_id, h = own_ev[int(rng.integers(len(own_ev)))]
            expected, claimed, text = "grounded", h, f"Activity matches {m['technique']} per cited evidence"
        elif u < 0.80:                                 # contradicted: hallucinated hash
            ev_id, _h = own_ev[0]
            expected, claimed, text = "contradicted", rng.bytes(32), "Evidence shows a known ransomware hash"
        elif u < 0.85:                                 # contradicted: evidence of another incident
            other = [e for e in ev_by_site[code] if e[1] != inc_id]
            ev_id, _oi, h = other[int(rng.integers(len(other)))]
            expected, claimed, text = "contradicted", h, "Lateral movement confirmed by cited capture"
        else:                                          # unverifiable: no evidence cited
            ev_id, expected, claimed, text = None, "unverifiable", None, "Likely linked to a new threat actor"
        per_site[code].ai_validation.append((vid, inc_id, site.site_id, "mock-llm-v1", text, ev_id,
                                             claimed, round(float(rng.uniform(0.4, 0.99)), 2),
                                             m["created"] + timedelta(minutes=12)))
        per_site[code].ai_expected[vid] = expected

    # ---------------- audit log (150k, hash chain rebuilt in DB) ---------------------
    events = defaultdict(list)  # code -> (time, actor, action, etype, eid, details)
    for inc_id, m in incident_meta.items():
        c = m["code"]
        events[c].append((m["created"], "system:correlator", "create", "incident", inc_id,
                          {"category": m["cat"], "severity": m["sev"]}))
        if m["ack"]:
            events[c].append((m["ack"], f"analyst:{m['owner']}", "claim", "incident", inc_id, {}))
        if m["contained"]:
            events[c].append((m["contained"], f"analyst:{m['owner']}", "contain", "incident", inc_id, {}))
        if m["closed"]:
            events[c].append((m["closed"], f"analyst:{m['owner']}", "close", "incident", inc_id,
                              {"verdict": "false_positive" if m["fp"] else "true_positive"}))
        for (aid_, a_type, status, req_t, exe_t, req_by, appr) in m.get("actions", []):
            events[c].append((req_t, f"analyst:{req_by}", f"request_{a_type}", "response_action", aid_, {}))
            if exe_t:
                events[c].append((exe_t, f"analyst:{appr}", "approve_simulate", "response_action",
                                  aid_, {"dry_run": True}))
    total = sum(len(v) for v in events.values())
    if total > N_AUDIT:                              # drop low-value 'create' events evenly
        drop = total - N_AUDIT
        for c in events:
            share = round(drop * len(events[c]) / total)
            creates = [e for e in events[c] if e[2] == "create"]
            kill = set(id(e) for e in creates[:share])
            events[c] = [e for e in events[c] if id(e) not in kill]
    # exact top-up/trim with analyst 'view' events (read auditing)
    total = sum(len(v) for v in events.values())
    codes = list(SITES)
    k = 0
    inc_ids = list(incident_meta)
    while total < N_AUDIT:
        inc_id = inc_ids[int(rng.integers(len(inc_ids)))]
        m = incident_meta[inc_id]
        if m["owner"]:
            events[m["code"]].append((m["created"] + timedelta(minutes=float(rng.uniform(5, 600))),
                                      f"analyst:{m['owner']}", "view", "incident", inc_id, {}))
            total += 1
        k += 1
    while total > N_AUDIT:
        c = codes[total % 3]
        events[c].pop()
        total -= 1
    for c, evs in events.items():
        evs.sort(key=lambda e: e[0])
        site = SITES[c]
        for n, e in enumerate(evs, start=1):
            per_site[c].audit.append((site.id_base + n, site.site_id, e[0], e[1], e[2], e[3], e[4],
                                      json.dumps(e[5])))

    # ---------------- outbox (10k pending relationship events) ----------------------
    inc_iocs = defaultdict(list)
    for c, sd in per_site.items():
        for inc_id, ioc in sd.incident_ioc:
            inc_iocs[inc_id].append(ioc)
    ioc_lookup = {row[0]: row for row in iocs}
    candidates = [k for k, m in incident_meta.items()
                  if m["state"] in ("contained", "closed") and not m["fp"] and inc_iocs.get(k)]
    rng.shuffle(candidates)
    for inc_id in candidates[:N_OUTBOX]:
        m = incident_meta[inc_id]
        site = SITES[m["code"]]
        payload = {"incident_id": inc_id, "site_id": site.site_id, "tenant_id": m["tenant"],
                   "category": m["cat"], "severity": m["sev"], "asset_id": m["asset"],
                   "asset_criticality": m["crit"], "technique": m["technique"],
                   "iocs": [{"ioc_id": i_, "type": ioc_lookup[i_][1], "value": ioc_lookup[i_][2]}
                            for i_ in inc_iocs[inc_id]]}
        per_site[m["code"]].outbox.append((site.site_id, "incident", inc_id, "containment_approved",
                                           json.dumps(payload), m["contained"] or m["created"]))

    # ---------------- stats -----------------------------------------------------------
    host_alerts = defaultdict(int)
    for rows in alerts_unique.values():
        for r in rows:
            host_alerts[r[3]] += 1
    top = sorted(host_alerts.values(), reverse=True)[:n_hot]
    stats = dict(stream_stats)
    stats["top_1pct_hosts_alert_share"] = round(sum(top) / N_ALERTS, 4)
    stats["designated_hot_hosts_alert_share"] = round(
        sum(v for h, v in host_alerts.items() if h in hot_assets) / N_ALERTS, 4)
    stats["irregular_delivery_share"] = round(
        (stream_stats["late"] + stream_stats["duplicates"] + stream_stats["swapped_neighbours"])
        / stream_stats["unique_alerts"], 4)
    return Dataset(sites, tenants, analysts, iocs, per_site, stats)


if __name__ == "__main__":
    ds = generate()
    print(json.dumps(ds.stats, indent=2))
    for c, sd in ds.per_site.items():
        print(c, {k: len(v) for k, v in sd.__dict__.items() if isinstance(v, list)})
    print("site ids:", list(SITE_BY_ID))
    print(pd.Series([len(ds.tenants), len(ds.analysts), len(ds.iocs)]).tolist())
