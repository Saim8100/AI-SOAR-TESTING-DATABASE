# AI-SOAR: A Distributed AI-Augmented SOAR Database Using PostgreSQL and Neo4j

**CSC 470 Advanced Databases, Assignment 4: Case Study Implementation Report**
BSCS 7th Semester, Department of Computer Science, Bahria University Lahore Campus
Team: CSC 470 students

All numbers in this report come from one clean end-to-end run (`python -m src.run_all`). That run rebuilds the database from scratch and executes experiments E01 to E11. Raw measurements are in [`results/*.json`](../results/). The run log is [`results/run_log.json`](../results/run_log.json): every step passed, in a total of about 16 minutes.

---

## 1. Summary

We built the database layer of a regional managed security service provider (MSSP). It has three SOCs (Lahore, Karachi and Dubai), each running as its own PostgreSQL 16 node, plus a Neo4j 5.26 graph.

- **Data volume:** we loaded **600,103 core rows**, or 1,101,285 rows including replicas and junction tables. Every alert carries a real network flow from the CICIDS2017, CSE-CIC-IDS2018 and UNSW-NB15 datasets.
- **Ingestion:** 8,892 duplicate deliveries were removed at ingestion. 7.4% of the input stream was late, duplicate or out of order, against a target of at least 5%.
- **Skew:** the top 1% of hosts produced **39.8%** of alerts, against a target of about 40%.

The headline results:

| Requirement | Result |
|---|---|
| Peak ingest < 200 ms during the ransomware outbreak (150 alerts/s) | **Met.** End-to-end p95 was **4.2 ms** and p99 6.0 ms at 150/s. At 300/s (2x target) p95 was 4.3 ms. There were 0 errors. |
| No conflicting incident ownership | Naive read-then-write gave **7 incidents with 2-3 owners**. `claim_incident()` gave **0**, and 0 again under peak load. |
| No duplicate containment on one asset | Naive check-then-insert gave 5 hosts with duplicate actions. The partial UNIQUE index plus idempotency key gave **0**. 15,273 duplicate requests were absorbed during the peak. |
| Deadlocks | Opposite lock order deadlocked **60 of 60** pairs. Global lock ordering gave **0 of 60** and was 52x faster. |
| Unsafe actions during a partition | Dubai offline: local ingest stayed at 100% at both other sites. The cross-site action stayed in **`pending_coordination`**, and none executed. |
| Data residency | Sending Dubai raw rows to Lahore over FDW gives `permission denied`. Restricted IOCs and private columns never replicate. |
| AI claims verified against evidence hashes | 4,000 claims scored **100%** against the generator's labels. Editing one evidence payload turned its claim from grounded to contradicted. |
| Cross-site transaction recovery | All four 2PC failure scenarios ended consistent. The escalation inbox stayed exactly-once across crashes. |

---

## 2. Environment and how to reproduce

| Item | Value |
|---|---|
| Host | One Windows 11 laptop: 16 GB RAM, no admin rights, no Docker |
| Databases | PostgreSQL 16.6 (EDB portable binaries) x3: LHR on port 5441, KHI on 5442, DXB on 5443. Neo4j Community 5.26.0 on JDK 21, bolt port 7697. |
| Client | Python 3.11 with psycopg 3.2, pandas 2.2 and the neo4j 5.27 driver |
| Reproduce | `setup\install_tools.ps1`, then `python -m src.cluster init`, then `python -m src.run_all` (see [README](../README.md)) |

**Deviation from the proposal: Docker.** The proposal says "three logical PostgreSQL nodes in Docker". The development machine has no admin rights, so Docker Desktop could not be installed. We ran the same three logical nodes as separate PostgreSQL clusters from portable binaries, with identical configuration. [`setup/docker-compose.yml`](../setup/docker-compose.yml) is the Docker equivalent, but **it was not executed**.

**Effect on the numbers.** All nodes share one host, so there is no real WAN latency between Lahore, Karachi and Dubai. Replication lag and FDW timings are therefore **lower bounds**. Section 10 discusses this further.

---

## 3. Data: real flows, synthetic SOC

[`src/datasets.py`](../src/datasets.py) builds a stratified, seeded "flow pool" of **446,205 real flows**, capped per file and per label so that rare attacks survive:

| Source | Flows in pool | Labels mapped to categories |
|---|---|---|
| CICIDS2017 (8 day CSVs) | 139,616 | DDoS/DoS, PortScan, Patator, Web attacks, Bot, Infiltration, Heartbleed |
| CSE-CIC-IDS2018 (10 parquet files) | 188,628 | DoS/DDoS (HOIC/LOIC), Brute force, Web, Bot, Infiltration |
| UNSW-NB15 (train + test) | 117,961 | Exploits, Generic, Fuzzers, Recon, DoS, Backdoor, Shellcode, Worms |

The labels are normalized into nine categories, each mapped to a MITRE ATT&CK technique:

| Category | Technique |
|---|---|
| denial_of_service | T1498 |
| reconnaissance | T1046 |
| brute_force | T1110 |
| web_attack | T1190 |
| botnet_c2 | T1071 |
| infiltration | T1078 |
| exploit | T1203 |
| malware | T1105 |
| ransomware | T1486 |

Each alert's JSONB `payload` embeds one real flow: duration, packets, bytes, bytes/s, protocol, port, and the dataset name, label and file. The label supplies the ground truth: benign flows behind an alert make that incident a false positive.

**What is synthetic.** [`src/generate.py`](../src/generate.py) generates the SOC entities with seed `47004`. These include tenants, assets, analysts, incident lifecycle times, actions, evidence text, mock AI claims, audit events and outbox events.

**Regional differences are inputs, not findings.** The differences between sites in false-positive rate and response speed (Lahore faster and more accurate, Dubai slower) are **generator parameters**, chosen so the regional reports have something to show. They are not findings about real SOCs.

| Entity (owning node) | Target | Loaded |
|---|---|---|
| Alert (JSONB) | 300,000 | 300,000 (LHR 145,124 / KHI 95,564 / DXB 59,312 after dedup) |
| Incident | 40,000 | 40,000 |
| Response action | 25,000 | 25,000 |
| Asset | 5,000 | 5,000 |
| Threat indicator (IOC) | 60,000 | 60,000 (45,107 shareable) |
| Audit log | 150,000 | 150,000 |
| Evidence + AI validation | 10,000 | 6,000 + 4,000 |
| Outbox event | 10,000 | 10,000 |
| Tenant / Analyst / Site | 40 / 60 / 3 | 40 / 60 / 3 |
| **Core total** | **600,103** | **600,103** |

**Workload realism.**

- **Host skew:** the 50 "hot" hosts (1%) carry 39.84% of alerts.
- **Delivery stream:** 308,892 delivered rows. These include 8,892 exact re-deliveries, 7,366 alerts delivered more than 1 h late, and 5,999 neighbour swaps. Measured on the stream, 26,085 arrivals came after a later-timestamped alert.
- **Dedup at ingestion:** the loader stages the raw stream and keeps the first arrival per `(tenant, sha256(source:source_ref))`. It then stores the alerts in arrival order. The build took 202 s, of which 94 s was loading the three nodes.

---

## 4. Database technology comparison (weighted criteria)

Scores run from 1 (poor) to 5 (excellent) for *this* workload. The weights follow the proposal's priority order, so consistency and safety come first.

| Criterion | Weight | PostgreSQL 16 | CockroachDB | MongoDB |
|---|---|---|---|---|
| ACID for approvals and ownership (strict, row-level) | 20 | 5: MVCC, row locks, SERIALIZABLE available, partial unique indexes | 5: SERIALIZABLE by default | 3: multi-document transactions exist, but the design pushes toward single-document atomicity |
| Data residency / placement control | 15 | 4: one node per site gives full control, but fragmentation is manual | 5: `REGIONAL BY ROW` and per-region placement built in | 4: zone sharding |
| Semi-structured alert payloads | 10 | 5: JSONB plus GIN (`jsonb_path_ops`) | 4: JSONB plus inverted indexes | 5: native documents |
| Normalized relational integrity (FK, CHECK, triggers) | 10 | 5 | 4: FKs, but a smaller trigger and procedure ecosystem | 2: no foreign keys |
| Distributed transactions and partition behaviour | 10 | 3: manual 2PC (`PREPARE TRANSACTION`) and a coordinator log | 5: native distributed transactions | 3: distributed transactions, but costlier |
| Ingest at 150 alerts/s | 5 | 4 (measured: far above target) | 4 | 5 |
| SQL analytics and Power BI | 10 | 5: mature SQL, direct connector | 3 | 3: aggregation pipeline, BI connector |
| Operational simplicity (team of 3, 7 days) | 10 | 4 | 3 | 4 |
| Cost / licensing | 10 | 5: open source | 2: managed or commercial licence | 3 |
| **Weighted score (out of 100)** | | **90.0** | **81.0** | **69.0** |

**Sensitivity check.** We also tried a "geo-first" weighting: residency 25, distributed transactions 20, ACID 20, cost 10, and 5 for each remaining criterion. Under it the scores are CockroachDB **87**, PostgreSQL **85** and MongoDB **69**.

The decision therefore depends on how much we value built-in geo-distribution relative to cost and analytics maturity. We chose PostgreSQL because:

1. Conflicting requirements (1) and (2) can be met with explicit fragmentation, 2PC and sanitized replication. The experiments in sections 7-9 demonstrate each of these.
2. PostgreSQL scores better on cost and analytics.
3. The coordination code we had to write ourselves is itself course content: 2PC recovery, outbox and idempotency.

MongoDB loses mainly on relational integrity, because the model needs foreign keys across incident, action, evidence and audit.

---

## 5. Logical design (normalized SQL)

Source: [`sql/01_schema.sql`](../sql/01_schema.sql). The design has 18 tables, 8 enumerated domains and monthly range partitions on `alert`.

```mermaid
erDiagram
  SITE ||--o{ TENANT : owns
  SITE ||--o{ ANALYST : employs
  TENANT ||--o{ ASSET : has
  ASSET ||--o{ ALERT : raises
  ASSET ||--o{ INCIDENT : "affected by"
  INCIDENT ||--o{ ALERT : correlates
  INCIDENT ||--o{ INCIDENT_IOC : ""
  IOC_SHARED ||--o{ INCIDENT_IOC : ""
  THREAT_INDICATOR ||--o| IOC_SHARED : "sanitized copy (LHR)"
  INCIDENT ||--o{ RESPONSE_ACTION : "contained by"
  ANALYST ||--o{ RESPONSE_ACTION : "requests / approves"
  INCIDENT ||--o{ EVIDENCE : has
  EVIDENCE ||--|| EVIDENCE_PAYLOAD : "vertical fragment"
  INCIDENT ||--o{ AI_VALIDATION : "AI claims"
  EVIDENCE ||--o{ AI_VALIDATION : cited
  ANALYST |o--o{ INCIDENT : owns
  INCIDENT ||--o{ ESCALATION_REQUEST : escalates
  ALERT_DEDUP ||--|| ALERT : "first delivery"
```

**Normal form.**

- **Reference data** (site, tenant, analyst) is separated from facts.
- **Many-to-many links** go through junctions (`incident_ioc`).
- **Repeating evidence** sits in its own table.
- **Attributes depend on the key** of their table (3NF).

There are two deliberate, documented exceptions:

1. **`site_id` on fragmented tables.** It is derivable through `tenant -> site`, a transitive dependency. We keep it on purpose as the **allocation attribute**: it is the fragmentation predicate, it is enforced by `CHECK (site_id = n)` on each node, and it lets every query and constraint stay site-local without a join.
2. **`alert.payload` is JSONB.** Sensor-specific attributes differ by sensor type and are only *searched*, never joined. This is controlled semi-structure, indexed with GIN.

**Integrity rules.**

| Rule | Mechanism |
|---|---|
| Four-eyes approval | `CHECK (approved_by <> requested_by)` |
| Never real containment | `CHECK (dry_run)` |
| One live containment per asset and type | Partial `UNIQUE (asset_id, action_type) WHERE status IN ('requested','approved','pending_coordination')` |
| Safe client retries | `UNIQUE idempotency_key` |
| Exactly-once alert storage | `alert_dedup` primary key `(tenant_id, dedup_hash)`, a separate table because a unique key on a time-partitioned table would have to include `event_time`, which defeats dedup of late duplicates |
| Audit integrity | Append-only (UPDATE/DELETE trigger raises an error) and a SHA-256 hash chain |

**Database programming** ([`sql/02_functions.sql`](../sql/02_functions.sql)):

| Object | Purpose |
|---|---|
| `ingest_alert()` | Dedup via `INSERT ... ON CONFLICT`, then rule-based correlation into an open incident (same asset and category, 1 h window) or creation of a new one. The correlation is serialized per (asset, category) with `pg_advisory_xact_lock`. |
| `claim_incident()` | Atomic compare-and-set ownership (single conditional UPDATE) plus audit |
| `request_containment()` | Idempotent, race-safe request. Waits in `pending_coordination` if other sites must agree. |
| `approve_and_simulate()` | Four-eyes approval, dry-run execution, incident to contained, and an **outbox event in the same transaction** |
| `verify_ai_claim()` | Recomputes `sha256(raw_content)` and checks the cited evidence's incident and hash, returning grounded, contradicted or unverifiable |
| `audit_chain_trg`, `verify_audit_chain()`, `rebuild_audit_chain()` | Tamper-evident audit |
| `v_incident_summary`, `v_incident_ioc`, `v_site_kpi`, `v_site_ioc_set` | The only objects other sites may read |

---

## 6. Distribution design

| Data | Fragmentation | Allocation | Replication |
|---|---|---|---|
| alert, alert_dedup, asset, incident, incident_ioc, audit_log, outbox_event, escalation_* | **Horizontal**, predicate `site_id = owning SOC` (from tenant's site) | Each site's node | None (single owner) |
| response_action, evidence, ai_validation | **Derived horizontal** (follows incident ownership) | Incident's site | None |
| evidence → (evidence, evidence_payload) | **Vertical**: metadata and hash vs. restricted raw content | Same site | Payload never leaves the site |
| threat_indicator (with private `source_context`, `source_feed`) | Not fragmented | **Lahore only** | None |
| ioc_shared (sanitized rows and columns: `sharing_level='shared'` only, no private columns) | n/a | Lahore (publisher) | **Async logical replication** to KHI and DXB |
| site, tenant, analyst | n/a | Lahore (owner) | Logical replication to KHI and DXB (full copy) |
| Incident–asset–IOC graph | n/a | Neo4j | Fed by the transactional outbox. A read model only, not the custody or response authority. |

**Correctness of the fragmentation.**

- **Completeness:** every row has exactly one `site_id` (NOT NULL, FK).
- **Disjointness:** a per-node `CHECK (site_id = n)` enforces it, and id ranges are partitioned by site (LHR 1e9+, KHI 2e9+, DXB 3e9+).
- **Reconstruction:** a global relation is the `UNION ALL` of the fragments. Lahore exposes this as `global_incident_summary` over `postgres_fdw`.

**Residency.** Remote sites connect as `fdw_reader`, which is granted only the sanitized views. Dubai is flagged `data_residency_restricted`.

---

## 7. Experiments: query optimization, concurrency and peak load

### E01: Query and index optimization (Lahore, 145K alerts)

The baseline has only PK and UNIQUE indexes. We then added [`sql/04_indexes.sql`](../sql/04_indexes.sql). Each runtime below is the median of 5 runs of `EXPLAIN ANALYZE`.

| Query | Before (ms) | After (ms) | Speed-up | Plan after |
|---|---|---|---|---|
| Q1 Asset timeline (hot host, 30 days, top 50) | 18.88 | 0.11 | **170x** | Merge Append of partition-local B-tree index scans (no sort) |
| Q2 JSONB hunt `payload @> {"mitre":["T1110"],"dst_port":22}` | 118.54 | 44.03 | 2.7x | Bitmap scans on per-partition GIN `jsonb_path_ops` |
| Q3 48 h category histogram | 13.94 | 5.13 | 2.7x | Bitmap scan on **BRIN** (120 kB vs a multi-MB B-tree) |
| Q4 Open-incident queue for one tenant | 3.25 | 0.18 | 18x | **Partial** index `WHERE status IN ('new','triaged')` |
| Q5 Audit history of one incident | 15.62 | 0.09 | **168x** | B-tree `(entity_type, entity_id, occurred_at)` |
| Q6 Monthly regional report | 12.39 | 10.62 | 1.2x | Index-only scan (covering `INCLUDE`); the table is small, so there is little to gain |

**Lesson 1: BRIN needs physical order.** In our first build, the loader wrote rows in dedup-key order. BRIN was then useless and Q3 got *slower* (x0.8). Storing rows in arrival order, as a live system naturally does, made BRIN effective. **Partition pruning** already limits Q3 to one month before any index is used.

**Ingest versus search** (E01 and E01b):

| Configuration | `ingest_alert()` single-call throughput | Bulk insert, 60K rows | Bulk slowdown | Index size |
|---|---|---|---|---|
| No secondary indexes | 122 /s (p95 13.6 ms) | 56,000 rows/s | 1.00x | 0 |
| B-tree only | n/a | 31,700 rows/s | 1.77x | 3.4 MB |
| B-tree + BRIN | n/a | 38,300 rows/s | 1.46x | 3.5 MB |
| B-tree + BRIN + **GIN** | 664 /s (p95 2.9 ms) | 19,000 rows/s | **2.95x** | 14.1 MB |
| All except GIN | 962 /s (p95 1.8 ms) | n/a | n/a | n/a |

**Lesson 2: the right index helps writes too.** Without indexes, *ingest itself* is slow: the correlation lookup in `ingest_alert()` seq-scans `incident`. The partial correlation index makes ingest 5.4x faster.

**Lesson 3: GIN is the expensive index.** GIN makes up about 76% of index bytes. It roughly triples bulk-insert cost and cuts single-alert throughput by about 31%. At 150 alerts/s we have more than 4x headroom even with GIN, so we keep it for threat hunting. A bulk backfill should drop GIN and rebuild it afterwards.

### E02: Concurrency, conflicting ownership and deadlocks

| Test | Naive | Safe design |
|---|---|---|
| 16 analysts race for 150 incidents | 158 "successful" claims; **7 incidents had 2-3 owners** (lost update) | `claim_incident()` single conditional UPDATE: 150 claims, **0 conflicts** |
| 20 workers request `isolate_host` on 40 hosts | 45 actions; **5 hosts isolated twice** | Partial UNIQUE index: 40 actions, **0 duplicates**. A retry with the same idempotency key returns the same `action_id` (`created=false`). |
| 2 transactions lock incidents A, B in opposite order (60 pairs) | **60 deadlocks** detected; 60 victims rolled back; 16.1 s | `SELECT ... ORDER BY incident_id FOR UPDATE` (global order): **0 deadlocks**, 120 commits, 0.31 s |
| Optimistic concurrency (`version` column) | n/a | The first writer updates 1 row. The stale writer updates **0** rows, and its change is rejected. |

PostgreSQL's detector (`deadlock_timeout = 200ms`) resolves deadlocks, but prevention by lock ordering is both safer and **52x faster**.

### E03: Peak-load scenario (simulated ransomware outbreak, Lahore)

The load generator is **open-loop**: alerts are scheduled on the clock regardless of how fast the database responds. 70% of outbreak alerts target 10 hot hosts, and 5% are duplicate re-deliveries.

The workload runs concurrently with:

- 8 analysts claiming new incidents
- 6 workers firing duplicate `isolate_host` requests
- 32 ingest connections

The 2-3 hour peak is represented by **180 s at 150/s**, a scaled-down stand-in.

| Phase | Alerts | Achieved rate | Duplicates caught | Service p50 / p95 (ms) | **End-to-end p95 / p99 (ms)** | Max (ms) |
|---|---|---|---|---|---|---|
| Baseline 10/s, 30 s | 300 | 10.0/s | 15 | 2.9 / 29.3 | **30.0 / 50.7** | 54 |
| **Outbreak 150/s, 180 s** | 27,000 | 150.0/s | 1,349 | 1.5 / 3.4 | **4.2 / 6.0** | 29 |
| Stress 300/s, 60 s | 18,000 | 300.0/s | 885 | 1.4 / 3.1 | **4.3 / 8.7** | 43 |

Other observations during the run:

- 409 incidents were opened by correlation.
- Claims: 409 won and 1,999 lost races, with **0 incidents claimed twice**.
- Containment: 391 actions created and 15,273 duplicates absorbed, with **0 assets holding duplicate live actions**.
- There were 0 errors, and at most 1 session was waiting on a lock.

The **200 ms target is met with a large margin**. The baseline's higher p95 at 10/s comes from cold caches at a low request rate (all values are still under 55 ms).

**Harness bug, fixed.** Our first run measured connection set-up as latency (baseline p99 was 1.5 s). The workers now connect before the clock starts. That run is kept as `results/e03_peak_load_run1_coldpool.json`.

![E03](../results/charts/e03_peak_latency.png)

---

## 8. Experiments: distribution, replication, recovery and Neo4j

### E04: Backup and restore

| | Result |
|---|---|
| Logical `pg_dump -Fc` (Lahore, 272 MB) | 5.8 s; dump 31.7 MB (**8.6x** smaller) |
| `pg_restore -j4` into a new database | 14.2 s; **all row counts match** (alert 188,175, incident 19,808, audit 74,950, ...) |
| Audit hash chain after restore | Intact |
| Tamper test: change `actor` of one audit row on the copy | `verify_audit_chain()` reports **exactly that `audit_id`** (1000005001) |
| `DELETE FROM audit_log` | Blocked: "audit_log is append-only" |
| Physical `pg_basebackup` (Karachi cluster, 180 MB, compressed tar with WAL) | 10.0 s; 38.5 MB |

Publications and subscriptions are excluded from the restored copy (`--no-publications --no-subscriptions`), so a restored database cannot silently join replication.

### E05: Replication lag (Lahore → Karachi and Dubai, sanitized IOCs)

| Test | Karachi | Dubai |
|---|---|---|
| Trickle, 200 single-IOC commits at 20/s: p50 / p95 / p99 / max | 2.3 / 4.6 / 25.7 / 129 ms | 2.3 / 4.5 / 9.4 / 16 ms |
| Burst, 20,000 IOCs in one transaction (commit 12 ms): all visible after | 0.91 s | 1.01 s |
| Peak WAL behind / reported replay lag | 4.3 MB / 45 ms | n/a |
| Restricted IOC leaked? | **No** | **No** |
| Columns on subscriber | `ioc_id, ioc_type, value, confidence, first_seen, published_at` | (same) |

Both subscribers hold 45,107 shared IOCs. The Lahore-only `threat_indicator` (60,000 rows with private context) has **0 rows** outside Lahore.

### E06: Distributed joins over `postgres_fdw` (from Lahore)

| Query | Median | Rows shipped over FDW |
|---|---|---|
| Regional KPIs: aggregate over the global `UNION ALL` view | 130.7 ms | 20,901 |
| Regional KPIs: hand-written per-site aggregates | 126.9 ms | **20,901**: *not pushed down* |
| Regional KPIs: **aggregate-at-source view** `v_site_kpi` | **25.4 ms** | **2** |
| Cross-site IOC campaign: naive distributed join | 191.4 ms | 50,993 |
| Campaign: semi-join on DISTINCT IOC sets | 238.8 ms | 60,184 |
| Campaign: remote `v_site_ioc_set` | 192.7 ms | 43,743 |

All three KPI variants return identical results. 20 IOCs occur in incidents at all three sites, and both campaign variants find the same 20.

**Finding: FDW pushdown limits.** We expected postgres_fdw to push the aggregate down. `EXPLAIN VERBOSE` showed it did not: the remote SQL was a plain `SELECT site_id, verdict, ...`. The reason is that postgres_fdw only ships expressions over **built-in** types and functions, and our `verdict` column is a user-defined enum. It also does not push `DISTINCT`.

The fix is a design choice, **aggregate at the source**. Each site exposes a tiny aggregate view. It cut network rows by 10,000x and latency by 5x, and it also improves residency, because only counts leave the site.

The campaign query gains little. Its final step still needs per-incident IOC rows to count incidents, so a materialized campaign table refreshed per site would be the next step.

**Residency probe:** `SELECT ... FROM remote_dxb_raw.alert_dedup` returns **`permission denied`**.

### E07: Cross-site escalation and transaction recovery

**Durable request and acknowledgment (Karachi → Lahore and Dubai).**

| Scenario | Result |
|---|---|
| A1: 50 escalations; 10 crash after the receiver committed but before the sender recorded the ack | Re-delivery sent the 10 again. The receiver kept **50 inbox rows (not 60)** because of the idempotent primary key `request_id`. All 50 were then acked. |
| A2: Dubai offline; 20 escalations | All 20 stayed `pending` (attempts=1, error recorded), and nothing was lost. After Dubai returned, all 20 drained in **2.0 s**, with exactly 20 inbox rows. |

**Coordinated containment across Lahore and Dubai with two-phase commit.** The coordinator writes its decision to `coordinator_log` on Lahore before committing any branch. Recovery uses **presumed abort**.

| Scenario | Result |
|---|---|
| S1: normal | Both branches committed (1 action row on each site) |
| S2: coordinator crashes after `PREPARE`, before deciding | The in-doubt transaction **blocked other writers** (lock timeout). Recovery found no decision, so it ran `ROLLBACK PREPARED` on both: **0 rows on each site**. |
| S3: decision logged, Lahore committed, crash before Dubai commits; Dubai restarted | The prepared transaction **survived the Dubai restart** (1 in-doubt). Recovery read `commit` and committed Dubai: **1 row on each site**. |
| S4: Dubai unreachable at request time | No branch executed. The Lahore action was stored as **`pending_coordination`**. After Dubai returned, the coordinator completed it with 2PC: Lahore became `simulated` and Dubai had 1 row. |

This is our answer to conflicting requirement (1), consistency over availability. Local work never stops, but an action that needs another site's agreement **waits rather than executing half-way**.

### E08: Transactional outbox → Neo4j, CRUD and traversal

- **Relay:** all 10,000 outbox events (LHR 5,050 / KHI 3,170 / DXB 1,780) were relayed in 12.7 s (**788 events/s**). Rows are read with `FOR UPDATE SKIP LOCKED` and marked published only after the Neo4j transaction commits, which gives at-least-once delivery.
- **Graph:** 10,000 Incident, 3,527 Asset, 8,564 IOC, 40 Tenant and 3 Site nodes; 19,844 `INDICATES` relationships.
- **Idempotency:** 1,000 events were re-delivered. The graph was **unchanged**, because `MERGE (:Event {id})` plus a batch token makes replays no-ops (effectively-once).
- **CRUD:** create, read, update and detach-delete of a node, all verified.

| Traversal | Naive Cypher | Tuned Cypher |
|---|---|---|
| T1: IOCs linking incidents at 2+ sites | 5,435 ms (and **wrong count**: 1,240) | **139 ms** (correct: 944 incidents) |
| T2: blast radius, assets within 4 hops of the most common IOC | 19,678 ms | **108 ms** (same result: 577 direct, 3,118 second-ring) |
| T3: shortest IOC path from a critical Lahore asset to a Dubai asset | n/a | 95 ms (4 hops via a shared hash IOC) |
| T1 in SQL (global, over FDW) | 482 ms | n/a |

**Lesson: aggregate before expanding.** The skewed IOC popularity (Zipf distribution) creates a hub IOC with about 1,000 incidents. The naive pattern enumerates incident *pairs*, which is about 1.5M paths. Aggregating or collecting `DISTINCT` before the next expansion fixes it. The naive T1 also double-counted incidents, so tuning fixed a correctness bug, not just speed.

Neo4j is useful for variable-length questions (T2, T3). For fixed-depth aggregation, SQL is competitive.

### E10: AI-claim verification against evidence and hashes

| | Result |
|---|---|
| Claims verified (inside each site's database) | 4,000 (LHR 2,027 / KHI 1,277 / DXB 696), about 0.54-0.68 ms each |
| Confusion matrix vs. the generator's intended label | grounded→grounded 2,810; contradicted→contradicted 575; unverifiable→unverifiable 615; **accuracy 100%** |
| Tamper test: append " [edited]" to one evidence payload | The claim moved from grounded to **contradicted**, and back to grounded after restoring the payload |

The 100% figure only shows that the *deterministic* rules are implemented correctly: hash mismatch, wrong-incident evidence and missing citation. It is **not** a measure of a real language model.

### E11: Power BI-ready reporting

The export is a star schema in [`results/powerbi/`](../results/powerbi/): `fact_incident.csv` (40,709 rows), `dim_site.csv`, `dim_tenant.csv` and `regional_kpi_monthly.csv`. It is built from the sanitized global view, so no restricted data is exported.

| Site | Incidents | Median MTTA (min) | Median MTTC (min) | SLA attainment | False-positive rate |
|---|---|---|---|---|---|
| Lahore | 19,808 | 11.5 | 54.1 | 88.4% | 26.0% |
| Karachi | 12,894 | 18.0 | 60.1 | 68.1% | 30.1% |
| Dubai | 8,007 | 25.4 | 67.1 | 65.3% | 36.9% |

(These regional differences reflect the generator parameters described in section 3. SLA attainment counts still-unacknowledged incidents as misses.)

![Regional KPIs](../results/charts/regional_kpis.png)

---

## 9. What-if scenarios (E09)

| # | Scenario | Measured outcome |
|---|---|---|
| **W1** | Dubai network partition | Lahore and Karachi local ingest: **200 of 200** each (p95 1.9 / 1.6 ms). A cross-site `block_ip` went to **`pending_coordination`** and did not execute. The global report failed loudly ("could not connect to server dxb") instead of returning a silently partial answer, while Lahore's local report (19,808 rows) kept working. After healing, the global view returned all 40,709 rows. |
| **W2** | Lahore (publisher and head SOC) down | Karachi and Dubai ingest: **300 of 300** each. Their local IOC copies (45,107) stayed usable. After restart, subscriptions reconnected by themselves, and 1,000 new IOCs reached KHI in **1.45 s** and DXB in **1.54 s**. |
| **W3** | Neo4j down | The scenario opens 50 fresh containment requests on Karachi, then stops Neo4j. All 50 approvals still **committed in PostgreSQL**, each writing an outbox event in the same transaction. The relay failed (`ServiceUnavailable`) and all 50 stayed pending; nothing was lost. After restart all 50 drained exactly once: Event nodes went from 10,043 to 10,093 (+50). Incident nodes grew by 40, because some approvals were for incidents already in the graph and `MERGE` reused them. Recovery took 65.6 s, mostly Neo4j start-up. |
| **W4** | Cost vs. history: archive the oldest month | Detaching `alert_2026_09` (48,157 rows) took 0.03 s. Archiving to gzip CSV took 1.2 s. Hot storage of 45.2 MB including indexes became a **3.2 MB** archive (**14.1x** smaller). Restore plus re-attach took 3.6 s, and the row count matched exactly. |

---

## 10. Conflicting requirements: how each was resolved

| Priority | Conflict | Resolution (and evidence) |
|---|---|---|
| 1 | **Consistency vs. availability** | Each site is the single authority for its fragment, so local work is always available (W1 and W2: 100% local success). Anything needing two sites uses 2PC with a durable decision log, or waits in `pending_coordination`. We **choose consistency** for actions (E07 S2-S4, W1). |
| 2 | **Data residency vs. global analysis** | Vertical split of evidence payloads. Sanitized views are the only remote interface (`fdw_reader`). Only `sharing_level='shared'` IOCs replicate, without private columns (E05). Aggregate-at-source views ship counts, not rows (E06). Dubai raw reads are denied (E06 probe). |
| 3 | **Ingest speed vs. search performance** | Monthly partitions, BRIN for time ranges, partial and covering indexes, and GIN only on the payload. GIN costs 2.95x on bulk load and about 31% on single-alert ingest, yet the 150/s target is met with more than 30x latency headroom (E01, E01b, E03). |
| 4 | **Cost vs. history** | Partition detach plus a compressed archive gives a 14x reduction, and a month restores in under 4 s (W4). |

---

## 11. Deployment cost estimate (3 regions + graph)

Unit prices below are approximate on-demand list prices from public sources; check them before quoting. They are compute costs only. Storage, backups and network egress come on top.

| Option | Assumptions | Approx. monthly compute |
|---|---|---|
| **A. Self-managed PostgreSQL on 3 VMs + Neo4j VM** (as built) | 4 small 2 vCPU / 8 GB VMs | Lowest. VM pricing only, open-source licences; ops effort is ours. |
| **B. Managed PostgreSQL (Amazon RDS) x3 + Neo4j VM** | db.m6g.large (2 vCPU / 8 GB), about $0.21-0.23/h in ap-south-1 (Bytebase listing) | about **$470-500** for 3 instances (single-AZ), plus the Neo4j VM |
| **C. CockroachDB Cloud (Standard)**, multi-region | about $0.09 per vCPU-hour; 3 regions x 2 vCPU (minimum sizing may be higher) | about **$400**+ compute, plus storage |
| **D. MongoDB Atlas**, one M30 per region | about $0.54/h per M30 on AWS (Atlas billing docs example) | about **$1,180** |

**Storage sizing from measurement.**

- **Hot storage:** about 940 bytes per alert including indexes (W4: 45.2 MB for 48,157 rows).
- **Daily volume:** at an average 10 alerts/s, about 864K alerts/day, or **about 0.8 GB/day** hot (about 24 GB/month).
- **Archive:** with the 14x compression, about **1.7 GB/month** cold.
- **Retention policy:** a 90-day hot window keeps the hot store near 75 GB. That is cheaper than keeping a year online, and any month can be restored in seconds.

Sources: [RDS db.m6g.large (Bytebase)](https://www.bytebase.com/dbcost/rds/instance/db.m6g.large/), [CockroachDB pricing](https://cockroachlabs.com/pricing), [CockroachDB cloud costs](https://cockroachlabs.com/docs/cockroachcloud/costs), [MongoDB Atlas cluster configuration costs](https://www.mongodb.com/docs/atlas/billing/cluster-configuration-costs.md), [MongoDB pricing](https://www.mongodb.com/pricing).

---

## 12. Limitations (stated honestly)

1. **Single host.** The three "sites" share one machine, so there is no WAN latency or packet loss. Replication lag and FDW and 2PC timings are lower bounds. Real Lahore↔Dubai round-trip time would add to each 2PC round and each FDW fetch.
2. **Docker not used** (no admin rights). The compose file is provided but untested.
3. **Scaled peak.** The 2-3 h outbreak was represented by 180 s at 150/s (plus 60 s at 300/s). Long-duration effects such as autovacuum, WAL growth and bloat under hours of load were not measured.
4. **Synthetic organization.** Only the network flows are real. Regional performance differences are generator inputs.
5. **Mock AI.** The verifier checks deterministic evidence rules. 100% accuracy is a correctness test of the rules, not of a language model.
6. **Rows added by experiments.** Experiments add rows on top of the 600,103 baseline (E02 test incidents, E03 outbreak alerts and so on). Tables in sections 8-9 report the counts at the time each experiment ran.
7. **2PC coordinator.** The coordinator is a Python process with its decision log on Lahore. If Lahore itself is lost, in-doubt branches at other sites wait (block) until it returns. This is the known blocking weakness of 2PC; a consensus-based coordinator would remove it.

---

## 13. Requirement traceability (proposal section 7)

| Proposal item | Where |
|---|---|
| Compare PostgreSQL, CockroachDB and MongoDB (weighted) | §4 |
| Normalized SQL design | §5, `sql/01_schema.sql` |
| Programming | §5, `sql/02_functions.sql`, `sql/03_lahore_publisher.sql` |
| 500K+ rows | §3: 600,103 core / 1,101,285 total |
| Query and index optimization | §7 E01, E01b |
| Concurrency and deadlocks | §7 E02, E03 |
| Backup and restore | §8 E04 |
| Fragmentation | §6 |
| Replication lag | §8 E05, §9 W2 |
| Distributed joins | §8 E06 |
| Cross-site transaction recovery | §8 E07 |
| Neo4j CRUD and traversal | §8 E08 |
| Deployment costs | §11 |
| Four what-if scenarios | §9 W1-W4 |
| Peak-load test (target tested, not assumed) | §7 E03 |
| Power BI-ready reports | §8 E11, `results/powerbi/` |
| Synthetic alerts, simulated actions, mock AI; no live malware or real containment | §3; `CHECK (dry_run)`; `mock-llm-v1` |
