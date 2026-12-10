# AI-SOAR distributed SOC database: CSC 470 Assignment 4

This is a case-study implementation for **CSC 470 Advanced Databases (BSCS 7th semester, Bahria University Lahore)**.
It runs separately from the AI-SOAR final-year-project code (`../apps`), which it does not touch.

- **Team:** CSC 470 students
- **Report:** [report/ASSIGNMENT4_REPORT.md](report/ASSIGNMENT4_REPORT.md)
- **Raw results:** [results/](results/)

## What runs

| Component | Where | Role |
|---|---|---|
| PostgreSQL 16 node **LHR** (Lahore head SOC) | 127.0.0.1:5441 | Owns the Lahore fragment. Publishes reference data and sanitized IOCs. Runs global reports through `postgres_fdw` and coordinates 2PC. |
| PostgreSQL 16 node **KHI** (Karachi) | 127.0.0.1:5442 | Owns the Karachi fragment and subscribes to Lahore. |
| PostgreSQL 16 node **DXB** (Dubai) | 127.0.0.1:5443 | Owns the Dubai fragment. Raw data stays local; other sites can read only sanitized views. |
| Neo4j 5.26 Community | bolt 127.0.0.1:7697 | Holds the incident, asset and IOC graph, fed by the transactional outbox. It is not the system of record. |

All components are portable binaries in `.tools/`, so no installer or admin rights are needed. Passwords are generated randomly into `.tools/secrets.env`. [setup/docker-compose.yml](setup/docker-compose.yml) is the Docker equivalent, but it was **not** run on the development machine.

## Data

Every alert carries one real flow record taken from the IDS datasets in `../data`:

- CICIDS2017 (`archive/`)
- CSE-CIC-IDS2018 (`archive (1)/`)
- UNSW-NB15 (`archive (2)/`)

The sampled flow pool has 446,205 flows. The dataset label supplies the ground truth (attack or benign) and the alert category. Everything else (tenants, assets, incidents, analysts, actions) is synthetic. It is generated with the fixed seed `47004`, so the data is the same on every run.

| Entity | Rows |
|---|---|
| Alert (JSONB payload) | 300,000 |
| Incident | 40,000 |
| Response action | 25,000 |
| Asset | 5,000 |
| Threat indicator | 60,000 |
| Audit log | 150,000 |
| Tenant | 40 |
| Analyst | 60 |
| Evidence + AI validation | 10,000 |
| Outbox event | 10,000 |
| Site | 3 |
| **Total core rows** | **600,103** |

## Run it (Windows, PowerShell, from this folder)

```powershell
powershell -ExecutionPolicy Bypass -File setup\install_tools.ps1   # PostgreSQL, JDK 21, Neo4j (~800 MB)
python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python -m src.cluster init        # initdb x3 + Neo4j password
.\.venv\Scripts\python -m src.run_all             # start, build + load, E01..E11 (~25 min)
.\.venv\Scripts\python -m src.cluster stop
```

You can also run steps on their own: `python -m src.build`, or `python -m experiments.e03_peak_load`, for example.

## Dashboard (web UI)

```powershell
.\.venv\Scripts\pip install fastapi==0.115.6 uvicorn==0.34.0   # once
.\.venv\Scripts\python -m dashboard.app                        # then open http://127.0.0.1:8050
```

The dashboard binds to localhost only. Its tabs:

- **Overview:** node status, row counts, live global KPIs over FDW, and alerts per hour.
- **Incidents:** search incidents per site. In the detail view you can claim an incident (or run an 8-analyst claim race), request containment (with an idempotency-key retry and cross-site coordination), approve it (the four-eyes rule is enforced), verify AI claims against evidence hashes, and read the hash-chained audit trail.
- **Ingest alerts:** send alerts through `ingest_alert()`, re-send one to show dedup, send a burst, and see latency.
- **Distribution:** replication status and a live lag probe, the Dubai residency probe, and the cross-site campaign join.
- **Threat graph:** Neo4j contents, IOCs shared across sites, blast radius, and an idempotent outbox relay.
- **Audit log:** verify the hash chain and search the log.
- **Experiment reports:** a headline plus full results for E01-E11, and the charts.
- **Cluster and runs:** start or stop any node (to try the what-ifs live) and run experiments with a live log.

Every action calls the same stored procedures as the experiments, so using the dashboard changes the data. That's fine for a demo, but run `python -m src.run_all` again before collecting final numbers.

## Layout

```
setup/        install_tools.ps1, docker-compose.yml (reference)
sql/          01_schema, 02_functions (procedures, triggers, views), 03_lahore_publisher, 04_indexes
src/          common, cluster (node control), datasets (flow pool), generate, build, run_all
experiments/  e01 query/index ... e11 Power BI exports + charts
results/      *.json measurements, powerbi/*.csv, charts/*.png
report/       ASSIGNMENT4_REPORT.md
```
