# Sentinel AI — Autonomous Cybersecurity Operations Platform

**Live demo:** https://sentinel-ai-production-e8833d8e.up.railway.app/

A working security-operations-centre (SOC) demo that ingests security events,
detects anomalies with machine learning, classifies threats, scores risk with an
explainable breakdown, auto-creates triageable incidents, and answers questions
from a local retrieval-based knowledge base.

**All data is synthetic and all detection is local.** There are no external
threat-intel feeds, no API keys to third-party services, and the attack
simulation never touches a real network or runs a real attack.

## What it does

- **Ingest** security events via JSON API, JSON/CSV file upload, or the built-in
  synthetic log generator (`scripts/generate_synthetic_logs.py`).
- **Detect anomalies** with an IsolationForest trained on normal synthetic
  traffic only (one-class), over `log(bytes)`, failed logins, hour, port,
  port rarity and event-type features.
- **Classify threats** with LogisticRegression (`brute_force`, `exfiltration`,
  `port_scan`, `off_hours_access`, `normal`) trained on labelled synthetic data.
- **Score risk 0–100** with an explainable breakdown: anomaly points (max 30)
  + model-threat points (max 40) + rule points (15 per fired rule, max 30).
- **Rule engine** (transparent, auditable): R1 ≥5 failed logins, R2 bytes
  > 5,000,000, R3 unusual port, R4 off-hours, R5 failed logins + unusual port.
- **Incidents**: high-risk events (risk ≥ 70) auto-create incidents, deduplicated
  by `source_ip + threat type` within 6 hours; triage workflow
  open → investigating → contained → resolved, with assignee, notes and a
  full audit trail in the database.
- **AI security assistant**: TF-IDF retrieval over `data/threat_kb.json`
  (MITRE-style tactics, labelled as simplified educational mappings). Every
  answer cites KB entry IDs and lists mitigations. **Retrieval-based, not a
  generative LLM.**
- **Attack simulation (synthetic only)**: generates a labelled attack sequence
  (brute force / exfiltration / port scan) from the documentation IP
  `203.0.113.99` into the event store and shows how detection responds.
- **Live feed**: `POST /api/feed/tick` generates fresh synthetic events and
  `GET /api/feed?since_id=` polls for new ones; the dashboard auto-polls.
- **Dashboard**: static HTML/CSS/JS served by FastAPI; every button calls a
  real endpoint; charts render from `/api/stats` only.

## Architecture

```mermaid
flowchart LR
    UI[Static dashboard<br/>HTML/CSS/JS] --> API[FastAPI<br/>app/main.py]
    API --> DET[Detection<br/>IsolationForest +<br/>LogisticRegression]
    API --> RULES[Rule engine R1-R5]
    API --> KB[Assistant<br/>TF-IDF over threat_kb.json]
    API --> DB[(SQLite<br/>SQLAlchemy)]
    GEN[Synthetic generator<br/>scripts/] --> API
    SIM[Simulation endpoint<br/>synthetic only] --> API
```

## Quick start (local)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # dev-only API key inside; change it before sharing
uvicorn app.main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000  — the dashboard sends X-API-Key: dev-key-change-me
```

## Docker

```bash
docker compose up --build
# open http://127.0.0.1:8000
```

Set `SENTINEL_API_KEY` in the environment to change the key (the frontend
currently sends the dev default — update `static/app.js` if you change it).

## API

All `/api/*` endpoints require header `X-API-Key: <key>` (`/health` is public).
Interactive docs: `/docs`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Liveness |
| GET | `/api/stats` | Counts, risk distribution, label breakdown |
| GET | `/api/events?limit&min_risk&predicted_label&source_ip` | List events |
| POST | `/api/events` | Add JSON events (1–1000, validated) |
| POST | `/api/events/upload` | Upload `.json` or `.csv` events |
| POST | `/api/events/generate?count&seed` | Store synthetic events |
| POST | `/api/detect` | Score unscored events, auto-create incidents |
| GET | `/api/feed?since_id` | Poll new events |
| POST | `/api/feed/tick?count` | Generate + score fresh synthetic events |
| POST | `/api/simulate` | Synthetic attack sequence (never a real attack) |
| GET/PATCH | `/api/incidents`, `/api/incidents/{id}` | List / triage (audit trail included) |
| POST | `/api/assistant/ask` | Retrieval-based Q&A with KB citations |

## How detection works

1. Models are trained once (cached) on 800 labelled synthetic events
   (`app/detection.py:get_models`, seed 123).
2. Each event is featurised, scored by IsolationForest (anomaly 0–1) and
   LogisticRegression (predicted label + probability).
3. Rules R1–R5 fire transparently and are stored per event.
4. Risk = 30·anomaly + 40·threat-probability + 15·(rules, max 2), capped at 100.
5. Risk ≥ 70 creates/links an incident.

On the synthetic data, brute-force simulations average risk ≈ 72 and
exfiltration ≈ 85, while ordinary traffic averages ≈ 28 — but these numbers
describe the synthetic distribution only, not real-world accuracy.

## Synthetic data & simulation disclaimers

- `data/sample_events.json` (200 events) and everything produced by
  `scripts/generate_synthetic_logs.py` is **labelled synthetic data** with
  injected patterns; it is not real log data.
- The simulation endpoint only writes synthetic rows to the local database.
  It performs no network scanning, no login attempts and no real attack.
- MITRE ATT&CK references in `data/threat_kb.json` are simplified
  educational mappings, not an authoritative MITRE dataset.

## Tests

```bash
python -m pytest -q   # 12 tests
```

Covered: health, auth, event-upload validation (JSON + CSV), rule engine,
anomaly detection, classification, risk scoring, incident creation +
deduplication, triage workflow + audit trail, assistant citations, and the
synthetic-only simulation guarantee.

## Limitations & future improvements

- **Not production security tooling.** No real threat intelligence, no
  endpoint agents, no real log sources (syslog/SIEM), and the dev API key is
  not a real authentication system — use proper auth (OAuth/JWT) before any
  shared deployment.
- Detection is only as good as the synthetic distribution it was trained on;
  it has not been evaluated on real traffic and will misclassify real attacks.
- SQLite is a single-file store; a production SOC would use PostgreSQL and a
  streaming pipeline (Kafka/Redis).
- No user accounts, RBAC, or per-tenant isolation; incidents are shared.
- The assistant is retrieval-only — it cannot reason about novel threats.
- Docker image build was not run in this environment (config provided).
- Future: PostgreSQL + Alembic migrations, real SIEM ingestion, model
  evaluation dashboard (precision/recall on a held-out set), alerting
  (email/webhook), and RBAC.
