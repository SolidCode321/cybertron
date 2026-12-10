# CyberTron — Build Plan

Detailed companion to `CLAUDE.md`. This is the agreed plan for the **agent-based Phase 1**
with a **cloud-hosted, multi-tenant console**. Build in the order below; keep the replicable
setup working at every step.

## 0. Goal of Phase 1
A runnable, self-benchmarking **agent prototype**: agents installed on devices (anywhere)
enrol under a user and stream flow logs to a cloud-hosted console that scores them with the
tiered detection engine and shows alerts. No Raspberry Pi, no inline enforcement yet.

## 1. Phase 1a — Backbone
**Console**
- FastAPI app; config via env; Postgres (SQLAlchemy models + Alembic migrations).
- Models: `User`, `Agent`, `Flow`/`Event`, `Alert`, `Rule` — all scoped by `user_id`/`agent_id`.
- Auth: user register/login (JWT, Argon2). Endpoints:
  - `POST /api/v1/auth/register`, `POST /api/v1/auth/login`
  - `POST /api/v1/agents/enroll` (enrollment token → agent API key)
  - `POST /api/v1/ingest` and `POST /api/v1/ingest/batch` (Bearer agent key)
  - `GET /api/v1/agents`, `GET /api/v1/alerts`
- Redis Streams: ingest writes flows to a stream; a worker consumes and scores.
**Agent** (`cybertron_agent`)
- nfstream capture → flow records (shared schema).
- Batching + local buffer + retry; ships to `/api/v1/ingest/batch` with agent key.
- `enroll` command (token → key, stored in config); systemd service.
- `install.sh` one-liner; Docker agent option.
**Replicable setup**
- `deploy/docker-compose.yml`: postgres, redis, api, worker, frontend, caddy.
- `.env.example`, `Makefile` (`make up/migrate/seed/dev/test`), pinned deps.
- GitHub Actions: lint + test + build.
**Done when:** a fresh machine runs `docker compose up`, a user registers, generates a token,
runs `install.sh` on another box, and flows appear in the console scoped to that user.

## 2. Phase 1b — Detection + benchmark
- Feature pipeline: flow record → model feature vector (match CIC-IDS2017 feature space).
- `ml/train.py`: load CIC-IDS2017, handle class imbalance (class_weight / SMOTE), train
  RandomForest/XGBoost + IsolationForest in one sklearn Pipeline, export `joblib` + metrics.
- Detection engine on the console: Tier 1 rules → Tier 2 ML → Tier 3 anomaly; precedence =
  known-good/bad rules are final, else flow down; emit `{verdict, confidence, reason}`.
- Feedback loop: confirmed detection → candidate Tier-1 rule.
- Benchmark report: precision/recall/F1, false-positive rate, confusion matrix, inference latency.

## 3. Phase 1c — Dashboard + scenario harness
- React (Vite) dashboard: login, device list, alerts feed, token generation, basic charts.
  Apply `frontend-design` + the ui-ux-pro-max approach.
- `benchmark/run_scenarios.sh`: launches attacks (nmap scan, hydra brute-force, hping3 DoS,
  beaconing script), logs each attack window to `attack_log.csv`, then joins against console
  alerts to auto-produce a per-scenario results table. Include BENIGN runs for FP rate.
- Adaptivity demo: novel attack → feedback/retrain → re-run → before/after plot.

## 4. Testing strategy (three layers)
1. Offline replay — CIC-IDS2017 PCAP/CSV, labelled ground truth, reproducible metrics.
2. Controlled lab — Docker/VM: attacker + victim(agent) + console; launch real attacks.
3. Semi-real — agent on own device; measure false-positive rate on genuine home traffic.
Scenario matrix rows (each with expected outcome + metric): port scan, brute force, DoS,
intrusion/exploit, botnet beaconing, exfil, novel/zero-day, benign-heavy, benign-IoT, mixed.

## 5. GitHub
Repo `cybertron` under `SolidCode321`. Build in Claude Code locally and let it create/push
with your machine's git auth (plan option B — no token handed over).

## 6. Dataset
CIC-IDS2017 "MachineLearningCSV" (~1 GB labelled flow features). Put under `ml/data/`
(gitignored). `train.py` points at it. Until it's present, pipeline runs on synthetic data.

## 7. Decisions / defaults locked
React dashboard · no MLflow in Phase 1 · PostgreSQL + Redis · nfstream (not Zeek) ·
agent is detection-only in Phase 1 · one detection engine on the console.

## First Claude Code prompt
> "Read CLAUDE.md and PLAN.md, then scaffold the monorepo and start Phase 1a. Set up the
> console (FastAPI + Postgres + Redis + Alembic), the agent package with enroll + nfstream
> capture + batched shipping, docker-compose, Makefile, and CI. Run it on synthetic flows
> end-to-end before we wire the real dataset."
