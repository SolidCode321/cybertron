# CLAUDE.md — CyberTron

> Project context for Claude Code. Auto-loaded every session. Read this and `PLAN.md`
> before doing anything, then continue from **Current status**.

## What CyberTron is
An **adaptive home cyberattack detection & response** system. Academic project (ECE Paris
MSc Cybersecurity Management, proposal **P2027-4**, group **G4.4**). It watches network
traffic with **AI-based packet (flow) analysis**, detects malicious/anomalous behaviour,
and responds with clear alerts and (later) active blocking. Owner GitHub: **SolidCode321**.

## Architecture (decided)
**Cloud-hosted, multi-tenant console + endpoint agents.** The console is NOT on the user's
LAN — it is hosted centrally. Agents install on user devices anywhere, enrol under a user
account, and ship flow logs to the console over HTTPS. A user only sees their own
agents/alerts (strict tenant isolation by `user_id` + `agent_id`).

```
 Agent (device, anywhere) --HTTPS/agent-key--> Cloud Console (API + detection + DB + dashboard)
 ...many agents under one user => that user's tenant
```

- **Capture:** flow features via **nfstream** (metadata, not payloads — encryption-resilient).
- **Detection engine (tiered, one brain on the console):**
  - Tier 1 — **hard rules** (known-good/bad, thresholds, allow-lists); final verdicts.
  - Tier 2 — **supervised ML** (RandomForest / XGBoost) for the uncertain cases.
  - Tier 3 — **anomaly** (Isolation Forest) for the novel.
  - Shared output `{verdict, confidence, reason}`. **Feedback loop:** confirmed detections
    are promoted into Tier-1 rules = the "adaptive" behaviour.
  - Train in the cloud, run inference on the console.
- **Response (LATER phase; Phase 1 agent is detection-only):** quarantine (nftables MAC/IP,
  VLAN), website block (DNS sinkhole / SNI / IP); graduated (log→alert→block→isolate),
  reversible, audited; never auto-block gateway/DNS; decide fail-open vs fail-closed.
- **Hardware (later):** Raspberry Pi / OVA appliance form. **ESP32** is only an optional
  Wi-Fi sensor (deauth/rogue-AP), never the brain.

## Tech stack
**Console:** Python + **FastAPI**; **PostgreSQL** + SQLAlchemy + Alembic; **Redis Streams**
ingestion buffer + background scoring worker; **JWT** user auth + **Argon2** password hashing;
agent **enrollment tokens → per-agent API keys**; detection = scikit-learn / XGBoost +
IsolationForest + a Python rules tier; **React (Vite)** dashboard; **Caddy** (auto-HTTPS)
reverse proxy.
**Agent:** Python package `cybertron-agent` using nfstream; batched HTTPS shipping with
**local buffer + retry**; runs as a **systemd** service; one-line `install.sh` that enrols
with a token; Dockerised agent option.
**ML:** offline training on **CIC-IDS2017** (MachineLearningCSV, ~1 GB); versioned model
artifacts loaded by the console. MLflow is OPTIONAL and **left out of Phase 1**.

## Replicability (hard requirement)
- Console: `docker compose up` → Postgres + Redis + API + worker + frontend + Caddy;
  `.env.example`→`.env`, `make migrate`, `make seed`.
- Agent: `curl -sSL <console>/install.sh | bash -s -- --console <url> --token <enroll>`
  sets up venv, installs, enrols, registers systemd service.
- Pinned deps (lockfiles), **Makefile**, **GitHub Actions** CI (lint, test, build images).

## Enrollment flow
register/login → user generates short-lived **enrollment token** → `install.sh` calls
`POST /api/v1/agents/enroll` → console creates agent under user, returns long-lived
**agent API key** → agent streams flows to `POST /api/v1/ingest` with `Bearer <key>`.

## Repo layout (monorepo)
```
console/   FastAPI + detection engine (app/{api,core,models,detection,ingest,ml}, alembic/)
agent/     cybertron_agent/, install.sh, cybertron-agent.service, Dockerfile
frontend/  React (Vite) dashboard
ml/        training, feature pipeline, dataset loaders (train.py)
benchmark/ scenario harness (run_scenarios.sh), attack drivers, results
deploy/    docker-compose.yml, Caddy, .env.example
docs/  .github/workflows/  Makefile  README.md
```

## Conventions
- One detection engine on the console; agents are dumb sensors (no local verdicts).
- Flow-record schema is the stable contract; transport underneath is swappable.
- Multi-tenant: every row scoped by `user_id`/`agent_id`.
- Keep Phase 1 agent **detection-only**; enforcement is a later phase.
- Defaults locked: React dashboard · no MLflow in Phase 1 · Postgres+Redis · nfstream (not Zeek).

## Current status
**Desktop app + GDPR (2026-12-24):** `desktop/` = thin Mac (Swift/WKWebView) and Windows (C#/WebView2) window on
the dashboard that runs the bundled agent installer; Google sign-in goes through the browser and a
`cybertron://sso` link; built by `.github/workflows/desktop.yml` into the `desktop` pre-release. Agent 0.10.0
adds `unenroll`. Erase device, full export, `docs/GDPR.md` (operator checklist still open: controller
details, Sydney hosting).

**Phase 3 host detection (2026-12-19):** agent 0.4.0 adds psutil process polling (5 s) + Linux
proc-connector exec feed + file-integrity watch + flow→process attribution (`--no-host` to disable;
unit has CAP_SYS_PTRACE/CAP_DAC_READ_SEARCH). Console: `POST /ingest/host` → `ct:host` → host tiers
(rules → host_ml → per-agent baseline), migration 0012, Programs list, mark-as-normal. ML:
`ml/cybertron_ml/host_features.py` (v2, shared), BETH adapter (Kaggle, data in ~/dev/data/beth, not
in git), `train_host` with lab JSONL; scenarios `benchmark/host_scenarios.sh` + `score_host.py`.
Spec: docs/CONTRACT.md "Phase 3". Domain is cybertron-home.duckdns.org (sslip still works).

**Phase 2 SaaS (2026-12-18):** households (owner/admin/viewer; tenant = owner's user id), self-serve
sign-up + email verification + reset + TOTP 2FA, plans Free/Home/Family (showcase, no payments;
admin sets plan), email/webhook alerts + digests (worker notifier thread), audit log, GDPR export,
operator admin, public site (#/ landing, pricing, docs, security, terms, privacy, status), Mailpit in
compose. Spec: docs/CONTRACT.md "Phase 2 — SaaS". Raspberry Pi not offered for now.

**Phase 1b done (2026-12-10).** Repo: github.com/SolidCode321/cybertron (public). CI green.
- Live console: https://3-106-46-241.sslip.io (EC2 t3.medium, **ap-southeast-2**), model
  `2026.12.10-1` loaded; agent device `aws-agent-1` (EC2 t3.small, agent 0.2.0, systemd).
- ML: `ml/` package `cybertron_ml` — shared 42-feature space (`features.py`, single source of
  truth for training + console), RandomForest (Tier 2) + IsolationForest (Tier 3), report in
  `ml/reports/REPORT.md` (incl. live validation). Model shipped as GitHub Release asset
  `cybertron-model.tar.gz`; consoles fetch it via `deploy/fetch-model.sh` (bootstrap runs it).
- Console: cascade rules → ML → anomaly, batch scoring, alert aggregation (anomaly alerts low,
  1 per source per 15 min), rules API + promote-alert-to-rule (feedback loop), `GET /model`.
- Key finding: classifier 0% FP on live traffic; anomaly tier 11.4% FP (domain shift).
- API contract: `docs/CONTRACT.md`. ML pins must match between ml/ and console/.
- **Next: Phase 1c** — per-device adaptive anomaly baseline, `benchmark/run_scenarios.sh`
  (nmap/hydra/hping3/beaconing, attack_log.csv auto-scoring), dashboard design pass (use the
  installed UI/UX skills; ask the user design questions), optional Friday-PCAP nfstream model.


**Phase 4 (2026-12-19): automated analyst.** Alerts are grouped into incidents (ATT&CK-mapped), L1 triage
(rules + small model, auto-closes only high-confidence benign), plain-English L2 reports, free intel feeds
(Feodo/FireHOL/Spamhaus), and one-click reversible response run by agent 0.5.0 (stop program, quarantine,
block/unblock address). No paid AI APIs. Pilot numbers in `ml/reports/HOST_REPORT.md` (blind test 7/15 caught).
Next: rules for the blind-test gaps (systemd timers, LD_PRELOAD, masquerading, credential hunting).

## Decisions made during 1a
- **Agent OS:** Linux first — Ubuntu 24.04 LTS / Debian 12 / Raspberry Pi OS (x86_64+arm64);
  systemd, non-root user with CAP_NET_RAW+CAP_NET_ADMIN; uv-managed Python 3.12 in
  /opt/cybertron. macOS = dev only; Docker mode for others; Windows deferred.
- **Agent package is served by the console** (`/install.sh`, `/downloads/cybertron-agent.tar.gz`),
  so installs don't depend on GitHub. Agent drops its own traffic to the console.
- **AWS hosting:** one EC2 (t3.small, Ubuntu 24.04) via CloudFormation
  (`deploy/aws/cybertron-console.yaml`, `deploy/aws/deploy.sh` from CloudShell) running the
  compose stack; Caddy auto-HTTPS on `<ip>.sslip.io` or a custom domain; no SSH (SSM only);
  AMI pinned at create so updates never replace the server. `deploy/bootstrap.sh` works on
  any Ubuntu host.
- Caddy + built frontend = one `web` service (no separate frontend container).
- Host ports configurable (`HTTP_PORT`/`HTTPS_PORT` in deploy/.env); locally use 8080 if 80 busy.

## Build phases
- **1a — Backbone:** console skeleton (user auth, agent enroll, ingest, Postgres) + agent
  (capture, enroll, ship). Goal: an agent anywhere talking to the cloud console. Replicable
  setup (docker-compose + install.sh) built in from the start.
- **1b — Detection + benchmark:** tiered engine + training on CIC-IDS2017 + metrics
  (precision/recall/F1, false-positive rate, confusion matrix, latency).
- **1c — Dashboard + scenarios:** React dashboard (login, devices, alerts) + `run_scenarios.sh`
  real-world test harness.

## Benchmark & testing
- Offline replay of CIC-IDS2017 (labelled ground truth) = reproducible metrics backbone.
- Controlled lab (Docker/VM): attacker + victim(agent) + console; launch real attacks.
- Semi-real: agent on own device for false-positive rate on genuine traffic.
- Scenario matrix: port scan (nmap), brute force (hydra), DoS (hping3), intrusion, beaconing,
  exfil, novel/zero-day, plus BENIGN/FP tests. Log each attack's time → auto-score vs alerts.
- Adaptivity test: run a novel attack → retrain/feedback → re-run → show improvement.

## Plugins to enable in Claude Code
`/plugin marketplace add bencium/bencium-marketplace` ·
`/plugin marketplace add nextlevelbuilder/ui-ux-pro-max-skill` · then `/plugin install`.
Also the Anthropic `frontend-design` skill for the dashboard.

## Related work (for the report / positioning)
Closest research: **SunBlock** (cloudless IoT IPS, ML + active blocking). Also Firewalla,
and open-source NIDS (ate329/ids, AutoZeekWatch, CIC-IDS2017 ML repos). Differentiators:
hybrid rule+ML with rule promotion, cloud console + multi-tenant agents, integrated
enforcement, transparent/open design.
