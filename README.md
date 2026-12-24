# CyberTron

**Adaptive home cyberattack detection & response.** Lightweight agents on your devices capture
network *flow metadata* (not payloads, so it keeps working with encrypted traffic) and ship it
to a cloud-hosted, multi-tenant console. The console scores every flow with a tiered detection
engine (hard rules → supervised ML → anomaly detection) and raises clear alerts.

Academic project — ECE Paris MSc Cybersecurity Management, proposal P2027-4, group G4.4.

## What you get (SaaS)

- **Public site**: landing, pricing, help docs, security, terms, privacy, live status page.
- **Self-serve accounts**: sign-up with email verification, password reset, change email/password,
  two-step sign-in (authenticator app + recovery codes), sign out everywhere.
- **Households**: share one home with family; roles owner / admin / view-only; invite by email.
- **Plans**: Free / Home / Family with device, history, member and webhook limits (showcase pricing,
  no payment provider; an operator changes plans in the admin view).
- **Alerts where you are**: instant email for serious warnings, daily or weekly summary, signed
  webhooks (HMAC-SHA256, SSRF-safe).
- **Mac and Windows app**: a normal app that shows your warnings and protects the computer with one
  button; uninstalls like any other app (`desktop/README.md`).
- **Trust**: activity (audit) log, download all your data, delete one device's data or the whole account,
  rate limits. GDPR records and operator checklist: `docs/GDPR.md`.
- **Operator admin**: households, plans, usage, disable accounts (`python -m app.admin promote <email>`).

- **Program and file watch (agent 0.4+)**: besides network flows, each device reports the programs
  it runs (parent, user, threads, open files, connections, with secrets in command lines masked) and
  changes to sensitive files (cron, systemd, SSH keys, passwd/sudoers, new executables in /tmp, new
  SUID files). The console flags reverse shells, miners, programs run from temporary folders,
  download-and-run, scanners, web servers starting shells and persistence. A model trained on
  the BETH honeypot dataset plus AWS lab runs backs this up, and each device learns which
  programs are normal for it. Turn it off per device with `--no-host`.

API and behaviour: `docs/CONTRACT.md` ("Phase 2 — SaaS", "Phase 3 — Host detection").

## Architecture

```
  Devices (anywhere)                                Cloud console (one host, Docker Compose)
 ┌───────────────────────┐                        ┌──────────────────────────────────────────────┐
 │ cybertron-agent       │   HTTPS, Bearer        │  Caddy (auto-HTTPS)                           │
 │  nfstream flow capture│   agent API key        │   ├─ /            → React dashboard (static)  │
 │  SQLite retry buffer  │ ─────────────────────▶ │   └─ /api/*, /install.sh, /downloads/* ─┐     │
 │  systemd service      │  POST /api/v1/ingest/  │                                         ▼     │
 └───────────────────────┘        batch           │  FastAPI API ──XADD──▶ Redis Stream           │
         ... many agents per user                 │   (auth, enroll,        │                     │
                                                  │    ingest, queries)     ▼                     │
 ┌───────────────────────┐                        │                   Scoring worker              │
 │ Browser (dashboard)   │ ─── HTTPS, JWT ──────▶ │                   Tier 1 rules → Tier 2 ML →  │
 └───────────────────────┘                        │                   Tier 3 anomaly              │
                                                  │                         │                     │
                                                  │  PostgreSQL ◀───────────┘ flows, alerts       │
                                                  └──────────────────────────────────────────────┘
```

Every row is scoped by `user_id` / `agent_id`: a user only ever sees their own agents, flows
and alerts. Agents are dumb sensors — all verdicts are made on the console. The interface
contract between components lives in [`docs/CONTRACT.md`](docs/CONTRACT.md).

## Quick start (local, 3 commands)

Requires Docker with the Compose plugin.

```bash
git clone https://github.com/SolidCode321/cybertron.git && cd cybertron
make env      # creates deploy/.env with random secrets
make up       # builds and starts postgres, redis, api, worker, web, mailpit
```

Open <http://localhost>, register, and click **Add device**. (Port 80 busy? Set `HTTP_PORT=8080` and
`PUBLIC_URL=http://localhost:8080` in `deploy/.env`, then open <http://localhost:8080>.) Other useful targets:
`make ps`, `make logs`, `make seed`, `make e2e`, `make down` (`make help` lists everything).

Email (verification, warning alerts, summaries): in dev every email lands in the local Mailpit inbox
(<http://localhost:8025>). `gen-env.sh` writes `SMTP_HOST=` (empty) for prod, so emails are only logged
until you set your provider's `SMTP_*` values in `deploy/.env` (see `deploy/.env.example`).

To see data without a real device, run a synthetic agent from the repo:

```bash
make dev-agent TOKEN=cte_...      # token from "Add device" in the dashboard
```

## Deploy to AWS in one command

From **AWS CloudShell** in the region of your choice:

```bash
git clone https://github.com/SolidCode321/cybertron.git && cd cybertron && ./deploy/aws/deploy.sh
```

This creates one EC2 instance (t3.small, Ubuntu 24.04, no SSH — SSM only) with an Elastic IP
and serves the console at `https://<ip-with-dashes>.sslip.io` with a Let's Encrypt certificate
(~5–8 min after the stack completes). Custom domain: `--domain console.example.com`. Cost is
roughly $20/month. Details, console-upload route, updates, backups and teardown:
[`deploy/aws/README.md`](deploy/aws/README.md).

Any other Ubuntu 22.04/24.04 server (any cloud or a VM) works with the same installer:

```bash
curl -fsSL https://raw.githubusercontent.com/SolidCode321/cybertron/main/deploy/bootstrap.sh \
  | sudo bash -s -- --domain console.example.com     # omit --domain to use <ip>.sslip.io
```

## Add a device

In the dashboard click **Add device**. It shows a one-time command (the enrollment token is
single-use and expires after 60 minutes):

```bash
curl -fsSL https://<your-console>/install.sh | sudo bash -s -- --console https://<your-console> --token cte_...
```

The installer sets up a self-contained Python in `/opt/cybertron`, enrolls the device (the token
is exchanged for a long-lived, revocable agent API key stored in `/etc/cybertron/agent.json`)
and starts the `cybertron-agent` systemd service. Revoke a device from the dashboard at any time.

### Supported agent platforms

| Platform | Status |
|---|---|
| **Ubuntu 24.04 LTS** (x86_64, arm64) | Primary target |
| **Debian 12** | Supported |
| Raspberry Pi OS | Not offered for now |
| macOS | Development only (`cybertron-agent run --synthetic`, or capture with sudo) |
| Anything with Docker | Containerised agent option |
| Windows | Deferred |

Why Linux first: nfstream and libpcap are most mature on Linux and ship manylinux wheels for
x86_64 and arm64; the agent runs as a **systemd** service under a dedicated `cybertron` user
with only the `CAP_NET_RAW`/`CAP_NET_ADMIN` capabilities instead of root; and it is the same OS
family as the planned Raspberry Pi appliance and its nftables-based enforcement, so the agent
we test now is the one that will later block traffic.

## Repository layout

```
console/   FastAPI API, worker, detection engine, Alembic migrations
agent/     cybertron-agent package, install.sh, systemd unit, Dockerfile
frontend/  React (Vite) dashboard
ml/        training pipeline on CIC-IDS2017 (Phase 1b)
benchmark/ scenario harness and results (Phase 1c)
deploy/    docker-compose.yml, Caddyfile, web.Dockerfile, gen-env.sh, bootstrap.sh, aws/
scripts/   e2e.sh (end-to-end test of a running stack)
docs/      CONTRACT.md (component interface), AWS.md
```

## Roadmap

- **Phase 1a — Backbone**: user auth, agent enrollment, batched ingest via Redis
  Streams, Postgres, Tier-1 rules (allow/deny + port-scan heuristics), dashboard, one-command
  local and AWS deployment, CI with end-to-end test.
- **Phase 1b — Detection + benchmark**: CIC-IDS2017 training (RandomForest/XGBoost +
  IsolationForest), Tier 2/3 on the console, rule promotion feedback loop, precision / recall /
  F1 / false-positive rate / latency report.
- **Phase 1c — Dashboard + scenarios**: richer dashboard, `benchmark/run_scenarios.sh`
  (nmap, hydra, hping3, beaconing, exfil, benign runs) auto-scored against alerts.
- **Phase 2 — SaaS**: households and roles, self-serve accounts with 2FA, plans and
  limits, email/webhook notifications, audit log, data export, admin view, public site and status.
- **Phase 3 — Host detection** *(current)*: process, thread and file monitoring on the agent
  (polling + real-time exec feed), host rules, host ML (BETH + lab), per-device program baseline,
  `benchmark/host_scenarios.sh` scored on AWS (`ml/reports/HOST_REPORT.md`).
- **Later**: active response (quarantine, DNS/SNI blocking — graduated and reversible),
  Raspberry Pi / OVA appliance, optional ESP32 Wi-Fi sensor.

## Security notes

- Only flow metadata leaves a device — never packet payloads.
- Passwords hashed with Argon2; dashboard uses short-lived JWTs; enrollment tokens are
  single-use and expiring; agent keys are stored hashed (sha256) and revocable.
- Strict tenant isolation on every query; another tenant's ids return 404.
- Postgres and Redis are never exposed outside the Docker network; Caddy terminates TLS and
  sets `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and HSTS.
- Secrets are generated per host by `deploy/gen-env.sh` and never committed; `ENV=prod`
  refuses a default `SECRET_KEY`. Set `ALLOW_REGISTRATION=false` once your account exists.
- Phase 1 agents are detection-only: they never modify traffic.
