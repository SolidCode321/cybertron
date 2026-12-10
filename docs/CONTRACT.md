# CyberTron — Phase 1a Interface Contract

Single source of truth shared by `console/`, `agent/`, `frontend/`, `deploy/`. Change it here first.

## Network layout
- Public entry: **Caddy** (`web` service, ports 80/443). Routes:
  - `/api/*`, `/install.sh`, `/downloads/*` → `api:8000` (FastAPI)
  - everything else → static React build at `/srv/www` with SPA fallback to `/index.html`
- Internal services: `postgres:5432`, `redis:6379`, `api:8000`, `worker` (no port).

## Environment variables (console: api + worker)
| Var | Example | Notes |
|---|---|---|
| `ENV` | `prod` | `dev`/`prod`; prod refuses default SECRET_KEY |
| `DATABASE_URL` | `postgresql+psycopg://cybertron:<pw>@postgres:5432/cybertron` | psycopg3 driver |
| `REDIS_URL` | `redis://redis:6379/0` | |
| `SECRET_KEY` | 64 hex chars | JWT signing |
| `PUBLIC_URL` | `https://1-2-3-4.sslip.io` | used to build install commands |
| `ALLOW_REGISTRATION` | `true` | |
| `JWT_EXPIRE_MINUTES` | `720` | |
| `ENROLL_TOKEN_TTL_MINUTES` | `60` | |
| `AGENT_DIST_DIR` | `/srv/agent-dist` | holds `install.sh` + `cybertron-agent.tar.gz` |
Compose-only: `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `SITE_ADDRESS` (Caddy site, e.g. `1-2-3-4.sslip.io`, `console.example.com`, or `:80` for local HTTP), `HTTP_PORT`/`HTTPS_PORT` (host ports, default 80/443).
Optional console: `MODEL_DIR` (default `/srv/models`, Tier 2/3 artifacts), `LOG_LEVEL`, `SEED_EMAIL`/`SEED_PASSWORD`.

## Secrets / tokens
- Enrollment token: `cte_` + urlsafe(32). Single-use, expires after `ENROLL_TOKEN_TTL_MINUTES`. Stored as sha256.
- Agent API key: `ctk_` + urlsafe(32). Long-lived, revocable. Stored as sha256. Sent as `Authorization: Bearer ctk_...`.
- User JWT: HS256, `Authorization: Bearer <jwt>`.

## REST API (prefix `/api/v1`, JSON everywhere)
| Method & path | Auth | Body → Response |
|---|---|---|
| `GET /health` | none | → `{"status":"ok","db":true,"redis":true}` (503 if a dep is down) |
| `POST /auth/register` | none | `{email,password(min 8)}` → 201 `{id,email,created_at}`; 409 if exists; 403 if registration disabled |
| `POST /auth/login` | none | `{email,password}` → `{access_token,token_type:"bearer"}`; 401 bad creds |
| `GET /auth/me` | user | → `{id,email,created_at}` |
| `POST /agents/enrollment-tokens` | user | `{}` → 201 `{token,expires_at,install_command}` where install_command = `curl -fsSL {PUBLIC_URL}/install.sh \| sudo bash -s -- --console {PUBLIC_URL} --token {token}` |
| `POST /agents/enroll` | none (token in body) | `{token,name,hostname?,os?,agent_version?}` → 201 `{agent_id,api_key,ingest_url}`; 401 invalid/used/expired token |
| `GET /agents` | user | → `[{id,name,hostname,os,agent_version,key_prefix,created_at,last_seen_at,revoked_at,online}]` (`online` = last_seen within 120 s) |
| `DELETE /agents/{id}` | user | → 204, sets revoked_at (key stops working). 404 if not owner |
| `POST /ingest` | agent | one FlowRecord → 202 `{"accepted":1}` |
| `POST /ingest/batch` | agent | `{"flows":[FlowRecord, ...]}` (1..2000) → 202 `{"accepted":n}`; 401 bad/revoked key; 422 invalid; 503 if Redis down (agent must retry) |
| `GET /flows?limit=100&agent_id=` | user | → `[{id,agent_id,flow_start,flow_end,src_ip,src_port,dst_ip,dst_port,protocol,packets,bytes,duration_ms,application,server_name,verdict,confidence,reason}]` newest first, limit ≤ 500 |
| `GET /alerts?status=&limit=100` | user | → `[{id,agent_id,flow_id,created_at,severity,verdict,confidence,tier,reason,src_ip,dst_ip,dst_port,status}]` newest first |
| `PATCH /alerts/{id}` | user | `{status: open\|acknowledged\|resolved\|false_positive}` → alert |
| `GET /stats` | user | → `{agents,agents_online,flows_24h,alerts_open}` |
| `GET /install.sh` (no `/api/v1` prefix) | none | agent installer, `text/x-shellscript` |
| `GET /downloads/cybertron-agent.tar.gz` | none | agent source tarball; top-level dir `agent/` |

Tenant isolation: every user-auth endpoint filters by the caller's `user_id`; other tenants' ids → 404.

## FlowRecord (agent → console; the stable contract)
```json
{
  "flow_start_ms": 1733800000000, "flow_end_ms": 1733800001234,
  "src_ip": "192.168.1.10", "src_port": 51544, "dst_ip": "93.184.216.34", "dst_port": 443,
  "protocol": 6, "ip_version": 4, "src_mac": "aa:bb:cc:dd:ee:ff",
  "bidirectional_packets": 12, "bidirectional_bytes": 4200,
  "src2dst_packets": 6, "src2dst_bytes": 900, "dst2src_packets": 6, "dst2src_bytes": 3300,
  "duration_ms": 1234,
  "application_name": "TLS.Google", "requested_server_name": "example.com",
  "features": { "bidirectional_mean_ps": 350.0, "...": 0.0 }
}
```
Required: flow_start_ms, flow_end_ms, src_ip, src_port, dst_ip, dst_port, protocol, bidirectional_packets, bidirectional_bytes. Everything else optional. Unknown fields ignored. `features` = flat `{str: number}` of nfstream statistical features (used by Phase 1b ML).

## Ingest pipeline
API validates → `XADD cybertron:flows` (MAXLEN ~200000) fields `user_id`, `agent_id`, `flows` (JSON array) → worker (`python -m app.worker`, consumer group `scorers`) inserts `flows` rows, runs detection, writes `alerts` for verdict `malicious`/`suspicious`, `XACK`s.

## Detection output
`{verdict: benign|suspicious|malicious|unknown, confidence: 0..1, reason: str, tier: rules|ml|anomaly}`. Phase 1a ships Tier 1 only (user allow/deny rules + port-scan heuristics); Tier 2/3 are pluggable stubs for 1b.

## Agent on-device layout (native install)
- `/opt/cybertron/` — `bin/uv`, `python/` (uv-managed CPython 3.12), `venv/`, `src/agent/`
- `/etc/cybertron/agent.json` (root:cybertron 0640): `{console_url, api_key, agent_id, interface, verify_tls}`
- `/var/lib/cybertron/buffer.db` — SQLite retry buffer
- systemd unit `cybertron-agent.service`, user `cybertron`, `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`
- The agent drops flows to/from the console's own (ip, port) so its uploads are never shipped.
- CLI: `cybertron-agent enroll --console URL --token T [--name N] [--interface I] [--config PATH] [--insecure]`, `cybertron-agent run [--config PATH] [--synthetic] [--interface I]`, `cybertron-agent status`, `cybertron-agent --version`
