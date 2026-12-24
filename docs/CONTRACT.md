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
Optional console: `MODEL_DIR` (default `/srv/models`, Tier 2/3 artifacts), `LOG_LEVEL`, `SEED_EMAIL`/`SEED_PASSWORD`,
`TRUSTED_PROXIES` (see "Rate limiting"), `FLOW_MAX_DELIVERIES` (default 5) / `FLOW_DEAD_LETTER_STREAM`
(default `cybertron:flows:dead`, see "Ingest pipeline").

## Secrets / tokens
- Enrollment token: `cte_` + urlsafe(32). Single-use, expires after `ENROLL_TOKEN_TTL_MINUTES`. Stored as sha256.
- Agent API key: `ctk_` + urlsafe(32). Long-lived, revocable. Stored as sha256. Sent as `Authorization: Bearer ctk_...`.
- User JWT: HS256, `Authorization: Bearer <jwt>`. Claims: `sub` (user id), `typ:"user"`, `jti`
  (random, unique per token), `tv` (the user's `token_version` at issue time), `iat`, `exp`. Tokens
  missing `jti`/`tv` are refused (see "Session revocation").

## REST API (prefix `/api/v1`, JSON everywhere)
| Method & path | Auth | Body → Response |
|---|---|---|
| `GET /health` | none | → `{"status":"ok","db":true,"redis":true}` (503 if a dep is down) |
| `POST /auth/register` | none | `{email,password}` → 201 `{id,email,created_at}`; 409 if exists; 403 if registration disabled; 422 `{"detail":"password_too_short\|password_too_long\|password_is_email\|password_too_common"}` (see "Password policy") |
| `POST /auth/login` | none | `{email,password}` → `{access_token,token_type:"bearer"}`; 401 bad creds |
| `GET /auth/me` | user | → `{id,email,created_at}` |
| `POST /auth/logout` | optional | → 204; revokes the presented token, clears the cookie (see "Session revocation") |
| `POST /auth/logout-all` | user | → 204; invalidates every token of the user, clears the cookie |
| `POST /agents/enrollment-tokens` | user | `{}` → 201 `{token,expires_at,install_command,install_commands,app_downloads}` where install_command = `curl -fsSL {PUBLIC_URL}/install.sh \| sudo bash -s -- --console {PUBLIC_URL} --token {token}` and install_commands = `{linux, macos, windows}` (macOS = install_command; windows = `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; & ([scriptblock]::Create((irm {PUBLIC_URL}/install.ps1))) -Console {PUBLIC_URL} -Token {token}`) |
| `POST /agents/enroll` | none (token in body) | `{token,name,hostname?,os?,agent_version?}` → 201 `{agent_id,api_key,ingest_url}`; 401 invalid/used/expired token |
| `GET /agents` | user | → `[{id,name,hostname,os,agent_version,key_prefix,created_at,last_seen_at,revoked_at,online}]` (`online` = last_seen within 180 s; agents heartbeat every 60 s) |
| `DELETE /agents/{id}` | user | → 204, sets revoked_at (key stops working). 404 if not owner. `?erase=true` deletes the device and everything it recorded (audit `device_erased`) |
| `POST /agents/unenroll` | agent | → 204, the device removes itself (uninstall); audit `device_removed` |
| `POST /ingest` | agent | one FlowRecord → 202 `{"accepted":1}` |
| `POST /ingest/batch` | agent | `{"flows":[FlowRecord, ...]}` (1..2000) → 202 `{"accepted":n}`; 401 bad/revoked key; 422 invalid; 503 + `Retry-After: 30` if Redis is down **or full** (`maxmemory` reached, CT3-03) — the agent keeps the batch and retries |
| `GET /flows?limit=100&agent_id=` | user | → `[{id,agent_id,flow_start,flow_end,src_ip,src_port,dst_ip,dst_port,protocol,packets,bytes,duration_ms,application,server_name,resolved_host,verdict,confidence,reason,tier,allowed_by_rule}]` newest first, limit ≤ 500 (`resolved_host` = reverse-DNS name of `dst_ip` when a web flow (port 80/443/8080/8443) carried no `server_name`, resolved on the console best-effort (cached, bounded, short deadline), null otherwise; `tier` = `rules\|ml\|anomaly` that decided the verdict, null if none; `allowed_by_rule` = an allow rule matched, see round 3) |
| `GET /alerts?status=&limit=100` | user | → `[{id,agent_id,flow_id,created_at,severity,verdict,confidence,tier,reason,src_ip,dst_ip,dst_port,status}]` newest first |
| `PATCH /alerts/{id}` | user | `{status: open\|acknowledged\|resolved\|false_positive}` → alert |
| `GET /stats` | user | → `{agents,agents_online,flows_24h,alerts_open}` |
| `GET /install.sh` (no `/api/v1` prefix) | none | agent installer (Linux + macOS), `text/x-shellscript` |
| `GET /install.ps1` (no `/api/v1` prefix) | none | Windows agent installer, `text/plain` |
| `GET /downloads/cybertron-agent.tar.gz` | none | agent source tarball; top-level dir `agent/` |
| `GET /downloads/agent-version.txt` | none | `text/plain` `X.Y.Z\n`: `__version__` read from the served tarball's `agent/cybertron_agent/__init__.py`; 404 if absent/unreadable. Polled hourly by each agent's updater, which re-runs the installer when it differs from the installed version |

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

Value bounds (422 otherwise — security round 1, CT-01): every number must be finite (`NaN`,
`Infinity`, `1e999` are rejected, also inside `features`); `flow_start_ms`/`flow_end_ms` are epoch
ms between 2000-01-01T00:00:00Z and now + 1 day; ports 0–65535; `protocol`/`ip_version` 0–255;
packet/byte counts and `duration_ms` 0 … 2^53−1; `features` has at most 256 entries with keys of
1–64 characters; strings and feature names must not contain NUL (`\u0000`, unstorable in
Postgres text). The 422 body is the usual validation-error list (non-finite inputs are echoed as
strings). `application_name` / `requested_server_name` are **sanitised**, not rejected (security
round 2, CT2-02): C0/C1 control characters and Unicode bidi controls are stripped (see "Untrusted
strings"), so one odd SNI never drops a batch.

## Ingest pipeline
API validates → `XADD cybertron:flows` (MAXLEN ~200000; Redis `--maxmemory ${REDIS_MAXMEMORY:-256mb}` + `noeviction`) fields `user_id`, `agent_id`, `flows` (strict JSON array, `allow_nan=False`) → worker (`python -m app.worker`, consumer group `scorers`) inserts `flows` rows, runs detection, writes `alerts` for verdict `malicious`/`suspicious` (unless `allowed_by_rule`), then `XACK` + `XDEL`s the entry (round 3: the stream holds only the unprocessed backlog).

Poison-message handling (CT-01): the worker re-validates every record against FlowRecord and
skips (and logs/counts) invalid ones instead of failing the message. A message whose processing
still raises is rolled back and retried; after `FLOW_MAX_DELIVERIES` (5) attempts (counted in
memory and via the XPENDING delivery count) it is `XADD`ed to the dead-letter stream
`cybertron:flows:dead` (MAXLEN ~10000; fields `entry_id`, `user_id`, `agent_id`, `error`,
`attempts`, `failed_at`, `flows` = original payload) and `XACK`ed, logged at ERROR. Later
messages keep being processed. A database outage (the DB does not answer `SELECT 1`) is not
counted against a message: everything stays pending until the database is back.

## Detection output
`{verdict: benign|suspicious|malicious|unknown, confidence: 0..1, reason: str, tier: rules|ml|anomaly}`. Phase 1a ships Tier 1 only (user allow/deny rules + port-scan heuristics); Tier 2/3 are pluggable stubs for 1b.

## Agent on-device layout (native install)
- `/opt/cybertron/` — `bin/uv`, `python/` (uv-managed CPython 3.12), `venv/`, `src/agent/`
- `/etc/cybertron/agent.json` (root:cybertron 0640): `{console_url, api_key, agent_id, interface, verify_tls}`
- `/var/lib/cybertron/buffer.db` — SQLite retry buffer
- systemd unit `cybertron-agent.service`, user `cybertron`, `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`
- The agent drops flows to/from the console's own (ip, port) so its uploads are never shipped.
- CLI: `cybertron-agent enroll --console URL --token T [--name N] [--interface I] [--config PATH] [--insecure]`, `cybertron-agent run [--config PATH] [--synthetic] [--interface I]`, `cybertron-agent status`, `cybertron-agent --version`

---

# Phase 1b additions — detection engine, models, feedback loop

## Shared feature space
`ml/cybertron_ml/features.py` (package `cybertron-ml`, dir `ml/`) is the single source of truth:
`FEATURES` (42 names, `FEATURE_VERSION="1"`), `from_flow_record(rec)` / `from_flow_records(recs)`
for live agent FlowRecords, `from_cic_frame(df)` for CIC-IDS2017, `LABEL_FAMILY`, `FAMILIES`,
`NOVEL_LABELS`, `normalize_label`. Canonical units: microseconds + payload bytes.
The agent runs nfstream with `accounting_mode=3` (payload bytes) to match CICFlowMeter.

## Pinned ML versions (training and console MUST match — joblib artifacts)
`numpy==2.5.5 pandas==3.1.2 scikit-learn==1.10.0 xgboost==3.4.1 joblib==1.6.0 matplotlib==3.11.2`
(console needs numpy, scikit-learn, xgboost, joblib; pandas/matplotlib are training-only).

## Model artifacts (`MODEL_DIR`, default `/srv/models`)
```
classifier.joblib   supervised family classifier: predict_proba(X: ndarray[n,42]) -> [n, len(classes)]
anomaly.joblib      anomaly detector trained on BENIGN only: score_samples(X) -> [n] (higher = more normal)
model_card.json     metadata, see below
```
`model_card.json`:
```json
{
  "model_version": "2026.12.10-1",
  "feature_version": "1",
  "features": ["duration_us", "..."],
  "classes": ["BENIGN", "Bot", "BruteForce", "DDoS", "DoS", "PortScan", "WebAttack"],
  "classifier": "xgboost | random_forest",
  "thresholds": {"malicious": 0.90, "suspicious": 0.60, "anomaly_score": -0.12},
  "dataset": "CIC-IDS2017 TrafficLabelling",
  "trained_at": "ISO-8601",
  "metrics": {"macro_f1": 0.0, "attack_recall": 0.0, "benign_fpr": 0.0, "novel_detection_rate": 0.0}
}
```
The console refuses (logs an error, runs rules-only) if `feature_version` != its own or
`features` differs from `cybertron_ml.features.FEATURES`. Inputs are built ONLY with
`cybertron_ml.features.from_flow_records` — never re-implement feature extraction.

## Engine cascade (console, per flow; batch-vectorised in the worker)
1. **Tier 1 rules**: deny → malicious final; scan heuristics → suspicious. **Allow is not final** (round 3, CT3-01): the flow continues through scan heuristics, Tier 2 and Tier 3 and keeps its real verdict, `allowed_by_rule=true`, and never alerts. Deny beats allow.
2. **Tier 2 classifier** (if loaded): top class `c`, probability `p`.
   - `c != BENIGN` and `p >= thresholds.malicious` → `malicious`, reason `"ML: <c> (p=0.97)"`.
   - `c != BENIGN` and `p >= thresholds.suspicious` → `suspicious`, reason `"ML: possible <c> (p=0.71)"`.
   - otherwise continue (benign or uncertain).
3. **Tier 3 anomaly** (if loaded): `score < thresholds.anomaly_score` → `suspicious`, tier `anomaly`,
   reason `"Anomaly: unlike normal traffic (score=-0.31)"`.
4. Nothing fired → `benign` with confidence `p(BENIGN)` from Tier 2 (tier `ml`); if no models
   are loaded → `unknown` as in 1a.
Tier-1 deny/scan verdicts are final; the cascade never downgrades them.

## Alert aggregation (prevents alert floods)
Flows always get their verdict. Alerts are deduplicated: at most one alert per
`(agent_id, src_ip, dst_ip, tier, family-or-rule)` per 5 minutes (the scan heuristic keeps its
own cooldown). Severity: malicious → high, suspicious → medium.
**Anomaly-tier alerts** (weak signals) are grouped more coarsely — at most one per
`(agent_id, src_ip)` per 15 minutes whatever the destination — and get severity **low**.
Since M2 they also need ≥ 2 flagged flows within 5 min to open (Phase 1c-c "Anomaly alert gate").

## Feedback loop / rules API (prefix `/api/v1`, user auth, tenant-scoped)
| Method & path | Body → Response |
|---|---|
| `GET /rules` | → `[{id, action, field, value, reason, source, enabled, created_at, global}]` (own + global; global read-only) |
| `POST /rules` | `{action: allow\|deny, field: dst_ip\|src_ip\|dst_port\|server_name, value, reason?}` → 201 rule (`source="manual"`) ; 422 invalid value (IP/CIDR, port 0-65535, domain or `*.domain`); 422 `{"detail":"rule_too_broad"}` for an over-broad **allow** (see round 3) |
| `PATCH /rules/{id}` | `{enabled: bool}` → rule (own only, else 404) |
| `DELETE /rules/{id}` | → 204 (own only, else 404) |
| `POST /alerts/{id}/promote` | `{action: deny\|allow, field?: dst_ip\|src_ip\|server_name}` (default field: `dst_ip` for deny, `dst_ip` for allow) → 201 `{rule, alert}`. Creates a rule with `source="promoted"` and reason `"Promoted from alert <id>: <alert reason>"`; sets the alert status to `resolved` (deny) or `false_positive` (allow). 409 if the same rule already exists. 422 `{"detail":"rule_too_broad"}` for an over-broad allow. |
| `GET /model` | → `{loaded: bool, model_version?, classifier?, classes?, thresholds?, metrics?, trained_at?, artifacts?: {file: sha256}}` (no auth needed beyond user). `artifacts` = sha256 of each artifact file found in `MODEL_DIR`, computed before unpickling and also logged at startup (CT-05). |

## Model distribution
Trained artifacts are published as a GitHub Release asset `cybertron-model.tar.gz`
(contains the three files at the archive root) on `SolidCode321/cybertron`.
`deploy/fetch-model.sh [--tag TAG]` downloads `releases/latest/download/cybertron-model.tar.gz`
(or the given tag) into `deploy/models/`; compose bind-mounts `./models:/srv/models:ro` into
`api` and `worker`. `bootstrap.sh` runs it (non-fatal if no release exists yet).
`make model-fetch` = fetch + restart worker/api. Model is loaded at process start.

---

# Phase 1c-a additions — plain-language UX support, device-scoped rules, agent IPs

Target audience is **non-technical home users**. The console exposes structured facts; all
human wording lives in the dashboard (so copy can change without backend changes).

## Alert `kind` (new column, machine-readable category)
`alerts.kind` String(32), nullable for old rows. Set by the engine:
| Source of the verdict | `kind` |
|---|---|
| Tier-1 scan heuristic, vertical (one target, many ports) | `port_scan` |
| Tier-1 scan heuristic, horizontal (many hosts, one port) | `network_sweep` |
| Tier-1 user/global **deny** rule | `flagged_by_rule` |
| Tier-2 ML family `PortScan` / `DoS` / `DDoS` / `BruteForce` / `WebAttack` / `Bot` | `port_scan` / `dos` / `ddos` / `brute_force` / `web_attack` / `botnet` |
| Tier-3 anomaly | `unusual_activity` |
| Tier-1b behaviour: brute force / beaconing / DNS tunnelling / exfiltration (see "Model-improvement loop") | `brute_force` / `botnet` / `dns_tunnel` / `exfiltration` |
`GET /alerts` rows add `kind`. `flows` do not get a kind (they keep `verdict`, `tier`, `reason`).

## Agent IPs (heartbeat)
- `agents.ips` JSON list of strings (nullable). `GET /agents` rows add `ips: [..]` (empty list if unknown).
- `POST /api/v1/agents/heartbeat` (agent bearer key) body
  `{hostname?, os?, agent_version?, ips: [str] (≤ 32, each a valid IP), capture?}` → 200 `{"ok": true}`;
  updates `ips`, `hostname`, `os`, `agent_version`, `last_seen_at`. 401 bad/revoked key, 422 invalid.
- `capture` (agent 0.8.0, optional, kept when omitted): `{flows?, exec?, fix_path?}` sanitised
  strings (≤ 32, path ≤ 512); unknown keys dropped. Stored in `agents.capture` (migration 0014)
  and returned on `GET /agents` rows as `capture: {}`. `flows`: `packets` (nfstream) |
  `conntable` | `conntable+firewall_log`; `exec`: `kernel` | `audit_log` | `eslogger` | `polling`.
  The agent re-sends within 30 s when it changes. Flow records may carry `"capture": "wfp"`
  (Windows firewall log, zero-length, `blocked: true` for 5157) or `"conntable"`; detection uses
  both fields (sizes are missing, not small), they are not stored.
- The agent sends it at start and every 10 minutes (non-fatal on failure; older consoles → 404 is ignored).
  IPs = all non-loopback, non-link-local IPv4/IPv6 addresses of the host's interfaces.

## Console self-info
`GET /api/v1/console-info` (user auth) → `{"public_url": "...", "public_ips": ["3.106.46.241"]}`
(`public_ips` = DNS resolution of PUBLIC_URL's host at request time, cached 5 min; `[]` on failure).
Used by the dashboard to say "this is your CyberTron server" and warn before flagging it.

## Device-scoped rules
- `rules.agent_id` UUID FK agents (nullable, ON DELETE CASCADE). NULL = all of the user's devices.
- Engine: a user rule applies to a flow iff `rule.agent_id IS NULL OR rule.agent_id == flow's agent_id`.
  Global rules (user_id NULL) always have agent_id NULL.
- `GET /rules` rows add `agent_id` (null = all devices). `POST /rules` accepts optional `agent_id`
  (must be one of the caller's agents, else 404).
- `POST /alerts/{id}/promote` body: `{action: deny|allow, field?: dst_ip|src_ip|server_name (default dst_ip), scope?: device|all}`.
  Default scope: **`all` for deny, `device` for allow**. `device` → `agent_id` = the alert's agent.
  409 if an identical enabled rule (same user, action, field, value, agent_id) exists.

## Wording contract (dashboard)
"Block" is NOT used anywhere in Phase 1 (detection-only). Deny rule = "Always warn me";
allow rule = "This is fine — stop warning me". The "This is fine" dialog states that only this one
address stops being warned about and that CyberTron keeps checking it quietly; Activity marks such
flows with a "Marked as fine by you" chip (round 3).

---

# Phase 1c-b additions — security hardening, retention, backups

## Accounts: invite-only after the first user
- Registration is allowed iff (a) there are **zero users** (bootstrap the first account), or
  (b) `ALLOW_REGISTRATION=true`, or (c) a valid **invite code** is supplied.
  Prod default (`gen-env.sh --prod`): `ALLOW_REGISTRATION=false`. Dev/CI default: `true`.
- `POST /auth/register` body adds optional `invite_code`. 403 `{"detail":"invite_required"}` when
  closed and no/invalid code.
- `POST /auth/invites` (user) → 201 `{code, expires_at, invite_url}`; code `cti_` + urlsafe(16),
  stored hashed, single-use, 7-day TTL; `invite_url = {PUBLIC_URL}/#/register?invite=<code>`.
  `GET /auth/invites` → own unused, unexpired invites `[{id, expires_at, created_at}]`.
- `GET /auth/registration` (no auth) → `{"open": bool}` so the sign-up form knows to ask for a code.

## Sessions: httpOnly cookie (no token in browser storage)
- `POST /auth/login` also sets cookie `ct_session` = the JWT: `HttpOnly; SameSite=Strict; Path=/;
  Max-Age=JWT_EXPIRE_MINUTES*60`, plus `Secure` when `PUBLIC_URL` starts with `https://`.
  The JSON response still returns `access_token` (for scripts/tests), but the dashboard ignores it.
- Cookie name (CT2-04): `__Host-ct_session` when `PUBLIC_URL` is https (the prefix makes browsers
  enforce `Secure`, `Path=/`, no `Domain` = locked to the console's exact host); `ct_session` on a
  plain-http dev console. Only the name matching the console's scheme is read. Known dev-only
  residual: on `http://localhost` cookies are not isolated by port (accepted; prod uses its own host).
- `POST /auth/logout` → 204, revokes the presented token (bearer or cookie) and clears the cookie.
  Always 204, also without a valid token. Other sessions stay valid.
- `POST /auth/logout-all` (user; cookie needs CSRF header) → 204: signs out **every** session of
  the user (bumps `token_version`) and clears the cookie.
- Auth accepts **either** `Authorization: Bearer <jwt>` **or** the cookie.
- **CSRF**: for cookie-authenticated requests with a state-changing method (POST/PUT/PATCH/DELETE)
  the header `X-CyberTron-CSRF: 1` is required, else 403 `{"detail":"csrf"}`. (Custom headers
  cannot be sent cross-site without CORS; the API sends no CORS headers.) Bearer requests are exempt.
- Dashboard: every request uses `credentials: "same-origin"` and sends `X-CyberTron-CSRF: 1`.

## Session revocation (CT2-03)
- Single logout: `SET revoked_jti:<jti> 1 EX <seconds until exp>` in Redis; auth refuses a token
  whose jti is listed (401 `Session has been signed out`).
- Sign out everywhere: `users.token_version` (int, default 0, migration `0005_session_revocation`)
  is incremented; auth refuses a token whose `tv` ≠ the user's current `token_version`. Durable
  (Postgres). Future password/account changes must bump it too.
- Redis down (trade-off): logout still clears the cookie and returns 204 but cannot record the jti
  (WARNING `logout is cookie-only`); the jti check fails **open** (WARNING), like the rate limiter,
  so a Redis outage never logs everyone out. `logout-all` does not depend on Redis.

## Untrusted strings (CT2-01 / CT2-02)
- **NUL** (`\u0000`) is refused with 422 in every request string field (auth email, invite code,
  enrollment token, device name/hostname/os/agent_version, heartbeat, rule value/reason, flow fields).
- **Person-chosen display text** — device `name` (enroll / `install.sh --name`), rule `reason`, rule
  `value`, `email`, `invite_code`: **NFC-normalised**, then 422 if it contains a character of Unicode
  category **Cc** (C0/C1 controls, incl. tab/CR/LF), **Cf** (format: bidi controls U+202A–U+202E,
  U+2066–U+2069, U+200E/F, U+061C; zero-width U+200B–U+200D, U+2060, U+FEFF; soft hyphen; tag
  characters), **Zl** (U+2028) or **Zp** (U+2029) (round 3, CT3-02). Exception: U+200D ZERO WIDTH
  JOINER directly between two emoji (previous char `So`/skin-tone modifier/U+FE0F, next char `So`)
  is allowed, so family/profession emoji sequences work; emoji *tag* sequences (subdivision flags)
  are refused. Device `name` must not be blank. Other Unicode (accents, CJK, emoji) is fine.
- **Machine-reported text** — enroll/heartbeat `hostname`, `os`, `agent_version`; flow
  `application_name`, `requested_server_name`: the same characters are **stripped** (an emoji ZWJ
  is kept; not NFC-normalised); a value that
  is empty afterwards counts as absent (heartbeat keeps the previous value).
- Any database `DataError` that still reaches the API → 422 `{"detail":"invalid_input"}` (never 500);
  `get_db` rolls the session back explicitly on any exception.
- Dashboard (defence in depth): strips the same characters from device names, hostnames, OS,
  server/application names before display and renders them in `unicode-bidi: isolate` elements
  (class `untrusted`). The label "your CyberTron server" comes only from `GET /console-info`
  addresses, which take precedence over any address a device reports.

## Rate limiting (Redis, fixed windows)
| Endpoint | Limit | On exceed |
|---|---|---|
| `POST /auth/login` | 10/min per client IP **and** 5 failed attempts / 15 min per (email, client IP) **and** 50 failed attempts / 15 min per email from all IPs | 429 `{"detail":"rate_limited"}` + `Retry-After` |
| `POST /auth/register` | 5 / hour per client IP | 429 |
| `POST /agents/enroll` | 20 / hour per client IP | 429 |
| `POST /ingest`, `/ingest/batch`, `/ingest/host` | 10 MiB of request body / min per agent (`INGEST_BYTES_PER_MINUTE`, all three together) | 429 + `Retry-After`; the agent keeps the batch and retries |
| same three | 30 MiB of request body / min per tenant (`INGEST_BYTES_PER_MINUTE_USER`); and any ingest while Redis `used_memory` > `INGEST_HIGH_WATER` (0.8) of `maxmemory` | 429 + `Retry-After`; the agent keeps the batch and retries |
Failed-login keys (CT-02): someone failing from their own address cannot lock the owner out from
another address; the per-email ceiling (`RATE_LIMIT_LOGIN_FAILURES_PER_EMAIL`, default 50) still
stops guessing spread over many addresses. A successful login clears only its own (email, IP)
counter.
Client IP (CT-03): `X-Forwarded-For` is honoured only when the direct TCP peer is in
`TRUSTED_PROXIES` (comma-separated IPs/CIDRs; default `127.0.0.1/32,::1/128,172.16.0.0/12,192.168.0.0/16`
= loopback + Docker's default bridge pools, i.e. Caddy on the compose network). The header is
read right to left, skipping trusted hops; the right-most untrusted address is the client. From
any other peer the header is ignored and the socket address is used. Uvicorn runs with
`--no-proxy-headers` (the app is the only place that interprets the header); the api port is
never published.
If Redis is unavailable, limits fail **open** (log a warning) — never lock everyone out.

## Password policy (CT-04)
New accounts (`POST /auth/register`): 10–256 characters, not equal to the email address or its
local part (case-insensitive), and not on the bundled deny-list `console/app/core/common_passwords.txt`
(the 10,000 most common passwords of ≥ 10 characters from SecLists' xato-net 1M list, MIT;
case-insensitive; shipped in the image, never downloaded at runtime). Violations → 422
`{"detail": "<code>"}` with the codes above; the dashboard shows plain-language copy for each.
On a closed (invite-only) console the 403 `invite_required` check runs first. Existing accounts
are not affected (login never re-checks the policy).

Open-registration enumeration (CT-06, accepted): with `ALLOW_REGISTRATION=true` a 409 tells that
an address is registered. Accepted by design for an open sign-up form (the dashboard needs to say
"try signing in instead"); mitigated by the 5/h-per-IP register limit (now not spoofable, CT-03)
and by the production default being invite-only, where 403 precedes any existence check. Login
does not enumerate (constant-ish timing via a dummy Argon2 verify).

## Account deletion (GDPR)
`DELETE /auth/me` (user, requires body `{"password": "..."}`) → 204; deletes the user and, via
cascades, all their agents, flows, alerts, rules, invites; clears the cookie.

## Security headers (Caddy, all responses)
`Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline';
font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
`Strict-Transport-Security: max-age=31536000` (https only), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`.

## Data retention
Worker runs a cleanup every hour (batched deletes, ≤ 10k rows per statement):
`FLOW_RETENTION_DAYS` (default 30) for flows; `ALERT_RETENTION_DAYS` (default 365) for alerts;
expired/used enrollment tokens, invites and dead-letter stream entries older than 7 days; devices removed
more than `ALERT_RETENTION_DAYS` ago, with everything they recorded. Alerts keep working when their flow
is deleted (`flow_id` → NULL). `GET /stats` unchanged.

## Backups
`deploy/backup.sh`: `pg_dump -Fc` via the postgres container → `/var/backups/cybertron/cybertron-YYYYmmdd-HHMMSS.dump`
(mode 600), keeps the newest `BACKUP_KEEP` (default 14). `deploy/restore.sh <file>` restores
(with confirmation prompt, `--yes` to skip). `bootstrap.sh` installs a systemd timer
`cybertron-backup.timer` (daily 03:00 server time, Persistent=true).

Clarifications (implemented):
- Rate limits are configurable: `RATE_LIMIT_LOGIN_PER_MINUTE`, `RATE_LIMIT_LOGIN_FAILURES`,
  `RATE_LIMIT_LOGIN_FAILURES_PER_EMAIL`,
  `RATE_LIMIT_LOGIN_FAILURE_WINDOW_S`, `RATE_LIMIT_REGISTER_PER_HOUR`, `RATE_LIMIT_ENROLL_PER_HOUR`
  (contract values are the defaults; dev sets register to 50/h for e2e re-runs).
- `DELETE /auth/me` with a wrong password → 403 `{"detail":"invalid_password"}` (not 401, so the
  dashboard doesn't treat it as an expired session).
- Used/expired enrollment tokens and invites are deleted 7 days after creation.

---

# Phase 1c-c additions — per-device adaptive anomaly baseline

## Idea
Tier 3 learns **each device's own normal traffic** instead of relying only on the global
IsolationForest trained on CIC-IDS2017 (which flagged 11.4% of real benign cloud traffic).

## Storage
Table `device_baselines` (migration `0004_device_baselines`):
`agent_id` (PK, FK agents ON DELETE CASCADE), `user_id` (FK users CASCADE), `status`
(`learning` | `active`), `eligible_flows` int, `n_train` int, `threshold` float nullable,
`model` LargeBinary nullable (joblib bytes of an sklearn Pipeline exposing `score_samples`),
`feature_version` str, `trained_at` timestamptz nullable, `version` int (increments per retrain).
Migration `0008_baseline_v2` adds `algo` str (baseline method of `model`; existing rows get
`'iforest'`, new trainings write `'m2'`) and `services` JSON nullable (seen-services list
`[[protocol, port], ...]`, sorted; NULL for `iforest` rows).

## Training (worker, every `BASELINE_INTERVAL_MIN`=15) — method "M2" (ml/reports/BASELINE_RESEARCH.md)
- Eligible flows for an agent: received in the last `BASELINE_WINDOW_DAYS`=7 and **not** flagged
  by Tier 1 or Tier 2 (i.e. verdict benign/unknown, or tier `anomaly` — anomaly-only flags are
  kept because they are exactly what the baseline must learn to accept).
- Train when eligible ≥ `BASELINE_MIN_FLOWS`=500 (2000 recommended: see below) and (no model,
  `trained_at` older than `BASELINE_RETRAIN_HOURS`=24, `feature_version` changed, or
  **`algo` ≠ `m2`** — so every pre-M2 IsolationForest baseline is retrained once on the next cycle).
- Training window: the most recent ≤ `BASELINE_MAX_FLOWS`=20000 eligible flows, ordered
  **oldest first**, features via `cybertron_ml.features.from_flow_records`.
- **Poisoning guard:** a window flow is dropped when its `(src_ip, dst_ip)` pair (either direction)
  had a Tier-1/Tier-2 flagged flow (verdict malicious/suspicious, tier `rules`/`ml`) within
  ±`BASELINE_POISON_MARGIN_S`=300 s (receive time). Stops e.g. the anomaly-only flows of an nmap
  scan from being learned as normal. Fewer than 10 usable flows → no training.
- Model: `Pipeline(FunctionTransformer(np.arcsinh), StandardScaler(), MahalanobisNovelty())`
  (`cybertron_ml.baseline_models`; Ledoit-Wolf covariance, `score_samples = −Mahalanobis distance`,
  higher = more normal). Fitted on the oldest `1 − BASELINE_VAL_FRACTION` (0.8) of the window
  only (never refitted on 100%: that would invalidate the threshold).
- `threshold` = quantile of the scores of the **newest** `BASELINE_VAL_FRACTION` (20%) at
  `q_eff = max(BASELINE_FPR, 1/n_val)`, `BASELINE_FPR`=0.0025. With 500 flows `n_val`=100 so
  `q_eff`=1%; from 2000 flows on the 0.25% target is reached — hence the 2000 recommendation.
- **Seen services:** `{(protocol, min(src_port, dst_port))}` over the *whole* window → `services`.
- `status` → `active`, `algo` → `m2`, `version` + 1.
- Flows must persist the full FlowRecord numeric fields needed by `from_flow_records`
  (directional packet/byte counts, duration, protocol, and the `features` dict). If the current
  `flows` storage loses any of them, store them (e.g. merge into `flows.features`) going forward.

## Scoring
Tier 3 uses the device baseline when `status=active`, otherwise the global anomaly model as
before (reason unchanged). With an `m2` baseline a flow is flagged when
`score < threshold` **or** its service `(protocol, min(src_port, dst_port))` is not in `services`.
Reasons: shape only `"Unusual for this device (score=-41.20)"`; new service only
`"First time this device used TCP port 3306"` (UDP likewise; `ICMP`, `IP protocol N` otherwise;
confidence 0.5); both: the shape reason + `"; new service"`. Alert kind stays `unusual_activity`
(severity low). An `iforest` row (transition) still loads and scores by shape only until retrained.
Baselines are cached in the worker and reloaded when `version` changes.

**Anomaly alert gate** (every anomaly-tier verdict, device baseline or global model): a *new*
anomaly alert for key `(agent, src_ip)` opens only once ≥ `ANOMALY_ALERT_MIN_FLOWS`=2 flagged
flows of that key arrived within `ANOMALY_ALERT_GATE_S`=300 s (receive time). Below the gate the
flow keeps `verdict=suspicious`, `tier=anomaly` (visible in Flows) but raises no alert. Once
open, the existing 900 s sliding window and `occurrences` counting apply unchanged (the alert
starts at `occurrences=1`). Rule, scan, behaviour and ML alerts are never gated.
`ANOMALY_ALERT_MIN_FLOWS=1` disables the gate.

## API / dashboard
`GET /agents` rows add `baseline: {status, eligible_flows, min_flows, progress (0..1), trained_at, version}`
(`status: "learning"` with progress = min(1, eligible/min) when no model yet).
Dashboard device card: "Learning what's normal for this device · 60%" → "Knows this device's normal behaviour".

## Evaluation
`console/app/baseline_eval.py` (CLI `python -m app.baseline_eval --agent <id> [--first H --step H]
[--split 0.7] [--days 7]`): default **rolling-origin folds** over the agent's eligible flows
(time-ordered by `flow_start`): fold *i* trains exactly like the worker on everything before
`first + i·step` hours and tests on the next `step` hours (default: 3 folds over the second half
of the span). Reports per fold and pooled: the device baseline's flag rate (target
`BASELINE_FPR`), the shape part, the **new-service rate**, the calibrated threshold and `q_eff`,
the anomaly alerts the console would raise (with the alert gate), and the global anomaly model's
flag rate. `--split F` keeps the old single time-ordered split. Prints a JSON + text summary.

---

# Round-3 security additions (docs/security/round-3.md)

## Allow rules: narrow, and they silence warnings — not detection (CT3-01)
- **Breadth limit (allow only, `POST /rules` and promote):** 422 `{"detail":"rule_too_broad"}` for
  an IP network wider than **/24 (IPv4)** or **/64 (IPv6)** (incl. `0.0.0.0/0`, `::/0`), a wildcard
  website broader than one registrable domain (`*`, `*.com`, `*.co.uk` — `*.<tld>` always, plus a
  short built-in list of two-label public suffixes), and **any `dst_port` allow** (a port matches
  every computer). Deny rules may be as broad as wanted. Over-broad allow rules stored before this
  change are **ignored** by the engine (logged at WARNING).
- **Semantics:** precedence is **user deny > global deny > user allow > global allow** (deny beats
  allow, so a known-bad address can't be silenced). An allow match is only a marker: the flow is
  still scored by the scan heuristics, Tier 2 and Tier 3, keeps its real `verdict`/`tier`/`reason`,
  gets `flows.allowed_by_rule = true` (migration `0006_allow_semantics`, exposed on `GET /flows`)
  and never raises an alert (nor occupies the alert-aggregation window, so warnings resume at once
  if the rule is deleted or disabled).
- Dashboard: Rules form hides "Port" for "This is fine"; address/site hints state the limits;
  `rule_too_broad` is shown as plain words.

## Redis memory ceiling (CT3-03)
- `redis-server --maxmemory ${REDIS_MAXMEMORY:-256mb} --maxmemory-policy noeviction`
  (`REDIS_MAXMEMORY` in `deploy/.env`). Never evicts: a full buffer refuses writes.
- Ingest maps any Redis error, including `OOM command not allowed`, to **503** with
  `Retry-After: 30`; the agent keeps the batch in its local buffer and retries.
- The worker `XDEL`s each entry after `XACK`, so memory holds only the backlog.
- While Redis is full, the rate limiter and single-session revocation fail open (as when Redis
  is down); "sign out everywhere" (Postgres `token_version`) is unaffected.


---

# Model-improvement loop — behaviour detectors (Tier 1b)

Per-flow ML cannot see slow/stealthy attacks; these detectors look at **patterns over time** per
`(agent, src_ip, …)` in sliding windows, alongside the existing scan heuristics (Tier 1b, tier
name `rules`). Window time = **console receive time** (not the agent-reported `flow_start_ms`,
see DG-3). Each detector emits `verdict=suspicious` (or `malicious` above a high threshold), a
plain `reason`, and an alert `kind`:

| Detector | Signal (initial defaults, tunable via env) | `kind` |
|---|---|---|
| Brute force | ≥ 10 connections from one src to one dst on an auth port (22, 21, 23, 3389, 5900, 445, 3306, 5432, 1433, 110, 143, 993, 995, 25, 587) within 120 s, each small (≤ 30 packets) | `brute_force` |
| Beaconing | ≥ 6 connections from one src to one (dst, dst_port) over ≥ 3 min with inter-arrival coefficient of variation ≤ 0.25 and median interval ≤ 15 min; well-known periodic services (NTP 123, DNS to the device's configured resolvers, mDNS/SSDP) excluded | `botnet` |
| DNS tunnelling | for DNS flows (port 53 / application DNS) with `requested_server_name`: within 120 s, ≥ 30 distinct sub-names under one registrable domain from one src, or mean leftmost-label length ≥ 25 with high character entropy (≥ 3.5 bits) | `dns_tunnel` (new kind) |
| Exfiltration | outbound bytes from one src to one external dst ≥ 50 MB within 10 min with upload/download ratio ≥ 10 (private destinations excluded) | `exfiltration` (new kind) |

### Implementation notes (console/app/detection/behaviour.py)
- Every threshold is an env var with the default above (`BRUTEFORCE_*`, `BEACON_*`, `DNS_TUNNEL_*`,
  `EXFIL_*`, `BEHAVIOUR_MAX_KEYS`=10000 per detector, `BEHAVIOUR_MAX_EVENTS`=128 per key; passed
  through `deploy/docker-compose.yml`). Malicious thresholds: brute force ≥ 50 attempts / 120 s;
  beaconing ≥ 20 connections with CV ≤ 0.10; DNS ≥ 100 distinct names, or ≥ 30 *and* long-random;
  exfiltration ≥ 200 MB / 10 min. Cooldowns (sliding, = alert aggregation window per kind):
  brute force 600 s, beaconing 3600 s, DNS 600 s, exfiltration 1800 s.
- Brute force counts TCP flows only. Beaconing counts *new connections*: a flow whose source port
  is already in the key's history (nfstream re-exporting one long-lived connection every
  `active_timeout`) is ignored; port 53 is excluded towards any local address (covers the
  gateway) or a well-known public resolver; NTP/mDNS/SSDP/DHCP/NetBIOS/LLMNR on either port.
  Inter-arrival spacing uses `flow_start_ms` only when it is within `BEACON_MAX_CLOCK_SKEW_S`=300 s
  before receipt (else receive time); window membership is always receive time.
- DNS tunnelling: registrable domain = last two labels (three under the two-label public suffixes
  of the allow-rule breadth check); `.arpa`/`.local` ignored; long-random needs ≥ 10 distinct names.
- Exfiltration — backup decision: a large one-way upload alerts only to a **new** destination
  (no traffic from this agent to it in the 24 h before the upload window;
  `EXFIL_NEW_DESTINATION_ONLY`=true). A backup service the device already talks to stays quiet; a
  first backup to a new address alerts once. "Local" = private/reserved ranges, or exactly
  `DETECT_LOCAL_NETWORKS` (CIDR list) when set.
- State is in memory per worker (lost on restart): keys/events bounded, least recently used key
  evicted first, idle keys garbage-collected after their window.

### Tuning round 1 (supersedes the brute-force row above; adds two detectors)
Byte counts are payload bytes (`accounting_mode=3`), so "payload" below means real data.
- **Brute force counts estimated attempts, not connections.** A flow counts only if it is TCP to
  an auth port with payload in **both** directions (handshake completed, server answered: SYN
  floods and half-open scan probes never count) and is *login-sized* for its protocol family
  (`LoginProfile` in behaviour.py: client→server packets ≤ SSH 20, FTP/Telnet/POP3/IMAP/SMTP 33,
  IMAPS/POP3S 36, one-credential-per-connection protocols RDP/VNC/SMB/DB 30; other ports
  `BRUTEFORCE_MAX_PACKETS`=30 total). Attempts per session = 1 + extra client packets beyond the
  one-attempt profile (SSH base 10, +2 per attempt; text protocols base 9, +4; capped at 6), but
  each extra attempt must be "paid" with `BRUTEFORCE_FAIL_DELAY_S`=1 s of session duration
  (servers delay failed logins), so a fast successful login is always 1 attempt. Fires at
  ≥ `BRUTEFORCE_MIN_ATTEMPTS`=10 estimated attempts over ≥ `BRUTEFORCE_MIN_SESSIONS`=3 sessions in
  120 s (malicious ≥ 50). Reason: "Password guessing: about 27 login attempts from A to B:22 (SSH)
  over 9 connections in 2 min" (plain "N login attempts" when every session counted one).
  Flows with `capture` `conntable`/`wfp` (no packet capture, sizes missing) count one attempt per
  connection that was not `blocked`, only to a home-network address; reason "Possible password
  guessing: 84 connections from A to B:3389 (Remote Desktop) in 2 min".
- **Flood / DoS** (`kind=dos`, group src,dst,port, cooldown `FLOOD_COOLDOWN_S`=600): per
  (src, dst, dst_port, protocol) in `FLOOD_WINDOW_S`=30 s, ≥ `FLOOD_MIN_CONNECTIONS`=200 flows
  ("Connection flood: …", malicious ≥ `FLOOD_MALICIOUS_CONNECTIONS`=1000) or
  ≥ `FLOOD_MIN_HALF_OPEN`=100 half-open TCP flows (no payload, ≤ 4 packets: "SYN flood: …").
  DNS (53) and NTP/mDNS/SSDP/DHCP/NetBIOS/LLMNR and multicast/broadcast are not counted.
  Not covered: request floods over a few keep-alive connections (same metadata as a CDN fetch)
  and spoofed-source floods (one flow per fake source; Tier 2 may still flag them).
- **Service probe** (`kind=port_scan`, same aggregation group `(src,)` and 300 s cooldown as the
  vertical-scan heuristic, so one scan = one alert): per (src, dst) over TCP in
  `PROBE_WINDOW_S`=60 s, ≥ `PROBE_MIN_PORTS`=6 ports whose every flow was tiny
  (≤ `PROBE_MAX_PACKETS`=12 packets, ≤ `PROBE_MAX_BYTES`=4096 payload each way) and
  ≥ `PROBE_MIN_EMPTY_PORTS`=3 of them with a half-open flow. Normal multi-port use of one host
  (NAS: SMB 445 + 139 refused, 80/443, admin 5000/5001, DLNA) carries real data on most ports, and
  passive-FTP data channels complete their handshake, so they stay below. Look-alike: a monitor
  doing TCP-port checks on ≥ 6 services of one host (silence it with an allow rule).

## Alert aggregation v2 (DG-2)
A repeat of an already-alerted `(agent, src_ip, dst_ip, tier, kind)` within the window **updates
that alert** instead of being dropped: `alerts.occurrences` (int, default 1) and
`alerts.last_seen_at` (timestamptz). Anomaly alerts keep the coarser per-source grouping but also
count occurrences, and **a different kind always gets its own alert** (a noisy anomaly can no longer
hide a later brute force or beacon from the same source). `GET /alerts` returns both new fields.
Dashboard shows "Seen 14 times · last 2 min ago".
Key = `(agent, tier, kind, group)` for scan/behaviour detectors (group = scanning src; brute force
src,dst,port; beacon src,dst,port; DNS src,domain; exfil src,dst), `(agent, src_ip, tier, kind)` for
anomaly, else `(agent, src_ip, dst_ip, tier, kind, key)`. The window slides (measured from the
previous occurrence, receive time), so an ongoing attack stays one alert. A repeat keeps the
highest severity (on escalation the stronger verdict's reason/confidence replace the old ones;
nothing is ever appended). Migration `0007_alert_occurrences` backfills `last_seen_at = created_at`;
`GET /alerts` is ordered by `last_seen_at` (most recently active first).

## Evaluation protocol (no teaching to the test)
Lab scenarios have **dev** variants (used for tuning) and **held-out test** variants (different
rates/intervals/targets/domains, only used for final scoring), plus **benign look-alikes**
(clock sync / update checks, cloud backup upload, heavy browsing DNS). Final numbers = test variants,
`--repeat 3`.

---

# Phase 2 — SaaS (households, accounts, plans, notifications, admin)

All paths below are under `/api/v1`. JSON everywhere. Every new person-chosen string follows
"Untrusted strings" above. Every new rate limit fails open like the existing ones.

## Households (tenancy)
- A **household** is identified by its **owner's user id**. Every existing tenant column
  (`agents.user_id`, `alerts.user_id`, `flows.user_id`, `rules.user_id`, `device_baselines.user_id`,
  `enrollment_tokens.user_id`) keeps meaning "the household owner" — no data migration.
- Table `household_members(id uuid pk, owner_id → users CASCADE, user_id → users CASCADE UNIQUE,
  role 'admin'|'viewer', created_at)`. A user is a member of **at most one** other household.
- **Tenant of a request** = `owner_id` of the caller's membership, else the caller's own id.
  Role = `owner` (own household), else the membership role. While a member, the caller's own
  (empty) household is not shown; leaving returns them to it.
- Dependency `get_tenant` → `Tenant(user, owner_id, role)`; `require_writer` = owner|admin.
  **viewer is read-only**: every POST/PATCH/DELETE on agents, rules, alerts, enrollment tokens,
  invites, notifications-webhook → 403 `{"detail":"read_only"}`. Owner-only: plan-visible
  billing actions, removing an admin, deleting the household (= owner's account).
- Every former `user.id` tenant filter becomes `tenant.owner_id`. Other households' ids → 404.
- Endpoints:
  - `GET /household` → `{owner:{id,email}, your_role, members:[{user_id,email,role,created_at}], plan}`
  - `POST /household/invites` (writer) `{email, role:'admin'|'viewer'}` → 201 `{id, expires_at}`;
    emails a link `{PUBLIC_URL}/#/join?code=<code>`; code `cth_`+urlsafe(16), hashed, single-use,
    7 days. 402 `{"detail":"plan_member_limit"}` when members (excl. owner) + pending invites ≥ limit.
  - `GET /household/invites` (writer) → pending `[{id,email,role,expires_at}]`; `DELETE /household/invites/{id}` → 204.
  - `POST /household/join` (user) `{code}` → 200 household; 409 `already_member`; 400 `invalid_code`.
    The code also works as `invite_code` on `POST /auth/register` (sign up + join in one step;
    it opens registration like the old invites).
  - `PATCH /household/members/{user_id}` (owner) `{role}`; `DELETE /household/members/{user_id}`
    (writer; admin cannot remove another admin; anyone may remove **themself** = leave) → 204.
- Agent ingest is unchanged (agent → owner).

## Email
`app.core.mailer.send_email(to, subject, text) -> bool` (exists). Never raises. Empty `SMTP_HOST`
= log only and append to `mailer.OUTBOX` (tests). Compose runs **Mailpit** (UI 127.0.0.1:8025);
`SMTP_*` env vars, see `deploy/.env.example`. Send from FastAPI `BackgroundTasks` in the API.
Plain-text emails, calm wording, no tracking pixels, every alert email ends with a settings link.

## Accounts
- `users` gains: `email_verified_at`, `totp_secret` (nullable, encrypted-at-rest not required —
  stored base32), `totp_enabled bool`, `is_admin bool`, `disabled_at`, `plan` ('free'|'home'|'family',
  default 'free'), `display_name` (nullable, ≤ 80, person-chosen string rules).
- Table `user_tokens(id, user_id → users CASCADE, purpose 'verify_email'|'reset_password'|'change_email',
  token_hash, new_email nullable, created_at, expires_at, used_at)`. Tokens `ctv_`/`ctr_`+urlsafe(32), sha256-hashed,
  single-use; verify 48 h, reset 1 h.
- `POST /auth/register` additionally sends a verification email. Existing users are migrated as verified.
- `POST /auth/verify-email {token}` → 204; `POST /auth/verify-email/resend` (user) → 202 (3/h per user).
  Link: `{PUBLIC_URL}/#/verify-email?token=`.
- `POST /auth/password-reset {email}` → always 202 (no enumeration; 5/h per IP and per email);
  link `{PUBLIC_URL}/#/reset-password?token=`. `POST /auth/password-reset/confirm {token,password}` → 204,
  password policy applies, bumps `token_version`, disables nothing else.
- `POST /auth/password {current_password, new_password}` (user) → 204, bumps `token_version`, re-sets the
  session cookie for the current browser.
- `POST /auth/email {new_email, current_password}` → 202, emails a confirm link to the new address
  (`#/verify-email?token=`, purpose change_email); 409 if taken.
- `PATCH /auth/me {display_name}`. `GET /auth/me` → `{id,email,display_name,created_at,email_verified,
  totp_enabled,is_admin,plan,role,household_owner_id}`.
- **2FA (TOTP, RFC 6238, SHA1, 6 digits, 30 s, ±1 step, stdlib only)**:
  `POST /auth/2fa/setup` → `{secret, otpauth_url}` (not enabled yet); `POST /auth/2fa/enable {code}` →
  `{recovery_codes:[10 × 'xxxx-xxxx']}` (hashed, single-use); `POST /auth/2fa/disable {password, code}` → 204.
  Login with 2FA on: without `totp` field → 401 `{"detail":"totp_required"}`; body field `totp`
  accepts a code or a recovery code; wrong → 401 `totp_invalid` (counts as a failed login).
- Disabled users (`disabled_at` set): login 403 `account_disabled`; existing sessions 401;
  their agents' ingest → 403.

## Plans (showcase — no payment provider)
| plan | devices | history days | extra members | webhooks | price shown |
|---|---|---|---|---|---|
| free | 2 | 7 | 0 | no | €0 |
| home | 5 | 90 | 2 | no | €4 / month |
| family | 15 | 365 | 5 | yes | €9 / month |
Single source of truth: `app/core/plans.py` `PLANS` dict. The plan is the **owner's** `users.plan`, set by
an admin. Enforcement: creating an enrollment token when active agents ≥ devices → 402
`plan_device_limit`; household invite → 402 `plan_member_limit`; webhook set → 402 `plan_feature`;
flows/alerts/stats/export only return data newer than history days (retention job also deletes per
plan, never beyond the global retention). Downgrades never delete devices; extra devices keep working
but no new ones can be added.
- `GET /usage` → `{plan, limits:{devices,history_days,members,webhooks}, devices, members, flows_today, flows_30d}`.
- `GET /plans` (no auth) → the table above (for the pricing page).

## Notifications
- Table `notification_prefs(user_id pk → users CASCADE, email_alerts bool default true,
  digest 'off'|'daily'|'weekly' default 'weekly')` — per person.
- Table `webhooks(owner_id pk → users CASCADE, url, secret, enabled, created_at, last_status, last_sent_at)`
  — one per household.
- `GET/PUT /notifications` → `{email_alerts, digest}`; `GET /notifications/webhook` → `{url,enabled,last_status,last_sent_at}`
  (secret shown once on create); `PUT /notifications/webhook {url}` (writer) → `{url, secret}`;
  `DELETE` → 204; `POST /notifications/webhook/test` → `{ok, status}`.
- Webhook URL: `https://` only; host must resolve **only to public addresses** at save and at send
  time (no private/loopback/link-local/metadata IPs — SSRF); 5 s timeout, no redirects.
  Body `{event:'alert.created', alert:{id,created_at,severity,kind,headline,device}, url}`;
  header `X-CyberTron-Signature: sha256=<hex hmac(secret, body)>`.
- When the worker **creates** a new alert (not an aggregated repeat) with severity `high`
  (or `medium` for malicious verdicts — reuse the dashboard's "serious" rule), it pushes the id on
  Redis list `notify:alerts`; a notifier loop in the worker emails every **verified** member of the
  household with `email_alerts=true` (max 1 email per household per 10 min, the rest summarised in
  the next one) and posts the webhook. Digest job: daily 07:00 UTC / Mondays for weekly,
  one plain summary per opted-in verified member (skipped when there is nothing to say? No —
  "all quiet" weeks are sent too: reassurance is the product).

## Audit log
- Table `audit_events(id, owner_id → users CASCADE (household), actor_id → users SET NULL, action,
  target nullable, ip nullable, created_at, meta jsonb)`; helper `app.core.audit.record(db, owner_id,
  actor_id, action, target=None, request=None, **meta)`.
- Actions: `login`, `login_failed`, `logout_all`, `password_changed`, `password_reset`, `email_changed`,
  `2fa_enabled`, `2fa_disabled`, `device_added`, `device_removed`, `device_renamed`, `rule_created`,
  `rule_updated`, `rule_deleted`, `alert_updated`, `member_invited`, `member_joined`, `member_role_changed`,
  `member_removed`, `webhook_set`, `webhook_removed`, `device_erased`, `data_exported`, `plan_changed` (admin).
- `GET /audit?limit=100&before=` (writer) → newest first. Kept 365 days.

## Devices
- `PATCH /agents/{id} {name}` (writer) → agent (rename).

## Data & privacy (GDPR)
- `GET /account/export` (user) → `application/json` attachment `cybertron-export.json`: profile,
  memberships, notification prefs, and when owner: devices, rules, alerts, audit, flows within plan
  history (cap 100 000 rows, newest), programs and files, incidents, actions, marked-as-fine choices and
  the webhook address; other members get `my_activity`. 2/hour per user.
- `GET /privacy-info` (no auth) → `{controller, email, region, email_provider, google}` for the privacy
  notice, from `CONTROLLER_NAME`, `PRIVACY_EMAIL`, `HOSTING_REGION`, `EMAIL_PROVIDER`. See docs/GDPR.md.
- `app_downloads` (enrollment token) = `{macos, windows}` links under `DESKTOP_APP_URL`, `{}` when unset.
- `DELETE /auth/me` (exists) also removes memberships; an owner's deletion deletes the household
  (members are returned to their own empty household).

## Admin (operator)
- `users.is_admin`; granted with `python -m app.admin promote <email>` or env `ADMIN_EMAILS`
  (comma list, applied at login). `GET /admin/households?q=` → `[{owner_id,email,plan,devices,members,
  flows_24h,created_at,disabled}]`; `PATCH /admin/households/{owner_id} {plan?, disabled?}` → 200.
  Non-admin → 404 (do not reveal the route). Admin actions are audited.

## Implementation notes (saas-core, additions to the spec above)
- Storage: household invites reuse `invites` (+ nullable `email`, `role`; `role` NULL = the old
  `cti_` registration invite, listed only by `GET /auth/invites`). Recovery codes live in
  `users.totp_recovery` (space-separated sha256); `users.totp_last_step` makes every TOTP time
  step usable **once** (replay protection, also for enable/disable).
- Error codes: `invalid_token` (400) for used/expired/unknown verify/reset tokens;
  `totp_already_enabled` (409), `totp_setup_required` / `totp_invalid` (400) on `/auth/2fa/*`;
  `invalid_password` (403) on `/auth/password`, `/auth/email`, `/auth/2fa/disable`;
  `owner_only` (403) for role changes by non-owners and an admin removing an admin.
- `POST /auth/register` with an `invite_code` always claims it: wrong code → 403 `invite_required`
  when registration is closed, 400 `invalid_code` when open (was: ignored).
- `POST /household/join` → 409 `already_member` also for an owner who has members of their own;
  an owner can never join their own household.
- The device limit is also checked at `POST /agents/enroll` (402 `plan_device_limit`; the token
  stays usable), so tokens made under the limit cannot exceed it.
- Extra rate limits: household invites 20/h per inviter; `POST /auth/email` shares the 3/h
  verification-mail bucket. The old address is told when the email changes.
- Members of a disabled household get 403 `account_disabled` on household data.
- Extra audit actions: `account_disabled`, `account_enabled` (admin). `GET /audit` items:
  `{id,created_at,action,actor_id,actor_email,target,ip,meta}`. `GET /plans` items:
  `{plan,devices,history_days,members,webhooks,price}`.
- `GET /account/export` includes `notification_prefs` (`{email_alerts, digest}`) since `0010_notifications`.
- Production sign-up is self-serve by default (`gen-env.sh` keeps `ALLOW_REGISTRATION=true`);
  `ADMIN_EMAILS` is passed through docker compose.

## Implementation notes (saas-notify, additions to the spec above)
- "Serious" = severity `high`, or `medium` with verdict `malicious` (Python: `app.notifier.is_serious`;
  the dashboard's `isUrgent` is the same `high` test plus open/recent). Only **new** alert rows are
  queued; an aggregated repeat that escalates to high is not.
- The notifier is a worker **thread** (`app.notifier.notifier_loop`, every 5 s), not a step of the
  scoring loop, so a slow SMTP or webhook server never delays scoring. The scoring loop writes the
  heartbeat. Queue pops are at-most-once (an id lost in a crash is not re-sent).
- Throttle keys: `notify:pending:<owner>` (list), `notify:owners` (set), `notify:throttle:<owner>`
  (`EX 600`). The webhook is posted per alert, not throttled.
- Digest keys: `digest:sent:<user>:<date>` (set before sending, `EX 8d`) and `digest:pass:<date>`.
  Weekly digests go out only on Mondays (after 07:00 UTC), so a worker down all Monday skips that
  week. "Devices not checking in" = active devices silent for > 1 h (or never connected).
- Headlines in emails/webhooks mirror `copy.js` kinds; names are simplified to the device name, "a
  device on your network" (private IP) or "an outside computer". Unknown/NULL `kind` → `unknown`
  (no reason-text fallback like `kindOf`).
- Webhook: secret `whsec_`+urlsafe(32), regenerated on every `PUT`. `PUT` with an unsafe URL → 400
  `invalid_webhook_url`; `POST /notifications/webhook/test` (writer, plan) → 404 `no_webhook` when none,
  body `{event:'webhook.test', url}`. `GET /notifications/webhook` without one →
  `{url:null, enabled:false, last_status:null, last_sent_at:null}`. `last_status` is the HTTP status
  as text, or `refused` (URL failed the SSRF check at send time) / `error` (network/TLS).
  The connection is pinned to the vetted IP (SNI + certificate + `Host` = hostname); NAT64
  (`64:ff9b::/96`) and IPv4-mapped addresses are checked as their IPv4 address.
- `GET /status` is always HTTP 200; `down` when the database or Redis is down, `degraded` when the
  worker heartbeat is ≥ 120 s old/missing or no detection model is loaded (in the API process).
  Components are `ok`/`down`. Cached 10 s per process.
- `deploy/gen-env.sh` writes `SMTP_HOST=` for prod (log-only until configured); dev keeps Mailpit.

## Google sign-in
OpenID Connect, authorization code + PKCE (S256). Off unless `GOOGLE_CLIENT_ID` (and
`GOOGLE_CLIENT_SECRET`) are set; how-to in `deploy/.env.example`. Code: `console/app/api/google.py`.
- `users.google_sub` (unique, nullable; migration `0011_google_sso`). `GET /auth/me` adds `google_linked`.
- `GET /auth/providers` (no auth) → `{"google": bool}`.
- `GET /auth/google/start?next=` → 302 to Google (`scope=openid email profile`, `prompt=select_account`,
  `redirect_uri={PUBLIC_URL}/api/v1/auth/google/callback`). 20/min per client IP. `state`, `nonce`,
  `code_verifier` and `next` are kept in Redis `gsso:state:<state>` (10 min, single use via `GETDEL`);
  the state is also bound to the browser by cookie `__Host-ct_oauth` (`ct_oauth` on plain http):
  HttpOnly, `SameSite=Lax` (the callback is a top-level cross-site navigation), `Path=/`, 10 min.
  `next` is kept only if it matches `^#/(?!/)[A-Za-z0-9-._~/?=&%]{0,500}$` (a hash route of this app),
  else ignored (→ `#/home`).
- `GET /auth/google/callback?code&state` → cookie must equal `state` and the Redis entry must exist;
  code exchanged at `https://oauth2.googleapis.com/token` (stdlib `urllib`, 10 s, client secret +
  verifier). id_token claims checked: `iss` ∈ {`https://accounts.google.com`, `accounts.google.com`},
  `aud` = client id, `exp` in the future, `nonce`, `email_verified` true. The signature is not
  checked: the token comes straight from Google's token endpoint over verified TLS (OIDC Core 3.1.3.7).
  User = by `google_sub`, else by email (normalised like `EmailAddr`) and linked (sets
  `email_verified_at`), else created (verified, random unknown password, plan free) if registration
  is open (same rule as `POST /auth/register`). Success = the password-login path (`complete_login`:
  `ADMIN_EMAILS` if verified, audit `login` with `meta {"method":"google"}`, session cookie) and
  302 to `{PUBLIC_URL}/` + next. Failures → 302 `{PUBLIC_URL}/#/login?error=` `google_failed` |
  `registration_closed` | `account_disabled`; provider errors are never shown. The state cookie is
  cleared on every callback.
- 2FA on: no session; Redis `gsso:pending:<id>` `{user, next}` (5 min) and 302 to
  `#/login?sso=totp&pending=<id>`. `POST /auth/google/totp {pending, totp}` → `{access_token,
  token_type, next}` + session cookie; same limits as `POST /auth/login` (10/min per IP, failed codes
  counted per (email, IP) and per email, audited `login_failed`); code or recovery code; wrong →
  401 `totp_invalid`; unknown/expired/used pending → 400 `invalid_token`; disabled → 403.
- Desktop app (`desktop/`; Google refuses embedded windows): the app's page opens
  `GET /auth/google/start?app=<S256 challenge>&next=` in the normal browser. The callback signs nobody in
  there; it returns a page that opens `cybertron://sso?code=<one-time code>` or `?error=<code>` (same
  codes as above). The app passes it to its page as a `cybertron-sso` event, and the page calls
  `POST /auth/google/app {code, verifier}` → `{next, pending}` + session cookie. `pending` set = 2FA is on:
  finish with `/auth/google/totp`. Redis `gsso:app:<code>` lives 2 min, single use, also after a wrong
  verifier (400 `invalid_token`); disabled → 403. 20/min per client IP.
- Additions/deviations from the brief:
  - Linking to an account whose email was **not yet verified** also replaces its password with a
    random one and bumps `token_version`: whoever signed up with that address never proved the inbox
    (pre-account-takeover). A verified account keeps its password.
  - An email whose account is already linked to a *different* Google `sub` → `google_failed` (no relink).
  - The pending id survives a wrong code (rate limits apply) and is spent only by a successful step,
    so a typo does not restart the Google round trip.
  - `next` also refuses `#//…`. The dashboard drops `error`/`pending` from the address bar once read.
  - The session cookie stays `SameSite=Strict`: it is set on the callback's redirect, so the first
    page load after Google may not carry it, but the dashboard's same-origin `fetch` calls do.

## Status
- `GET /status` (no auth) → `{status:'ok'|'degraded'|'down', components:{api, database, queue, worker,
  detection_model}, model_version, checked_at}`. Worker writes `SET worker:heartbeat <ts> EX 120` each loop.
  No tenant data, no counts.

## Dashboard routes (hash router)
Public (signed out): `#/` landing, `#/pricing`, `#/docs`, `#/security`, `#/terms`, `#/privacy`,
`#/status`, `#/login`, `#/register`, `#/forgot-password`, `#/reset-password?token=`,
`#/verify-email?token=`, `#/join?code=`. Signed in: existing pages + `#/settings/{profile|security|
notifications|household|plan|privacy|activity-log}` and `#/admin` (admins). Signed-in visitors of `#/`
go to Home. Wording: same voice as copy.js; site copy in `src/site-copy.js`.

# Phase 3 — Host (process + file) detection

Agents also report what runs on the device. Still detection-only: the agent never kills or
blocks anything. Owners: `agent/` (collector), `console/` (ingest + detection + API + UI),
`ml/` (shared host feature space + training). Feature code lives ONLY in
`ml/cybertron_ml/host_features.py`; the console imports it like `features.py`.

## HostEvent (agent → console)
`POST /api/v1/ingest/host` · `Authorization: Bearer <agent key>` · body `{"events": [HostEvent, …]}`
· max 1000 events / 1 MiB per batch · 202 `{"accepted": n}` · same 401/413/429 rules as flows.
Agents that get 404 (old console) stop sending host events and keep shipping flows.

Common: `ts_ms` (int, required), `kind` (`"process"` | `"file"`, required).

`kind="process"` — one observation of a process. Sent when a process is first seen (exec
event or first poll), and again only when it materially changes (new connection, new listening
port, threads ×2, CPU ≥ 80 % for ≥ 30 s, exe deleted). Fields (optional unless marked):
| field | type | notes |
|---|---|---|
| `source` | `"exec"`\|`"poll"` | exec = an exec feed (Linux proc connector, Windows Security event 4688, macOS eslogger, or the 100/250 ms pid poller where no feed is available), poll = psutil scan. A 4688/eslogger exec of a process that already exited carries only `pid, ppid, start_ms` (= event time), `name, exe, cmdline, argc, user, parent_name, parent_exe, parent_chain` (one entry) |
| `pid`*, `ppid`* | int | |
| `start_ms` | int | process start time; (`pid`,`start_ms`) identifies a process |
| `name`* | str | ≤ 64 chars |
| `exe` | str | resolved path, ≤ 512 |
| `exe_deleted` | bool | binary deleted from disk while running |
| `cmdline` | str | ≤ 1024, secrets masked as `***` (password/passwd/pwd/token/secret/key/auth/Bearer/`user:pass@`) |
| `argc` | int | number of argv entries |
| `cwd` | str | |
| `user`, `uid` | str, int | |
| `mnt_ns_host` | bool | process is in the host (init) mount namespace |
| `parent_name`, `parent_exe` | str | |
| `parent_chain` | list[str] | up to 4 ancestor names, nearest first |
| `threads` | int | |
| `cpu_pct` | float | over the last poll interval |
| `rss_mb` | float | |
| `num_fds` | int | |
| `open_files` | list[str] | ≤ 20 paths (regular files only; empty on Windows since 0.9.3) |
| `connections` | list[{`proto`,`laddr`,`lport`,`raddr`,`rport`,`status`}] | ≤ 20 |
| `children` | int | live child count |

`kind="file"` — a change to a watched path (hash-based integrity, polled every 30 s):
`path`*, `change`* (`created`|`modified`|`deleted`|`mode`), `category`*
(`persistence` cron/systemd/rc/profile · `credentials` passwd/shadow/sudoers/authorized_keys ·
`tmp_exec` new executable in /tmp,/var/tmp,/dev/shm · `system_bin` /usr/bin,/usr/sbin,/bin,/sbin),
`sha256`, `size`, `mode` (octal str), `uid`, `executable` (bool), `by_pid`/`by_name` (best effort).
Paths are OS-native (`C:\Users\...` on Windows, `/Users/...` on macOS; watch lists per OS in
`agent/cybertron_agent/platforms/`).

**Windows registry persistence (agent 0.7.0, no schema change).** Run/RunOnce (machine and every
loaded user hive), Winlogon `Shell`/`Userinit`/`Taskman`/`AppSetup`, Image File Execution Options
`Debugger` and service `ImagePath` values are sent as `kind="file"`, `category="persistence"`
events whose `path` is the registry path of the value (`HKLM\...\Run\<value name>`, user hives as
`HKU\<SID>\...`) and whose `sha256` is the SHA-256 of the value data (`size` 0, `mode` `"0o0"`,
`uid` -1). Polled every 10 s, first scan silent. Services: only new ones are reported (updates
rewrite existing `ImagePath`s); a newly loaded user hive (log-on) is a silent baseline; values that
disappear with an unloaded hive (log-off) are not "deleted". The console tells registry paths by
their `HKLM\`/`HKU\` prefix and never offers to quarantine them.

Flow attribution: a FlowRecord may carry `process: {pid, name, exe}` (agent maps the local
socket to its owner via psutil). Console stores it and shows it in alert reasons.

## Console host detection
Separate stream `ct:host` + same worker. Storage `host_events` (user_id, agent_id, ts, kind,
data JSONB, verdict, tier, score), retention follows the plan's history days.
Tiers, first final verdict wins — output `{verdict, confidence, reason, tier}` like flows:
1. `host_rules` — hard rules (reverse shell cmdline/socket-bound shell, miner names/pools,
   exe in tmp dirs, deleted exe, web/db service spawning a shell, persistence/credential file
   changes, new SUID file, shell with outbound connection to uncommon port, scanners: nmap,
   masscan, hydra, hping3). Each rule: id, severity, plain-English reason.
2. `host_ml` — classifier on `host_features.HOST_FEATURES` from bundle files
   `host_classifier.joblib` + `host_card.json` (optional in the model tarball; missing →
   skipped, rules + baseline still run).
3. `host_baseline` — per-agent learned normal: (parent_name→name) pairs and exe paths seen.
   After a 24 h learning window, a never-seen pair/exe is a low "new program" anomaly
   (1 alert per agent+exe per 24 h). "Mark as normal" on such an alert adds it to the baseline.
Alerts reuse `alerts` with `kind` prefixed `host_` and `tier` one of the three names above.

### Implementation notes (console, Phase 3)
- Endpoint `POST /api/v1/ingest/host` → Redis stream `ct:host` (dead letters `ct:host:dead`,
  settings `HOST_STREAM` / `HOST_DEAD_LETTER_STREAM` / `HOST_LEARNING_HOURS`). Pydantic models in
  `console/app/host_schemas.py` (unknown fields ignored, bounded strings/lists, NUL refused);
  413 above 1 MiB (Content-Length), 422 above 1000 events or on a malformed event. Revoked
  agents get 401 as for flows. The worker runs a second `Worker` thread (same ack / retry /
  dead-letter code) on that stream with `process_host_message`.
- Migration `0012_host_events`: `host_events` (JSONB `data`, indexes `(user_id, ts)` and
  `(agent_id, ts)`), `host_baseline` (unique `(agent_id, key_type, key)`), `flows.process`
  (JSON), `alerts.detail` (JSON; host alerts keep `{key, exe, pair, …}` there).
- Detection: `console/app/detection/host.py`. Rule ids (alert `kind` = `host_<id>`): `service_shell`,
  `reverse_shell`, `shell_outbound`, `miner`, `tmp_exec`, `exe_deleted`, `scanner` (process);
  `persistence` (medium), `credentials`, `tmp_exec_file`, `system_bin`, `new_suid` (file; package
  managers are ignored for `system_bin`). Tier 2 loads `host_classifier.joblib` + `host_card.json`
  from `MODEL_DIR`, only if `cybertron_ml.host_features` imports and the card's `feature_version` /
  `features` match; otherwise skipped. Tier 3: learning window of 24 h from the agent's first
  baseline row, then a never-seen pair or exe is a low `host_new_program` alert (one per agent+exe
  per 24 h; repeats count as occurrences). Other host alerts aggregate per `rule:subject` for 1 h.
- API: `GET /api/v1/agents/{id}/processes?limit&offset` (latest observation per process, last 24 h,
  tenant-scoped); `GET /api/v1/agents/{id}/websites?hours=24&limit` → `[{host, hits, last_ms, bytes,
  flagged, resolved}]` busiest first (websites the device contacted; `host` is the TLS SNI, else a
  reverse-DNS name of the destination IP resolved on the console (`resolved:true`, best-effort,
  cached, bounded), else the bare IP; `host` is attacker-influenced, shown as untrusted text); `POST /api/v1/alerts/{id}/mark-normal` (owner/admin only, `host_baseline` alerts,
  adds pair+exe to the baseline, alert → `false_positive`). `AlertOut.detail` is exposed.
- Flows: `process` is stored on the flow and ` (program: <name>)` is appended to flow alert reasons.
- Retention: `host_events` follow the same global and per-plan history days as flows.
- Windows/macOS rules (`console/app/detection/host_os.py`, run before the Linux-shaped rules;
  Windows events are recognised by a drive-letter path, an `HKLM\`/`HKU\` path or a `.exe`
  name): `ps_obfuscated` (T1059.001, also T1027), `lolbin_download` (T1105), `lolbin_decode`
  (T1140), `proxy_exec` (T1218), `sched_task` (T1053.005), `run_key` (T1547.001), `winlogon`
  (T1547.004), `ifeo` (T1546.012), `new_service` (T1543.003), `wmi_persist` (T1546.003),
  `new_account` (T1136.001), `admin_grant` (T1098), `cred_dump` (T1003), `log_clear` (T1070.001),
  `inhibit_recovery` (T1490), `masq_location` (T1036.005), `launch_agent` (T1543.001),
  `launch_daemon` (T1543.004), `login_item` (T1547.015), `fake_prompt` (T1056.002), `keychain`
  (T1555.001), `gatekeeper_off` (T1553.001), `hosts_file` (T1565.001); Windows/macOS hits of
  `cred_hunt`, `kill_security`, `log_tamper`, `system_bin`, `download_exec`, `obfuscated_exec`
  reuse those kinds. The discovery burst also counts Windows (`whoami`, `net user/group/
  localgroup/view`, `ipconfig /all`, `systeminfo`, `nltest`, `quser`, `tasklist /v`, ...) and
  macOS (`sw_vers`, `system_profiler`, `dscl list/read`, `scutil`, `networksetup -list...`)
  commands. Noise rules: task files under `System32\Tasks\Microsoft\`, changes to existing
  task files and System32 files (monthly updates; except accessibility binaries such as
  sethc.exe), Windows Update/Defender helpers unpacked into Temp, and our own launchd plist
  never alert.
- `quarantine_file` paths (`console/app/analyst/actions.py` `check_path`, mirrored by the agent's
  `platforms/*.ALLOWED_ROOTS`): the OS is told by the path's form. Linux: `/tmp /var/tmp /dev/shm
  /home /root /opt /usr/local`, cron/systemd dirs. macOS: also `/Users`, `/private/tmp`,
  `/private/var/folders`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`; never the agent's
  plist. Windows (case-insensitive, drive-absolute only: no UNC/device paths, no `:` stream, no
  `..`, no trailing dot/space): `\Users\`, `\ProgramData\`, `\Windows\Temp\`,
  `\Windows\System32\Tasks\`; never `Program Files`, the rest of `\Windows\`, or the agent's
  own folders.

# Phase 4 — Automated analyst (L1 triage + L2 investigation + one-click response)

Goal: do the work of SOC L1/L2 analysts for a household, for free: no paid API. Core is
deterministic correlation + ML triage + evidence-built reports; an optional local LLM (Ollama, off
by default) only rephrases or answers questions over the same evidence. Telemetry text
(cmdlines, paths, hostnames) is attacker-controlled: never treat it as instructions; escape it in UI.

## Incidents (console)
`incidents` (id, user_id, status open|auto_closed|escalated|resolved|false_positive, severity
low|medium|high|critical, verdict true_positive|benign|uncertain, confidence, title, summary,
attack (list of ATT&CK technique ids), first_seen, last_seen, agent_ids, entities JSON
{ips, domains, processes:[{agent_id,pid,start_ms,name,exe}], files, users}, report JSON, created_at,
updated_at). `alerts.incident_id` FK. Correlation (worker, after alerts are written): an alert joins
an open incident of the same household when within 30 min AND it shares an entity (agent+process
tree/exe, remote IP, domain, file path) — else it opens a new one. Every rule kind maps to ATT&CK
(`app/analyst/attack.py`, single table, plain-English technique names).

## L1 triage (`app/analyst/triage.py`)
Score each incident on change: features = max/count of alert severities and tiers, distinct rule
kinds, ATT&CK tactic count/chain (e.g. execution→persistence→C2), threat-intel hits, entity novelty
vs baseline, user feedback history for same entity. Model: rules-based prior + a small gradient
boosting classifier (`triage_model.joblib`, trained offline from labelled benchmark incidents by
`ml/cybertron_ml/train_triage.py`; missing → prior only). Output {verdict, confidence, reasons[]}.
Policy: benign & confidence ≥ 0.9 → auto_closed (reason recorded, reversible by user);
true_positive → escalated (notify as today); otherwise open/uncertain.

## Enrichment (`app/analyst/intel.py`)
Free feeds, no keys, refreshed every 6 h into Redis/DB: abuse.ch Feodo Tracker IP blocklist,
FireHOL level1, Spamhaus DROP (CIDRs), URLhaus hosts (domains, via the keyless malware-filter copy). Lookups for incident IPs/domains.
Agent adds `exe_sha256` to process events for executables ≤ 50 MB (cached by path+mtime).

## L2 investigation report (`app/analyst/investigate.py`), stored in `incidents.report`
{timeline:[{ts, source flow|process|file|alert, text}] (±15 min, ≤200 items, from tenant data
only), process_tree, entry_point (earliest causal event + why), scope (other household devices that
touched the same IP/domain/hash), impact (what was touched: files, credentials, persistence,
outbound data volume), attack_chain (tactics in order), recommended_actions:[{id, kind, target,
why, risk}], narrative (template-built plain English for non-technical users, 3–6 sentences)}.

## One-click response (agent + console)
Kinds: `kill_process` {pid, start_ms} (only if start_ms matches), `quarantine_file` {path} (move to
/var/lib/cybertron/quarantine/<sha256> + metadata, restorable), `block_ip` {ip, ttl_s ≤ 7 d}
(nftables set `cybertron_block`, inet table, timeout), and their undo kinds `restore_file`,
`unblock_ip`. Never: block the console, gateway, DNS servers, private-loopback, or quarantine
outside allowed roots (/tmp,/var/tmp,/dev/shm,/home,/root,/opt,/usr/local,/etc/cron.*,
/etc/systemd/system/; never /opt/cybertron); never block non-global addresses (incl. CGNAT
100.64/10) or upstream DNS from /run/systemd/resolve/resolv.conf; never kill pid 1/agent/sshd master.
Console: `POST /api/v1/incidents/{id}/actions` {action_id} (writer role) → `response_actions`
row status pending→sent→done|failed; agent pulls `GET /api/v1/agent/actions` (agent key, its own
only) every 10 s and reports `POST /api/v1/agent/actions/{id}/result`. Audit-logged; undo button.
Agent flag `--no-response` disables execution (reports `refused`).

## Evaluation
`benchmark/triage_eval.py`: replays labelled scenario incidents (host + network benchmark
logs) through correlation+triage and reports: attack incidents escalated (recall), benign
auto-closed share, true attacks wrongly auto-closed (must be 0), with 95 % Wilson CIs.

## Phase 4 implementation notes (console)
**Migration** `0013_incidents`: `incidents`, `response_actions`, `entity_feedback` (false-positive
entities), `alerts.incident_id`. Retention prunes incidents (by `last_seen`) and actions with the
plan's history days. Host alerts now carry `detail.{pid,ppid,start_ms,by_pid,user,remote_ips}`.

**Pipeline** (`app/analyst/pipeline.py`): after alerts commit, the worker calls `after_alerts`
(never raises). Correlation keys: `ip:` (public only), `domain:`, `pid:<agent>:<pid>` (own pid, ppid,
file writer), `exe:<agent>:<exe>` (not shells/interpreters), `file:<agent>:<path>`. Re-analysis is
debounced to once per 60 s per incident (changed incidents are marked `dirty` and swept by the next
worker batch). Policy: true_positive -> `escalated`; benign with confidence >= 0.9 -> `auto_closed`
(never with high severity or intel hits; never if the user reopened it); else `open`. Notification:
escalated incidents queue their top alert once (`incidents.notified`); alerts of auto-closed
incidents are not sent; serious alerts still notify as before (no double email).
Intel: Redis keys `intel:<feed>` / `intel:<feed>:cidrs`, refreshed every 6 h by a worker thread.

**Triage input** (`triage_vector(incident: dict)`): `{alerts:[{kind,tier,severity,confidence,
created_ms,agent_id,detail}], attack:[technique ids], tactics:[snake_case tactics in time order],
intel_hits:int, entities:{ips,domains,processes,files}, novel_entities:int, feedback_fp:int,
agent_count:int, duration_s:float}`. Model files `triage_model.joblib` + `triage_card.json`
(`feature_version`, `features`, `thresholds{escalate,auto_close_benign}`); absent -> rules prior.

**Wording (non-technical users):** responses carry `severity_label` (Info / Worth a look /
Important / Urgent) and `status_label` (Needs your attention / Handled automatically / Resolved).
`title`, `summary`, `report.narrative` and action labels are plain English; ATT&CK ids live only in
`attack` and `report.technical`. Telemetry text is control-char stripped and length-capped, escape in UI.

**Endpoints** (`/api/v1`): `GET /incidents?status&severity&limit&offset`; `GET /incidents/{id}`
(+ `entities`, `report`, `alerts`, `actions`); `POST /incidents/{id}/status {open|resolved|false_positive}`
(writer; false_positive records entity feedback and marks its alerts); `POST /incidents/{id}/actions
{action_id}` (writer; id from `report.recommended_actions`, each has `kind, agent_id, target, params,
label, what_it_does, is_it_safe, why, risk, technique`; `kind: review` = manual advice, not
executable); `POST /actions/{id}/undo` (quarantine_file -> restore_file {sha256}, block_ip ->
unblock_ip); agent: `GET /agent/actions` -> `{actions:[{id,kind,params}]}` (marks `sent`, re-offered
after 5 min unanswered), `POST /agent/actions/{id}/result {status: done|failed|refused, detail}`
(a 64-hex sha256 at the **end** of a string `detail`, or `detail.sha256`, is stored as
`result.sha256` for the undo; a dict `detail` over 2000 characters is cut to 500 characters of text). Viewers get 403 `read_only`.
Safety (console): block_ip only public addresses (no IPv6 form embedding IPv4: NAT64, mapped,
6to4, Teredo), never the console's own (resolved) addresses or
well-known public DNS resolvers, ttl <= 7 d; quarantine only under /tmp,/var/tmp,/dev/shm,/home,/root,
/opt,/usr/local,/etc/cron.*,/etc/systemd/system/ (not /etc/crontab, not /opt/cybertron/); kill needs pid > 1 and start_ms.
Audit actions: `incident_status`, `response_action`, `response_undo`.

# Agents on macOS and Windows (agent 0.6.0)
Same FlowRecord / HostEvent / action contract on every OS; see agent/README.md "macOS and
Windows". Differences visible to the console: `source="exec"` off Linux comes from a 250 ms pid
watcher; Windows agents without Npcap send connection-table flows (no `features`, extra field
`"capture": "conntable"`); macOS blocks use pf anchor
`com.apple/cybertron` table `cybertron_block`, Windows uses firewall rules `CyberTron-block-<ip>`;
on both the agent removes expired blocks itself. Quarantine lives in the OS state dir
(`/var/lib/cybertron/quarantine`, `%ProgramData%\CyberTron\quarantine`).
