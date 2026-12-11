# CyberTron — Red-Team Assessment, Round 1

Scope: local dev stack at `http://localhost:8080` (Docker Compose) + source in this repo.
Method: source review of `console/`, `agent/`, `frontend/`, `deploy/`, `.github/`, plus live
verification against the running stack. No external hosts were contacted. No source files were
modified. Test users/agents/rules were created; no poison data was injected into the live Redis
stream (see CT-01 reproduction note).

Assessor role: red team (attacker). Findings were then fixed by the blue team (see the **Status**
column and the "Fix" note under each finding; remediation date 2026-12-11).

---

## Executive summary

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| CT-01 | Poison-pill flow record permanently wedges the scoring worker (cross-tenant DoS) | **High** | **fixed** |
| CT-02 | Targeted account-lockout DoS via per-email failed-login limit | Low | **fixed** (residual: per-email ceiling, see Fix) |
| CT-03 | Rate limiter / `client_ip` blindly trusts left-most `X-Forwarded-For` | Low | **fixed** |
| CT-04 | Weak password policy (8-char minimum, no common-password deny-list) | Low | **fixed** |
| CT-05 | Model artifacts loaded via joblib/pickle with no integrity/signature check | Low | **mitigated** (checksum-verified; still pickle) |
| CT-06 | User enumeration when registration is open (409 vs 201) | Info | **accepted** |

Counts: High 1, Medium 0, Low 4, Info 1.

---

## CT-01 — Poison-pill flow record permanently wedges the scoring worker (High)

**Severity reasoning:** CVSS-ish `AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:N/A:H` ≈ 7–8 (High). Lowest-privilege
credential (a single agent API key, one per enrolled device, held by any tenant) can permanently
disable detection **and** flow storage for the **entire console, all tenants**, until an operator
intervenes — and the entry re-poisons on worker restart.

**Description.** The ingest API validates a `FlowRecord` with Pydantic and `XADD`s it to the shared
`cybertron:flows` Redis stream (`console/app/api/ingest.py`, `console/app/ingest/stream.py`). The
single worker (`console/app/worker.py`) consumes the stream for *all* tenants. Two attacker-controlled
field values pass Pydantic but crash `process_message`, and the crash is **not** acknowledged, so the
poisoned stream entry is redelivered forever and the worker never advances to newer entries.

Trigger A — non-finite `features` values:
- `console/app/schemas.py:196` — `features: dict[str, float] | None`. Pydantic v2 floats accept
  `NaN`/`Infinity` by default (no `allow_inf_nan=False`).
- `console/app/ingest/stream.py:38` — `json.dumps(..., separators=(",",":"))` serializes these as the
  tokens `NaN`/`Infinity` (default `allow_nan=True`); the worker's `json.loads` reads them back as
  `float('nan')`.
- `console/app/worker.py:78` stores them into `Flow.features`, a generic `JSON` column
  (`console/app/models/flow.py:59`). Postgres `json` rejects `NaN` (`invalid input syntax for type json`).
  The `DataError` fires at `session.commit()` (`console/app/worker.py:143`), which is **not** wrapped by
  the per-record `except (KeyError, ValueError, TypeError, AttributeError)` at
  `console/app/worker.py:109`.

Trigger B — oversized timestamp:
- `console/app/schemas.py:178` — `flow_start_ms: int = Field(ge=0)` has no upper bound.
- `console/app/worker.py:53` `_ms_to_dt` calls `datetime.fromtimestamp(int(ms)/1000.0)`. A value such
  as `10**30` raises **`OverflowError`**, which is **not** a subclass of `ValueError` and so is **not**
  caught by the per-record handler at `console/app/worker.py:109`. (`10**19` raises `ValueError`, which
  *is* caught — so the crash is specifically the very large magnitudes that overflow.)

Either exception propagates out of `process_message` → `Worker.handle` re-raises
(`console/app/worker.py:174`) → `Worker.run`'s `except Exception:` sets `read_id="0"` and sleeps 2 s
(`console/app/worker.py:229-232`). The poisoned entry was delivered but never `XACK`ed, so on the next
loop it is re-read from the consumer's pending list and crashes again — an infinite 2 s loop that never
reaches `read_id=">"`, i.e. new flows for every tenant stop being scored/stored.

**Verification (component-level, to avoid DoSing the live shared worker).** Each link was proven in the
running containers without enqueuing a real poison entry:

```
# Pydantic accepts NaN/Inf and the huge int:
docker exec cybertron-api-1 python3 -c 'from app.schemas import FlowRecord; \
  print(FlowRecord.model_validate({"flow_start_ms":1,"flow_end_ms":2,"src_ip":"1.1.1.1","src_port":1,\
  "dst_ip":"2.2.2.2","dst_port":2,"protocol":6,"bidirectional_packets":1,"bidirectional_bytes":1,\
  "features":{"x":float("nan")}}).features)'          # -> {'x': nan}

# Postgres json column rejects NaN (rolled back):
docker exec cybertron-postgres-1 psql -U cybertron -d cybertron \
  -c "BEGIN; CREATE TEMP TABLE _t(f json); INSERT INTO _t VALUES ('{\"x\": NaN}'); ROLLBACK;"
#  -> ERROR: invalid input syntax for type json / Token "NaN" is invalid.

# fromtimestamp overflow is not a ValueError:
docker exec cybertron-api-1 python3 -c 'from datetime import datetime,UTC; \
  datetime.fromtimestamp(10**30/1000.0,tz=UTC)'       # -> OverflowError
```

**Live PoC (DO NOT run against a shared/production worker — it will wedge it):** with any valid agent
key `ctk_...`:
```
curl -s -X POST -H "Authorization: Bearer ctk_..." -H 'Content-Type: application/json' \
  -d '{"flow_start_ms":1,"flow_end_ms":2,"src_ip":"1.1.1.1","src_port":1,"dst_ip":"2.2.2.2",
       "dst_port":2,"protocol":6,"bidirectional_packets":1,"bidirectional_bytes":1,
       "features":{"x":1e999}}' http://localhost:8080/api/v1/ingest   # returns 202; worker then loops
# or simply: "flow_start_ms": 1000000000000000000000000000000
```
Recovery requires manually `XACK`/`XDEL`-ing the pending entry (and it re-poisons via `xautoclaim` on
restart until removed).

**Impact.** Cross-tenant denial of service of the core detection pipeline from the lowest-privilege
credential. Also a correctness gap: malformed input silently halts scoring instead of being dropped.

**Suggested fix.**
- Reject non-finite numbers at the edge: `features: dict[str, Annotated[float, Field(allow_inf_nan=False)]]`
  (or sanitize in `_flow_row`), and bound `flow_start_ms`/`flow_end_ms`/`duration_ms` to a sane range
  (e.g. ≤ a few years from now).
- In the worker, wrap the per-message store+score (including `commit`) so a bad record/message is logged,
  `XACK`ed, and skipped (dead-letter) rather than retried forever. Catch `Exception` (covering
  `OverflowError` and DB `DataError`) around the record build and commit, and ack poison entries.
- Serialize stream payloads with `json.dumps(..., allow_nan=False)` so non-finite values fail fast at
  ingest, not deep in the worker.

**Fix (status: fixed).**
- Schema (`console/app/schemas.py` `FlowRecord`): finite numbers only (`allow_inf_nan=False`,
  incl. every `features` value); `features` ≤ 256 entries, keys 1–64 chars; `flow_start_ms` /
  `flow_end_ms` must lie in 2000-01-01 … now + 1 day; ports 0–65535, `protocol`/`ip_version`
  0–255, counts and `duration_ms` 0 … 2^53−1; strings/feature names must not contain NUL (a
  second poison vector found during the fix: Postgres `text` rejects `\u0000` with a `DataError` at
  commit). `console/app/main.py` adds a 422 handler that can echo non-finite inputs (the default
  one would itself crash trying to JSON-encode `inf`).
- Producer (`console/app/ingest/stream.py`): `json.dumps(..., allow_nan=False)`.
- Worker (`console/app/worker.py`): each record is re-validated with `FlowRecord` and invalid ones
  are skipped and counted (`"skipped"` in the result, WARNING log) — one bad flow never fails the
  message. Any exception while building/scoring/committing a message → rollback, bounded retry
  (`FLOW_MAX_DELIVERIES`=5, max of an in-memory counter and the XPENDING delivery count), then
  `XADD cybertron:flows:dead` (`entry_id, user_id, agent_id, error, attempts, failed_at, flows`)
  + `XACK`, logged at ERROR; the batch continues with the next entries. A real DB outage (no
  answer to `SELECT 1`) is not counted, so good data is not dead-lettered during an outage.
- Contract: `docs/CONTRACT.md` "FlowRecord" value bounds + "Ingest pipeline" poison handling.
- Tests (`console/tests/test_ct01_poison_pill.py`): `TestIngestSchema::test_non_finite_feature_rejected`
  (NaN/Infinity/-Infinity/1e999, single + batch), `::test_out_of_range_rejected` (huge/old/future
  timestamps, counts, ports, protocol), `::test_feature_count_and_key_length_bounded`,
  `::test_nul_characters_rejected`, `test_producer_refuses_non_finite`,
  `test_poison_records_in_stream_are_skipped_not_fatal` (the PoC payloads XADDed directly),
  `test_poison_message_dead_lettered_and_stream_keeps_flowing` (a message that always raises is
  dead-lettered after 5 attempts with error/user_id/agent_id while earlier, later and
  concurrently-arriving messages are stored), `test_database_outage_is_not_dead_lettered`,
  `test_process_message_counts_skipped`. `scripts/e2e.sh` step "ingest rejects poison values".
- Live re-run on the local stack: before the fix the PoC returned 202 and the old worker looped on
  `OverflowError` (a later good flow was never stored). After rebuilding, the new worker reclaimed
  the already-poisoned pending entry, skipped the bad records and stored the stuck good flow; the
  PoC now gets 422 (huge timestamp, `1e999`, `NaN`), and poison records XADDed straight into Redis
  (huge ts, NaN, NUL) are skipped while the good record in the same message and later messages are
  stored; pending = 0.

---

## CT-02 — Targeted account-lockout DoS via per-email failed-login limit (Low)

**Description.** `POST /auth/login` enforces 5 failed attempts / 15 min **per email**
(`console/app/api/auth.py:137,146`, `console/app/core/ratelimit.py`). The key is the (normalized)
email, independent of the attacker's IP. An attacker who knows a victim's email can deliberately submit
5 wrong passwords to lock that account for 15 minutes, repeatably.

**Reproduction (verified):** 6 logins for one email returned `401 401 401 401 401 429`, and further
*correct*-password logins in the window would also be 429 (the `check` runs before password verify).

**Impact.** Availability DoS against a specific user. This is the standard account-lockout trade-off,
hence Low.

**Suggested fix.** Prefer throttling without hard lockout (e.g. exponential backoff per IP+email, or a
CAPTCHA after N failures), or combine with the existing per-IP limit rather than letting the per-email
counter alone deny a legitimate user who knows their password.

**Fix (status: fixed).** `console/app/api/auth.py` `login`: the failed-login limit is keyed on
**(email, client IP)** (`RATE_LIMIT_LOGIN_FAILURES`=5 / 15 min) plus a per-email ceiling across
all addresses (`RATE_LIMIT_LOGIN_FAILURES_PER_EMAIL`=50 / 15 min) that still stops distributed
guessing. A success clears only its own (email, IP) counter. Residual risk (accepted): an attacker
controlling many addresses can still exhaust the 50/15 min per-email ceiling; that needs ~10+
addresses per window and is the deliberate trade-off against distributed guessing. Config:
`console/app/core/config.py`, `deploy/docker-compose.yml`, `deploy/.env.example`; contract
"Rate limiting". Tests: `console/tests/test_ct02_ct03_ratelimit.py`
`TestLockout::test_attacker_failures_do_not_lock_owner_out`,
`::test_per_email_global_ceiling_stops_distributed_guessing`; updated
`console/tests/test_security.py::TestRateLimits::test_login_failures_per_email_and_ip`. Live:
6 bad logins from the host (rotating spoofed `X-Forwarded-For`) → 429, while the correct password
from another address (inside the `web` container) → 200.

---

## CT-03 — Rate limiter / `client_ip` blindly trusts left-most `X-Forwarded-For` (Low)

**Description.** `ratelimit.client_ip` (`console/app/core/ratelimit.py:24-30`) takes the left-most
`X-Forwarded-For` entry as the client identity, with no trusted-proxy validation. All per-IP limits
(login 10/min, register 5/h, enroll 20/h) key on this value.

**Tested — currently NOT bypassable in this deployment.** Caddy v2.8.4 (`deploy/Caddyfile`,
`reverse_proxy api:8000`) does not configure `trusted_proxies`, so by its secure default it ignores
client-supplied `X-Forwarded-For` and sets it to the real peer. Rotating a spoofed header did **not**
bypass the per-IP login limit (10 × 401 then 429, regardless of a distinct `X-Forwarded-For` per request).
`api:8000` is also not published to the host (only `web` exposes 80/443 → 8080/8443), so the API cannot
be reached directly to skip Caddy.

**Why it still matters (latent / defense-in-depth).** The protection depends entirely on topology. If
anyone ever publishes the api port, adds a second/ misconfigured proxy that *appends* XFF, or sets
`trusted_proxies` too broadly, an attacker can send an arbitrary left-most XFF and (a) bypass all per-IP
limits trivially (password spraying across accounts, registration/enroll flooding) and (b) poison the
rate-limit keyspace. The application layer should not treat an unauthenticated header as ground truth.

**Suggested fix.** Derive the client IP from the trusted hop only (configure Caddy `trusted_proxies` and
read the right-most untrusted entry, or use the socket peer when behind a known single proxy). Never
publish `api:8000`. Document the proxy assumption next to `client_ip`.

**Fix (status: fixed).** `console/app/core/ratelimit.py` `client_ip`: `X-Forwarded-For` is used
only when the direct peer is in `TRUSTED_PROXIES` (default `127.0.0.1/32,::1/128,172.16.0.0/12,192.168.0.0/16`
= loopback + Docker's default bridge pools, where Caddy lives); the header is walked right to
left skipping trusted hops and the right-most untrusted address wins; from any other peer the
header is ignored. IPv4-mapped IPv6 peers are normalised; garbage hops stop the walk. Uvicorn now
runs with `--no-proxy-headers` (`console/docker-entrypoint.sh`) — previously
`--forwarded-allow-ips='*'` let uvicorn itself rewrite the peer from the left-most XFF, so the app
change alone would not have helped. Documented in `deploy/.env.example` (`TRUSTED_PROXIES`),
`deploy/docker-compose.yml`, `docs/CONTRACT.md` "Rate limiting". Tests
(`console/tests/test_ct02_ct03_ratelimit.py::TestClientIp`): `test_untrusted_peer_header_ignored`,
`test_trusted_proxy_rightmost_untrusted_hop`, `test_trusted_hops_are_skipped`,
`test_no_header_or_garbage`, `test_ipv6_and_mapped`, `test_trusted_proxies_configurable`,
`test_spoofed_xff_from_untrusted_peer_cannot_bypass_login_limit` (end to end: 10 rotating spoofed
XFF from a direct untrusted peer → the 11th is 429). The test client now connects as a trusted
loopback proxy (`console/tests/conftest.py`).

---

## CT-04 — Weak password policy (Low)

**Description.** `RegisterRequest` requires only `min_length=8` (`console/app/schemas.py:46`); no
common-password deny-list or complexity. **Verified:** registering with password `"password"` returned
201; a 7-char password returned 422.

**Impact.** Weak/guessable passwords are accepted. Combined with the per-email login limit this is
partially mitigated for online guessing, but offline risk remains if the Argon2 hashes ever leak.

**Suggested fix.** Reject a top-N common-password list and very low-entropy passwords; consider a modest
length bump (e.g. 10–12) for account creation.

**Fix (status: fixed).** `console/app/core/passwords.py` + `console/app/api/auth.py` `register`:
10–256 characters, not equal to the email or its local part (case-insensitive), not on the bundled
deny-list `console/app/core/common_passwords.txt` (10,000 most common passwords of ≥ 10 chars from
SecLists' xato-net 1M list, MIT; case-insensitive; in the image, no runtime download). Violations →
422 `{"detail": "password_too_short|password_too_long|password_is_email|password_too_common"}`; a
closed console still answers 403 `invite_required` first. Dashboard: `frontend/src/copy.js`
(`passwordHint`, `weakPassword`, `passwordTooLong`, `passwordIsEmail`, `passwordTooCommon`) and
`frontend/src/views/Login.jsx` (client-side pre-check + per-code message). There is no
change-password UI. Existing accounts are unaffected (login never re-checks). Tests:
`console/tests/test_ct04_password_policy.py` `test_weak_passwords_rejected` ("password" — the
red-team's accepted example — 9 chars, >256, "password123"/"PASSWORD123"/"qwertyuiop"/"1234567890",
email and local part), `test_strong_password_accepted_at_bounds`, `test_policy_unit`,
`test_closed_registration_checks_invite_before_policy`; test fixtures moved to compliant passwords
(`console/tests/conftest.py` `TEST_PASSWORD`, `test_auth.py`, `test_security.py`); `scripts/e2e.sh`
step "password policy" (common password → 422). e2e/benchmark already generate random 20+ char
passwords.

---

## CT-05 — Model artifacts loaded via joblib/pickle with no integrity check (Low)

**Description.** `console/app/detection/models.py:89-92` loads `classifier.joblib` / `anomaly.joblib`
with `joblib.load` (pickle = arbitrary code execution on load) in both `api` and `worker`. Artifacts
come from `deploy/fetch-model.sh`, which downloads a GitHub release tarball over HTTPS and validates
only structure (regular files present, `model_card.json` parses) — **no checksum or signature**
(`deploy/fetch-model.sh:51-91`). The directory is bind-mounted read-only (`deploy/docker-compose.yml:75`).

**Impact.** Not reachable by a tenant over the network. But anyone who can write `deploy/models/` on the
host, or who can tamper with the `SolidCode321/cybertron` release (compromised maintainer account /
GitHub, or a MITM if the chain were ever weakened), gains code execution in the console processes
(mitigated: they run as non-root uid 10001). Supply-chain risk, hence Low.

**Suggested fix.** Publish and verify a checksum/signature (e.g. cosign or a pinned SHA-256 in the repo)
for the model tarball before extraction; consider loading models with a restricted unpickler or a
non-pickle format (skops/ONNX) for the inference artifacts.

**Fix (status: mitigated).**
- Release: `ml/cybertron_ml/train.py` writes `ml/artifacts/SHA256SUMS` (tarball + the three files,
  `sha256sum` format) next to `cybertron-model.tar.gz`; `ml/README.md` §5 documents publishing it
  with every release and adding it to an existing one. The current release tarball
  (`model-2026.12.10-1`) hashes to `05b2a8943862bddd0c39f4f5e90e6c5a9c218a943618e83327c079e33a6b792c`,
  identical to `ml/artifacts/cybertron-model.tar.gz`; `ml/artifacts/SHA256SUMS` is ready for the
  lead to upload (`gh release upload model-2026.12.10-1 ml/artifacts/SHA256SUMS`).
- `deploy/fetch-model.sh`: resolves "latest" to a concrete tag, downloads `SHA256SUMS` from the same
  release (or uses `--sha256 HEX`, also `make model-fetch MODEL_SHA256=...`), verifies the tarball
  **before extracting**, then each extracted file listed in `SHA256SUMS`; missing checksum or any
  mismatch → exit 1, nothing installed (fail closed). Note: until `SHA256SUMS` is uploaded,
  `make model-fetch` refuses the current release unless `--sha256` is given.
- Console (`console/app/detection/models.py`): sha256 of every artifact in `MODEL_DIR` is computed
  before unpickling, logged at INFO, and exposed as `artifacts: {file: sha256}` in `GET /model`
  (contract updated).
- Residual (why "mitigated"): artifacts are still pickles, so whoever can write `deploy/models/` on
  the host or publish a release with a matching `SHA256SUMS` (i.e. a compromised maintainer) still
  gets code execution. A detached signature (cosign/minisign with a key pinned in the repo) or a
  non-pickle format (skops/ONNX) would close that; left for a later round.
- Tests: `console/tests/test_ct05_model_integrity.py` `test_loaded_artifact_hashes_recorded_and_exposed`,
  `test_fetch_verifies_sha256sums`, `test_fetch_fails_closed_on_tampered_tarball`,
  `test_fetch_fails_closed_without_sha256sums`, `test_fetch_explicit_pin`,
  `test_fetch_fails_closed_on_tampered_member`; `ml/tests/test_train.py::test_train_end_to_end`
  (SHA256SUMS written and correct).

---

## CT-06 — User enumeration when registration is open (Info)

**Description.** When registration is open, `POST /auth/register` returns 409 "Email already registered"
for an existing address vs 201 otherwise (`console/app/api/auth.py:91-92`), allowing enumeration. This
is rate-limited (5/h per IP) and is partly by design for an open sign-up form. Note the closed-registration
path is safe: the 403 `invite_required` check runs *before* the existence check, so a closed console does
not enumerate. Login is also safe against enumeration (a dummy Argon2 verify runs for unknown users —
`console/app/api/auth.py:141` — giving constant-ish timing).

**Suggested fix.** If enumeration matters for the deployment, return a generic 202/"check your email"
response for open registration, or gate registration behind invites (the prod default already does).

**Decision (status: accepted).** Kept the 409: on an open sign-up form the dashboard must be able to
say "there's already an account, try signing in", and a fake 201/202 would break the
register-then-login flow for no real gain while registration is open. Exposure is bounded: the
5/h-per-IP register limit can no longer be bypassed with a spoofed `X-Forwarded-For` (CT-03); the
production default (`gen-env.sh --prod/--domain`) is invite-only, where 403 `invite_required` is
returned before any existence check; the new password-policy check also runs before the existence
check, so it adds no oracle; login stays non-enumerating. Recorded in `docs/CONTRACT.md`
("Password policy" → "Open-registration enumeration"). Revisit if open registration is ever used
in production (then: email-verification flow with a uniform "check your inbox" response).

---

## Observations from the fix round (not separate findings)

- NUL (`\u0000`) in other user-supplied strings (e.g. agent `name` at enroll, heartbeat `hostname`)
  would make Postgres raise a `DataError` → a 500 for that one request only (synchronous path, no
  shared-queue impact). Low value; candidate for a shared "no control characters" string type in a
  later round.

---

## Tested and NOT vulnerable (held up)

- **Multi-tenant isolation / IDOR.** Verified with two users + two agents: user B deleting user A's
  agent → 404; `GET /agents` returns only own agents; `GET /flows?agent_id=` and alerts/rules all filter
  by `user_id` (`console/app/api/*.py`). Device-scoped rules apply the agent filter per-evaluation
  (`engine.py` `RuleTier`), so a rule cannot leak across agents/tenants. Alert aggregation keys include
  the per-tenant `agent_id`, so no cross-tenant alert suppression.
- **Auth type confusion.** User JWT on `/ingest` → 401 (agent dep requires `ctk_` prefix); agent key on
  `/agents` → 401 (user dep JWT-decodes a `ctk_` string and fails). `decode_access_token` pins
  `algorithms=[HS256]` (alg=none rejected) and requires `typ=="user"` and `exp`/`sub`
  (`console/app/core/security.py:44-60`).
- **Revoked agent key.** After `DELETE /agents/{id}`, the key returns 401 on ingest (verified).
- **CSRF.** Cookie-auth POST without `X-CyberTron-CSRF: 1` → 403; with the header → 201 (verified).
  Cookie is `HttpOnly; SameSite=Strict`; `Secure` is correctly off on local http and on under https
  (`cookie_secure` from `PUBLIC_URL`). No state-changing GET endpoints. Bearer requests exempt (browsers
  don't auto-attach them). No CORS headers emitted, so custom-header requirement can't be satisfied
  cross-site.
- **SECRET_KEY.** Running value is 64 chars and not the dev default; `ENV=prod` refuses the default /
  short keys (`console/app/core/config.py:56-65`).
- **SQL injection.** All DB access is SQLAlchemy ORM / parameterized `select/update/delete`; no raw text
  SQL with interpolation anywhere in `console/app`.
- **XSS / frontend.** React auto-escapes all rendered strings (agent name/hostname/os, flow
  server_name/application, rule/alert reason, invite URL). No `dangerouslySetInnerHTML`, `innerHTML`,
  `eval`, or user-controlled `href` (all `href`s are hardcoded hash routes). Strict CSP
  (`default-src 'self'; frame-ancestors 'none'; base-uri 'none'`) + `X-Frame-Options: DENY` present on
  **all** paths including `/api/*` and error/404 responses (verified).
- **Security headers.** CSP, nosniff, XFO, Referrer-Policy, Permissions-Policy present everywhere; HSTS
  only under https (correct).
- **Path traversal.** `/downloads/*` and `/install.sh` are fixed FastAPI routes (no path parameter);
  raw `/downloads/..%2f..%2fetc/passwd` returns the SPA `index.html`, never a filesystem file.
- **Oversized body.** Caddy `request_body max_size 10MB` → 413 on an 11 MB ingest (verified). Batch capped
  at 2000 flows (`IngestBatch`). Redis stream `MAXLEN ~200000` bounds memory.
- **Invite & enrollment tokens.** Single-use claims are atomic (`UPDATE ... WHERE used_at IS NULL`,
  `rowcount==1`, same transaction as the new user — `auth.py:102`, `agents.py:98`), so brute-force reuse
  / races are prevented. Codes are `cti_`/`cte_`+128-bit urlsafe (`secrets`), stored as SHA-256 — not
  brute-forceable.
- **First-user bootstrap race.** Harmless: there is no admin/first-user role to win; the "first" user has
  no elevated privilege.
- **Infrastructure.** `api`/`worker` run as non-root uid 10001; `postgres`/`redis`/`api` publish no host
  ports (only `web`); Postgres and Redis reachable only on the internal compose network. `gen-env.sh`
  writes `.env` with `umask 077` + random secrets. `restore.sh` validates `--db` as an identifier and
  uses `pg_restore --exit-on-error`.
- **CI.** Uses `pull_request` (not `pull_request_target`), `permissions: contents: read`, and no secrets
  — untrusted PRs cannot exfiltrate secrets or run with write scope.

## Uncertainty / not fully exercised

- CT-01 was proven link-by-link in-container but the end-to-end live trigger was deliberately **not**
  injected into the shared worker (it would wedge the running stack and require manual Redis cleanup).
  Confidence is high; a safe way to confirm end-to-end is a disposable stack / an isolated worker.
- The SQLAlchemy `JSON` serializer emitting `NaN` on insert was inferred from the generic JSON type +
  Python `json.dumps` default and confirmed that Postgres rejects such JSON; the exact serializer used by
  the psycopg3 dialect was not instrumented at insert time.
