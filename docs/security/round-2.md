# CyberTron — Red-Team Assessment, Round 2

Scope: local dev stack at `http://localhost:8080` (Docker Compose on this Mac) + source in this
repo. No external hosts (AWS / sslip.io / GitHub / PyPI / npm) were contacted. No source files were
modified, no git was run, the local DB was not destroyed. Load tests were short and bounded. Test
users/agents were created under a throwaway tenant; no poison data was injected into the shared Redis
stream (the CT-01 pipeline was exercised only through the hardened ingest edge, which rejects it).

Assessor role: red team (attacker), round 2. Goal: (1) try to bypass the round-1 fixes CT-01…CT-05,
(2) break new ground. Findings were then fixed by the blue team (see the **Status** column and the
"Fix" note under each finding; remediation date 2026-12-11).

Date: 2026-12-11.

---

## Executive summary

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| CT2-01 | NUL byte in enroll / heartbeat / rule string fields → unhandled `DataError` 500 | **Low** | **fixed** |
| CT2-02 | Bidi-override / control chars / homoglyphs accepted & stored in device names (dashboard UI spoofing) | **Low** | **fixed** (homoglyphs: residual, see Fix) |
| CT2-03 | Logout does not invalidate the JWT (no server-side session revocation) | **Low** | **fixed** |
| CT2-04 | Session cookie is not isolated by port on `localhost` (dev-only) | **Info** | **accepted** (dev); prod hardened with `__Host-` |
| CT2-05 | Vulnerable dependency in the agent: requests 2.32.3 | **Low** | **fixed** |

Counts: Critical 0, High 0, Medium 0, Low 4, Info 1.

Headline: **every round-1 fix held up** under the round-2 bypass attempts (CT-01…CT-05, see
"Tested and NOT vulnerable"). The new findings are all low-impact, self-scoped error-handling /
input-neutralisation gaps with no cross-tenant or unauthenticated-privilege path.

---

## CT2-01 — NUL byte in enroll / heartbeat / rule string fields → unhandled 500 (Low)

**Description.** Round 1 added a `_no_nul` validator to every `FlowRecord` string field
(`console/app/schemas.py`) because Postgres `text`/`varchar` cannot store `\u0000` and the write
fails at commit. That validator was **not** applied to the other user-supplied string fields on the
synchronous endpoints. `EnrollRequest` (`name`, `hostname`, `os`, `agent_version`),
`HeartbeatRequest` (`hostname`, `os`, `agent_version`) and `RuleCreate.reason` accept any string up to
their length cap, including NUL. The value reaches `session.commit()` and psycopg3 raises
`DataError: PostgreSQL text fields cannot contain NUL (0x00) bytes`, which is unhandled → HTTP 500.
(Rule `value` is safe — `normalize_rule_value` re-serialises IPs/ports/hostnames and would reject NUL;
only free-text `reason` is exposed.)

**Files.** `console/app/schemas.py` (`EnrollRequest`, `HeartbeatRequest`, `RuleCreate` — no NUL
validator); sinks `console/app/api/agents.py` `enroll` / `heartbeat`, `console/app/api/rules.py`
`create_rule`; `console/app/core/db.py` `get_db` (no explicit rollback; relies on `session.close()`).

**PoC against localhost (all three return 500):**
```
# enroll name with NUL (needs a fresh enrollment token ET):
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/api/v1/agents/enroll \
  -H 'Content-Type: application/json' \
  --data-binary $'{"token":"'"$ET"'","name":"dev\u0000x"}'            # -> 500
# heartbeat hostname with NUL (agent key AK):
python3 -c 'import json,urllib.request as u;u.urlopen(u.Request("http://localhost:8080/api/v1/agents/heartbeat",\
  data=json.dumps({"hostname":"h\u0000e","ips":["10.0.0.5"]}).encode(),\
  headers={"Content-Type":"application/json","Authorization":"Bearer '"$AK"'"}))'  # -> HTTP 500
# rule reason with NUL (user JWT TOK):
python3 -c 'import json,urllib.request as u;u.urlopen(u.Request("http://localhost:8080/api/v1/rules",\
  data=json.dumps({"action":"deny","field":"dst_ip","value":"9.9.9.9","reason":"b\u0000d"}).encode(),\
  headers={"Content-Type":"application/json","Authorization":"Bearer '"$TOK"'"}))'  # -> HTTP 500
```
Verified live: all three returned 500; the api log shows the `psycopg.DataError` traceback (the SQL +
bound parameters are logged server-side, not returned to the client — the body is only
`Internal Server Error`).

**Impact.** Low and self-scoped. The caller can only crash *their own* request (enroll needs the
tenant's own enrollment token; heartbeat/rule need the tenant's own agent key / JWT). No cross-tenant
effect and no shared-queue wedge (unlike CT-01 these are synchronous; the session rolls back on close).
The real defects are (a) an inconsistency with the round-1 NUL handling and (b) an unhandled exception
surfacing as a bare 500 rather than a clean 422. Observation: an immediate follow-up request issued in
the same millisecond as the NUL-enroll 500 occasionally returned a transient Caddy **502** (the pooled
DB connection is mid-rollback); it self-heals within <0.5 s and the enrollment token is **not** consumed
(the claim is rolled back — re-tested twice, the clean retry returned 201). So no token-burn, but the
pool briefly serving a 502 is a minor robustness smell worth a look.

**Suggested fix.** Reuse the round-1 `_no_nul` validator as a shared constrained-string type (e.g.
`NoNulStr = Annotated[str, AfterValidator(reject_nul)]`) and apply it to every user-supplied string on
`EnrollRequest`, `HeartbeatRequest` and `RuleCreate.reason` (and, with CT2-02, strip/reject other
control characters). Separately, give `get_db` an explicit `except: db.rollback()` so a failed write
never leaves a half-rolled-back connection in the pool.

**Fix (status: fixed).**
- Shared string validators in `console/app/schemas.py`: `reject_nul`, `reject_unsafe`,
  `strip_unsafe` and the annotated types `NoNulStr`, `SafeStr`, `CleanStr`, `HostnameStr` /
  `OsStr` / `VersionStr` (lengths enforced before cleaning). Applied to every user/agent string
  field: `Credentials.email` (login + register), `RegisterRequest.invite_code`,
  `EnrollRequest.token/name/hostname/os/agent_version`, `HeartbeatRequest.hostname/os/agent_version`,
  `RuleCreate.reason` and `normalize_rule_value` (rule `value`, also used by promote); `FlowRecord`
  keeps its round-1 NUL checks. NUL → 422 everywhere. (Promote / alert-patch bodies are enums.)
- `console/app/core/db.py` `get_db`: explicit `rollback()` on any exception before `close()`
  (addresses the pooled-connection 502 window); `tests/conftest.py` override mirrors it.
- `console/app/main.py`: global `DataError` handler → 422 `{"detail":"invalid_input"}` (SQL and
  parameters only in the server log, at WARNING) — so any field that slips past the schemas can no
  longer produce a 500.
- Contract: `docs/CONTRACT.md` "Untrusted strings (CT2-01 / CT2-02)".
- Tests (`console/tests/test_round2.py`): `TestNulRejected::test_enroll[name|hostname|os|agent_version|token]`
  (also asserts the token is not consumed), `::test_heartbeat[hostname|os|agent_version]`,
  `::test_rules` (reason, server_name value, IP value), `::test_auth_email[/auth/login|/auth/register]`,
  `::test_invite_code`, `::test_promote_body`, `test_get_db_rolls_back_on_error`,
  `test_get_db_no_rollback_on_success`, `test_data_error_maps_to_422`. Before the fix the enroll /
  heartbeat / rule / email cases were accepted (the test DB is SQLite, which stores NUL; Postgres
  then 500'd). `scripts/e2e.sh` step "untrusted strings".
- Live re-run (rebuilt stack): enroll name NUL → **422** (clean retry with the same token → 201,
  not consumed), heartbeat hostname NUL → **422**, rule reason NUL → **422**, login email NUL →
  **422**; no `DataError` traceback in the api log.

---

## CT2-02 — Bidi/control/homoglyph characters stored in device names → dashboard UI spoofing (Low)

**Description.** Identity strings that are rendered in the dashboard — agent `name`, `hostname`, `os`,
and flow `requested_server_name` / `application_name` — accept arbitrary Unicode including
right-to-left / left-to-right override controls (`U+202E`, `U+202D`), other C0 control bytes (`\x07`
BEL, `\r`, `\n`), and homoglyphs. Only NUL is unstorable (CT2-01); everything else is stored verbatim
and returned by `GET /agents` and `GET /flows`. React escapes HTML (so this is **not** XSS — confirmed
in round 1), but it does **not** neutralise bidi-override or control characters, which reorder/garble
the displayed text. Phase 1c-a added `GET /console-info` precisely so the dashboard can say "this is
your CyberTron server"; a device whose name embeds a bidi override or homoglyphs can visually
impersonate that banner or another device.

**Files.** `console/app/schemas.py` `EnrollRequest` / `HeartbeatRequest` / `FlowRecord` string fields
(length-only validation); rendered in `frontend/src/` device/flow views.

**PoC against localhost (enroll + read back, verified):**
```
# name = "CyberTron Server <U+202E><BEL><LF>your-console", hostname = "<U+202D>admin"
python3 -c 'import json,urllib.request as u;print(u.urlopen(u.Request(\
 "http://localhost:8080/api/v1/agents/enroll",\
 data=json.dumps({"token":"'"$ET"'","name":"CyberTron Server ‮\u0007\nyour-console",\
 "hostname":"‭admin","os":"Linux"}).encode(),\
 headers={"Content-Type":"application/json"})).status)'         # -> 201
# GET /agents returns name repr: 'CyberTron Server ‮\x07\nyour-console'  (stored verbatim)
```
`requested_server_name:"evil\r\nX"` on `/ingest` is likewise accepted (202) and stored.

**Impact.** Low. Tenant isolation means a user sees only their own agents, so an attacker principally
spoofs **their own** view; the realistic victim path is a shared/family account or social-engineering a
user into running `install.sh --name "<crafted>"`. No XSS (React escaping holds). There is also a
latent log-injection angle (newlines in names) if any component later logs these fields unescaped — not
demonstrated here.

**Suggested fix.** Reject or strip Unicode control characters (C0/C1 except tab) and bidirectional
format controls (`U+202A–202E`, `U+2066–2069`, `U+200E/200F`) from all identity/display strings at the
schema edge; optionally NFC-normalise. Have the dashboard render names with `unicode-bidi: isolate` /
`dir="ltr"` as defence in depth.

**Fix (status: fixed; homoglyphs are a residual).**
- API boundary (`console/app/schemas.py`): **person-chosen** display text — device `name` (enroll),
  rule `reason`, rule `value`, `email`, `invite_code` — is **rejected** (422 "must not contain
  control or text-direction characters") if it contains a C0/C1 control (U+0000–U+001F,
  U+007F–U+009F) or a bidi control (U+202A–U+202E, U+2066–U+2069, U+200E/U+200F, U+061C); a blank
  device name is rejected. **Machine-reported** strings — enroll/heartbeat `hostname`, `os`,
  `agent_version`, flow `application_name` / `requested_server_name` — are **sanitised** (those
  characters stripped; empty afterwards = absent) so a heartbeat or flow batch is never dropped.
- Dashboard (defence in depth): `frontend/src/people.js` `cleanText` / `cleanAgent` / `cleanFlow`
  strip the same set; `frontend/src/api.js` applies them to `GET /agents` and `GET /flows` before
  any view sees the data, and `buildDirectory` cleans again. Device names, hostnames, OS, version,
  server and application names render in elements with class `untrusted`
  (`frontend/src/styles.css`: `unicode-bidi: isolate`) in `DeviceCard.jsx` and `Activity.jsx`. The
  "your CyberTron server" label comes only from `GET /console-info` addresses, and those now take
  precedence over any address a device reports in its heartbeat (`resolve` in `people.js`), so a
  device can neither take the server's label nor hide the server behind its own name.
- Residual: homoglyphs (e.g. Cyrillic "С" in "СyberTron") are ordinary letters and are still
  accepted — blocking them would break legitimate non-Latin device names. A device can only ever be
  shown as a *device* (its own card/name), never under the server label.
- Tests (`console/tests/test_round2.py`): `TestUnsafeCharacters::test_enroll_name_rejected[...]`
  (16 characters), `::test_red_team_poc_name_rejected`, `::test_ordinary_unicode_names_still_accepted`,
  `::test_blank_name_rejected`, `::test_enroll_machine_fields_sanitised`,
  `::test_heartbeat_sanitised_not_rejected`, `::test_heartbeat_all_unsafe_keeps_previous`,
  `::test_flow_strings_sanitised`, `::test_ingest_sanitises_instead_of_dropping`,
  `::test_rule_reason_rejected`, `::test_rule_reason_plain_ok`, `::test_email_with_bidi_rejected`.
  Frontend: `npm run build` passes; `cleanText` / server-precedence smoke-checked with node.
- Live re-run: the PoC enroll (`"CyberTron Server \u202e\u0007\nyour-console"`) → **422**; hostname
  `"\u202dadmin"` / os `"Lin\u202eux"` stored as `admin` / `Linux`; ingest
  `requested_server_name:"evil\r\nX"` → 202 and stored as `evilX`.

---

## CT2-03 — Logout does not invalidate the JWT (no server-side revocation) (Low)

**Description.** `POST /auth/logout` only clears the `ct_session` cookie
(`console/app/api/auth.py` `logout` → `_clear_session_cookie`); it does not revoke the token. JWTs are
stateless (`console/app/core/security.py`), there is no denylist / token-version column, and
`get_current_user` accepts any unexpired, correctly-signed token. The login response also returns the
raw `access_token` in JSON. Therefore a token that was captured (e.g. from the JSON body, a proxy log,
or an XSS in another app on the same origin) stays valid for the full `JWT_EXPIRE_MINUTES` (default
720 min = 12 h) **after the user logs out** — logout gives no protection against a leaked token.

**Files.** `console/app/api/auth.py` `logout`; `console/app/core/security.py` `decode_access_token`;
`console/app/api/deps.py` `get_current_user`.

**PoC against localhost (verified):**
```
TOK=<access_token from POST /auth/login>
curl -s -o /dev/null -w 'logout:%{http_code}\n' -X POST http://localhost:8080/api/v1/auth/logout \
  -H "Authorization: Bearer $TOK" -H 'X-CyberTron-CSRF: 1'           # -> 204
curl -s -o /dev/null -w 'me-after-logout:%{http_code}\n' http://localhost:8080/api/v1/auth/me \
  -H "Authorization: Bearer $TOK"                                    # -> 200 (token still valid)
```

**Impact.** Low. This is the standard stateless-JWT trade-off and the browser dashboard (cookie-based)
is largely unaffected for the common case. It matters when a token leaks or on a shared device: "log
out" does not actually end the session. (Account deletion `DELETE /auth/me` *does* invalidate — the
user row is gone, so `get_current_user` 401s — only logout is affected.)

**Suggested fix.** Add server-side revocation: a per-user `token_version` (or `password_changed_at`)
claim checked on decode, bumped on logout-all / password change; or a short-lived access token (≤15 min)
plus a revocable refresh token; or a Redis denylist of jti until `exp`. At minimum, shorten
`JWT_EXPIRE_MINUTES` and document that logout is cookie-only.

**Fix (status: fixed).**
- `console/app/core/security.py`: user JWTs carry `jti` (random, per token) and `tv` (the user's
  `token_version`); `decode_access_token` returns `TokenClaims` and refuses tokens without them
  (pre-fix tokens must sign in again once).
- `console/app/models/user.py` + migration `console/alembic/versions/0005_session_revocation.py`:
  `users.token_version` (int, default 0).
- `console/app/core/sessions.py`: `revoke` stores `revoked_jti:<jti>` in Redis with TTL = remaining
  token lifetime; `is_revoked` checks it.
- `console/app/api/deps.py` `get_current_claims` / `get_current_user`: 401 if `tv` ≠
  `users.token_version` or the jti is revoked.
- `console/app/api/auth.py`: `POST /auth/logout` revokes the presented token (bearer or cookie),
  still always 204 + cookie cleared; new `POST /auth/logout-all` bumps `token_version` (all of the
  user's tokens die, durable in Postgres) and clears the cookie.
- Redis-down trade-off (documented in `docs/CONTRACT.md` "Session revocation"): logout still clears
  the cookie and returns 204 but logs WARNING `logout is cookie-only`; the jti check fails open
  (warning), like the rate limiter, so an outage never logs everyone out. `logout-all` does not need
  Redis.
- Dashboard: account menu item "Sign out on all devices" (`frontend/src/components/Nav.jsx`,
  `api.js` `logoutAll`, `copy.js` `nav.signOutEverywhere`).
- Tests (`console/tests/test_round2.py` `TestSessionRevocation`): `test_token_rejected_after_logout`
  (the PoC; 200 before the fix), `test_other_sessions_survive_single_logout`,
  `test_logout_ttl_matches_remaining_lifetime`, `test_cookie_logout_revokes_cookie_token`,
  `test_logout_all_rejects_every_session`, `test_logout_all_only_affects_that_user`,
  `test_logout_all_requires_auth_and_csrf`, `test_legacy_token_without_jti_rejected`,
  `test_stale_token_version_rejected`, `test_logout_without_token_still_204`,
  `test_redis_down_logout_still_clears_cookie`. `scripts/e2e.sh` step "logout revokes the token
  server-side".
- Live re-run: logout → 204, `GET /auth/me` with the same token → **401** (was 200); after
  `logout-all` both of two other sessions → **401**.

---

## CT2-04 — Session cookie not isolated by port on localhost (Info, dev-only)

**Description.** `ct_session` is set with `Path=/; HttpOnly; SameSite=Strict` and no `Domain`
(`console/app/api/auth.py` `_set_session_cookie`). Cookies are not scoped by port, so any other service
a developer runs on `localhost:<other-port>` shares the `localhost` cookie jar with the console on
`:8080`. `HttpOnly` + `SameSite=Strict` + the `X-CyberTron-CSRF` requirement substantially limit abuse,
and in production the console is on its own host (`SITE_ADDRESS`), so this is a local-dev artefact only.

**Files.** `console/app/api/auth.py` `_set_session_cookie`.

**Impact.** Info. Only relevant to the shared `localhost` origin during development; no production path.

**Suggested fix.** Document it; optionally add a `__Host-` cookie-name prefix (requires `Secure`, so
https only) for the production deployment to enforce host-scoping.

---

**Fix (status: accepted for dev; hardened for prod).** The port-sharing is inherent to how browsers
scope cookies on `localhost` and only affects a developer machine; production runs the console on
its own host. When `PUBLIC_URL` is https the cookie is now named **`__Host-ct_session`**
(`console/app/api/deps.py` `session_cookie_name`), which makes browsers enforce `Secure`, `Path=/`
and no `Domain`; only the scheme-matching name is read. Plain-http dev keeps `ct_session`.
Tests: `console/tests/test_round2.py` `TestCookieName::test_https_uses_host_prefix` (also checks
the unprefixed name is ignored on https), `::test_http_dev_keeps_plain_name`;
`tests/test_security.py` cookie tests updated to the prefixed name. Documented in
`docs/CONTRACT.md` "Sessions".

---

## Tested and NOT vulnerable (round-1 fixes that held + new probes)

**CT-01 — poison-pill ingest (held).** On `POST /ingest` all of the following returned **422** and
never reached the stream: `1e999`, raw-token `NaN` / `Infinity` in a feature, `flow_start_ms=10**30`,
`bidirectional_packets=2**60`, nested array/object as a feature value, feature key >64 chars, >256
features, NUL in `src_ip`, `\u0000` feature key (as a JSON unicode escape). Finite edge values that are
genuinely storable (`-0.0`, large-but-finite floats) are accepted (202) and are not poison. The worker
additionally re-validates every record and dead-letters a message only after bounded retries
(`console/app/worker.py`), so even a hand-crafted Redis entry could not wedge the pipeline. Producer
uses `json.dumps(..., allow_nan=False)` (`console/app/ingest/stream.py`).

**CT-02 — account-lockout / failed-login keying (held).** 12 failed logins for one email, each with a
different spoofed `X-Forwarded-For` **and** `Forwarded` header, produced `401×5` then `429` from the
6th on — i.e. the limit keys on (email, *real* client IP) and the rotating headers created no distinct
identities. A correct password from a different real IP would not be blocked by this counter.

**CT-03 — `X-Forwarded-For` / `Forwarded` / proxy trust (held).** Spoofed left-most and multiple XFF
values, plus a `Forwarded:` header (which `client_ip` does not read at all), had no effect through
Caddy: the real loopback peer is used. `console/app/core/ratelimit.py` honours XFF only from a trusted
peer and walks right-to-left to the right-most untrusted hop; uvicorn runs `--no-proxy-headers`; the api
port is not published to the host. Header casing is irrelevant (Starlette headers are
case-insensitive).

**CT-04 — password policy (held).** Enforced in `password_problem` on register (10–256 chars, not the
email/local-part, deny-list). No other password-setting path exists (there is no change-password
endpoint; `DELETE /auth/me` only *verifies* a password, it does not set one), so there is no alternate
path that skips the policy.

**CT-05 — model fetch / pickle load (held for the fetch path).** `deploy/fetch-model.sh` verifies the
tarball SHA-256 against `--sha256` or the release `SHA256SUMS` **before** extracting (fail-closed on a
missing/mismatching sum), extracts into a private temp dir with `--no-same-owner
--no-same-permissions`, rejects any required member that is a symlink (`-L`) or non-regular file, and
re-checks each extracted file's digest. Only the three known filenames are copied to `deploy/models/`,
so a tarball carrying extra `../`-traversal or symlink members cannot plant files outside the temp dir
(and GNU/BSD tar strip `..`/leading `/` by default). The residual from round 1 is unchanged and
**accepted/mitigated**: artifacts are still pickles, so whoever can write `deploy/models/` on the host
or publish a matching `SHA256SUMS` (a compromised maintainer) still gets code execution — not reachable
by a tenant over the network.

**Other new-ground probes, not vulnerable:**
- **HTTP method tampering.** `TRACE`, `OPTIONS`, `HEAD` on API routes → **405** (no TRACE reflection, no
  method override).
- **Over-large pagination.** `GET /flows?limit=99999` and `/alerts?limit=99999` → **422** (`Query(ge=1,
  le=500)`); no unbounded result set.
- **Duplicate JSON keys.** Accepted with last-wins semantics (standard `json` behaviour); no parser
  confusion or policy bypass observed.
- **Timing attack on agent-key lookup.** `get_current_agent` SHA-256-hashes the presented key *first*
  and looks it up by `key_hash` equality (`console/app/api/deps.py`); there is no per-character compare
  to leak, and the DB index lookup is content-independent.
- **Enrollment-token / invite guessing.** `cte_`/`cti_` + 128–256-bit `secrets` tokens, stored as
  SHA-256, single-use atomic claim (`UPDATE … WHERE used_at IS NULL`), enroll rate-limited 20/h per IP —
  not brute-forceable.
- **Account deletion vs live agent keys.** `DELETE /auth/me` deletes the user's agents, so their keys
  immediately 401 on ingest; no orphaned usable credential.
- **Response header injection.** No user-controlled value is reflected into a response header
  (`Retry-After` is an int; install/ingest URLs come from `PUBLIC_URL`, not request input).
- **Dependency pins.** `console/requirements.txt` and `frontend/package.json` pin recent versions
  (fastapi 0.166.0, starlette/uvicorn via extras, pydantic 2.14.4, sqlalchemy 2.1.10, psycopg 3.3.10,
  PyJWT 2.15.1, redis 8.2.0, react 18.3.1, vite 6.4.6). The console has no `requests`/`urllib3`/
  `python-multipart` (JSON-only, small surface). **No known CVE is confirmable for these exact pins from
  offline knowledge — needs verification** against a live advisory DB (`pip-audit` / `npm audit`); flag
  if any pin is later found affected.

## Uncertainty / not fully exercised

- CT2-01's transient 502 after a NUL-enroll 500 was seen once on a zero-delay back-to-back request and
  not after a 0.5 s delay; it points at a brief pooled-connection rollback window rather than a durable
  fault. Worth confirming under concurrency with an explicit `get_db` rollback in place.
- The dependency pins are post-June-2026 releases; CVE status is asserted only from offline knowledge
  and should be re-checked with a live scanner (no network scan was performed per scope).
- CT2-02's UI-spoofing severity assumes the dashboard renders names without bidi isolation; the exact
  rendering was read in source (React auto-escape, no `dir`/`unicode-bidi` guard) but not pixel-verified
  in a browser this round.

## CT2-05 (Low) — vulnerable dependency in the agent: requests 2.32.3
Found by the lead with `pip-audit` (advisory databases) after the red-team round, which had no
network access for CVE lookups. `agent/pyproject.toml` pins `requests==2.32.3`, affected by
PYSEC-2026-1872 (fixed in 2.32.4) and PYSEC-2026-2275 (fixed in 2.33.0). Console, ml and frontend
dependencies: no known vulnerabilities (`pip-audit`, `npm audit`, 2026-12-11).
**Fix:** bump to the latest requests release, re-run tests; add a dependency-audit job to CI.

**Fix (status: fixed).** `agent/pyproject.toml`: `requests==2.34.2` (latest on PyPI, 2026-12-11).
The new audit also flagged the agent's dev pin `pytest==8.3.4` (PYSEC-2026-1845, fixed in 9.0.3) →
`pytest==9.2.0` (same as `ml/`). Agent venv reinstalled, 47 agent tests pass. Regression test
`agent/tests/test_dependencies.py::test_requests_is_patched` (fails on 2.32.3). New CI job
`audit` in `.github/workflows/ci.yml`: resolves console (`requirements*.txt`), agent
(`capture`+`dev`) and ml (`train`+`dev`) dependency trees with `uv pip compile` for
Linux/Python 3.12, audits them with pinned `pip-audit==2.10.1` (`--no-deps --disable-pip`, any known
vulnerability fails the job) and runs `npm audit --audit-level=high` in `frontend/`. Run locally:
all three Python trees "No known vulnerabilities found", npm "found 0 vulnerabilities"; the same
command against `requests==2.32.3` reports both PYSECs.
