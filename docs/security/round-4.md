# CyberTron — Red-Team Assessment, Round 4

Scope: an isolated local stack (`docker compose -p ctr4`, `http://localhost:8094`, fresh `.env` with
newly generated secrets, migrated and seeded) plus the source in this repo. No external or AWS hosts
were contacted. The stack was torn down with `docker compose -p ctr4 down -v` afterwards.

Focus: code added since round 3: households/roles and invites, Google SSO and account linking,
email-verification/password-reset tokens, admin pages, audit log, notifications (email and the
webhook SSRF guard), data export/deletion, host-telemetry ingest, the Phase 4 analyst
(correlate/investigate/triage/intel), the incidents API and one-click response actions on both the
console side (`console/app/analyst/actions.py`, `console/app/api/incidents.py`) and the agent side
(`agent/cybertron_agent/respond.py`). The red team reported every finding as open. The blue team then
fixed all the Medium and cheap Low ones, each with a regression test that fails before the fix and
passes after it (the **Status** and **Fix** notes below). Date: 2026-12-19.

---

## Executive summary

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| CT4-01 | No per-agent ingest limit: one agent key fills the shared Redis buffer, so ingest returns 503 for every tenant and rate limits fail open | **Medium** | **fixed** |
| CT4-02 | Console `block_ip` guard accepts IPv6 forms that embed IPv4 (NAT64 `64:ff9b::a00:1` = 10.0.0.1, `::ffff:` mapped) | Low | **fixed** |
| CT4-03 | Console offers to quarantine the agent's own install (`/opt/cybertron/...`) | Low | **fixed** |
| CT4-04 | Undo of a quarantine restores the wrong file: the sha256 is taken from the attacker-chosen path | Low | **fixed** |
| CT4-05 | Agent result `detail` is unbounded (a 5 MB dict is stored and served with the incident) | Low | **fixed** |
| CT4-06 | Agent IP guard allows CGNAT `100.64/10` and misses upstream DNS behind systemd-resolved | Low | **fixed** |
| CT4-07 | Agent path prefixes `/etc/cron`, `/etc/systemd/system` have no separator (`/etc/crontab`, `/etc/systemd/system.conf` match) | Low | **fixed** |
| CT4-08 | `block_ip` is recommended for a spoofable source address (decoy port scan) | Low | accepted |
| CT4-09 | Two concurrent undo requests can queue the undo twice | Info | accepted |
| CT4-10 | Many accounts × devices together can still fill the shared ingest buffer (residual of CT4-01) | Low | **fixed** |

Counts: Critical 0, High 0, Medium 1, Low 7, Info 1.

Headline: **tenant isolation of the new incident/action API held** (every cross-tenant and
cross-agent attempt returned 404, see "Tested and NOT vulnerable"), and the agent's own safety checks
caught everything the console let through. The one Medium is availability: a single agent with a
valid key could push about 10 MB/s of host events into the shared Redis stream, faster than the
worker drains it, and fill Redis in about 30 seconds.

---

## CT4-01 — One agent can fill the shared ingest buffer (Medium, availability, cross-tenant)

**Description.** `POST /api/v1/ingest/host` accepts up to 1 MiB per request (1000 events with a
1024-character `cmdline` each), and `/ingest` and `/ingest/batch` accept up to 10 MB (the Caddy cap),
with no per-agent or per-tenant rate. Everything lands in Redis streams under one `maxmemory`
(256 MB, `noeviction`, CT3-03). The worker drains host events at roughly 2 MB/s, so one agent can
out-run it.

**PoC (local stack).** Free account, one enrolled agent, 8 threads posting 1 MB host batches:
- 21.6 s: 208 × 202, Redis `used_memory` 183 MB.
- Second run, 36.5 s: 155 × 202 then **197 × 503** ("ingest buffer full"), `used_memory` 258 MB.

While Redis was full, every tenant's ingest got 503, and the rate limiters (login, register, reset)
**fail open** on Redis errors (documented trade-off in round 3), so one cheap account weakens the
auth protections for everyone.

**Impact.** Cross-tenant denial of service of ingest and detection. It also opens a window in which
the login brute-force limits are off. It needs only a free account and one agent key.

**Fix (status: fixed).** A per-agent byte budget for all three ingest endpoints together
(`_ingest_budget` in `console/app/api/ingest.py`, `ingest_bytes_per_minute = 10 MiB`, env
`INGEST_BYTES_PER_MINUTE`). The cost is the request's `Content-Length`; without that header it
counts as 1 MiB. `ratelimit.hit` gained a `cost` argument (`INCRBY`). Over budget the agent gets
**429 + `Retry-After`**, and its shipper already keeps the batch and retries. 10 MiB/min is about
16k flows a minute per device, well above a home device's normal rate. Re-run: 20 × 202 then
2316 × 429 in 30 s, Redis stayed at **1.9 MB**, and a second tenant's ingest got 202.
Test: `console/tests/test_round4.py::test_ct4_01_ingest_byte_budget_per_agent`. The existing
`test_round3.py` OOM fake gained `pipeline` (the budget counter is a Redis write and fails open like
the other limiters). Residual: many accounts × devices together can still add up (see CT4-10).

## CT4-02 — IPv4-embedding IPv6 slips past the console `block_ip` guard (Low)

**Description.** `actions.check_ip` refused `not is_global`, but Python treats `64:ff9b::/96`
(NAT64) as global, and on 3.12 `::ffff:a.b.c.d` too. A telemetry connection to `64:ff9b::a00:1`
(= 10.0.0.1) or `64:ff9b::808:808` (= 8.8.8.8, which also bypasses the `RESOLVERS` string check)
became a recommended "Block this internet address" button.

**PoC.** Host event with `connections: [{raddr: "64:ff9b::a00:1"}, {raddr: "64:ff9b::808:808"}]` →
both appear in `recommended_actions`, and `POST /incidents/{id}/actions` queued them (201).

**Impact.** Low. The agent refuses them (`is_reserved` / mapped-address unwrap), so nothing was
blocked. Still, the console claimed "Safe" for a private-network or resolver block.

**Fix (status: fixed).** `check_ip` also refuses `is_reserved` and any IPv6 form that embeds IPv4
(`ipv4_mapped`, `sixtofour`, `teredo`, `64:ff9b::/96`). Re-run: no longer recommended. Test:
`test_ct4_02_ipv4_embedding_ipv6_never_blocked`.

## CT4-03 — Console offers to quarantine the agent itself (Low)

**Description.** `ROOTS` includes `/opt/`, so a file event for `/opt/cybertron/venv/bin/cybertron-agent`
produced a "Move this file to quarantine" button. **PoC:** the request was queued with 201. The agent
refuses it (`DENIED_ROOTS`), so a click did nothing except mislead the person.
**Fix (status: fixed).** `check_path` refuses `/opt/cybertron` and everything under it. Test:
`test_ct4_03_agent_install_never_quarantined`.

## CT4-04 — Undo restores the wrong quarantined file (Low)

**Description.** The agent reports `"quarantined <path> as <sha>"`. The console took the **first**
64-hex string in that text as the fingerprint used for undo (`restore_file`). The path is chosen by
whoever created the file, so `/tmp/<sha-of-an-earlier-quarantined-file>/bash` makes "Undo" restore
that earlier file (for example previously quarantined malware) instead.
**PoC.** Result detail `quarantined /tmp/aaaa…/bash as bbbb…` → undo queued `restore_file
{"sha256": "aaaa…"}`.
**Impact.** Low. It needs local code execution on the device and a user click on Undo, and it only
restores a file that was quarantined earlier on the same device.
**Fix (status: fixed).** Only a fingerprint at the **end** of the text counts (or `detail.sha256`),
and it must match `^[0-9a-f]{64}$`. Re-run: undo uses `bbbb…`. Test:
`test_ct4_04_undo_uses_the_reported_fingerprint_not_one_in_the_path`.

## CT4-05 — Unbounded agent result detail (Low)

**Description.** `POST /agent/actions/{id}/result` stored a dict `detail` whole (strings were already
cut to 500 characters). **PoC:** a 5 MB dict was accepted, and `GET /incidents/{id}` then returned
5,008,322 bytes. **Impact:** an agent can bloat its own tenant's incident pages and the database.
**Fix (status: fixed).** A dict over 2000 characters is replaced by its first 500 characters of text,
and a valid `sha256` is kept. Re-run: 7.7 KB. Test: `test_ct4_05_agent_result_detail_is_bounded`.

## CT4-06 — Agent IP guard: CGNAT and resolved upstream DNS (Low, defense in depth)

**Description.** If the console were compromised, the agent is the last line of defence. `_checked_ip`
refused private/loopback/link-local/multicast/reserved, but `100.64.0.0/10` (carrier-grade NAT
gateways, Tailscale peers, and MagicDNS `100.100.100.100`) is none of those. `_nameservers` read only
`/etc/resolv.conf`, which under systemd-resolved lists only `127.0.0.53`, so the real upstream
resolver was not protected. **PoC:** `_checked_ip("100.64.1.1")` and `("100.100.100.100")` were accepted.
**Fix (status: fixed).** The agent also refuses `not is_global`, and reads
`/run/systemd/resolve/resolv.conf` too. Tests: `agent/tests/test_respond.py::test_ct4_06_*`.

## CT4-07 — Agent `/etc` prefixes without a separator (Low, defense in depth)

**Description.** `ALLOWED_PREFIXES = ("/etc/cron", "/etc/systemd/system")` matched `/etc/crontab`,
`/etc/cronjunk` and `/etc/systemd/system.conf`. The console was stricter (`/etc/cron.`,
`/etc/systemd/system/`). Under systemd, `ReadWritePaths` would block the unlink, but not in Docker or
manual mode. **Fix (status: fixed).** The prefixes are now `"/etc/cron."` and `"/etc/systemd/system/"`,
matching the console. Test: `test_ct4_07_etc_prefixes_need_a_separator`.

## CT4-08 — Block recommended for a spoofable source address (Low, accepted)

For `port_scan`, `network_sweep`, `brute_force`, `dos` and similar alerts, the analyst recommends
blocking `alert.src_ip`. A SYN scan with decoys (`nmap -D`) can put any public address there, for
example a service the household relies on. The guardrails still hold: a person must click; the block
is per-device, ends after ≤ 7 days and can be undone; the console, gateway, DNS resolvers and
non-global addresses can never be blocked (console and agent). **Accepted:** reliably telling spoofed
sources apart needs handshake state the flow tier does not have. Revisit when automatic (no-click)
blocking is considered.

## CT4-09 — Concurrent undo can be queued twice (Info, accepted)

`POST /actions/{id}/undo` reads `result.undone` and then writes it, without a compare-and-swap, so two
simultaneous requests can both queue an undo (found by code review). This is harmless: `unblock_ip`
is idempotent, and a second `restore_file` is refused by the agent ("no quarantine record").
Sequential double undo returns 409 (re-tested).

---

## Tested and NOT vulnerable

- **Tenant/household isolation** (live): user B reading, acting on, changing the status of, or undoing
  user A's incident or action → 404. Agent B fetching A's actions → empty; agent B reporting a result
  for A's action → 404. A user JWT on `/agent/actions` → 401. Viewer role → 403 `read_only` (tests).
- **Forged actions:** `action_id` values such as `../../x`, SQL-ish strings and 64×`A` → 404. Params
  are never taken from the client; they come from the server-built report and are re-validated when
  queued. Agent IDs in recommendations come from the alert's own agent and are checked against the
  tenant.
- **Response safety:** pid ≤ 1, pid 2, kthreads, the agent and its parents, the sshd listener and
  start_ms mismatches are refused by the agent. Quarantine outside the roots, through symlinks or of
  the agent's own directories is refused. block of console, gateway, DNS, private, loopback and
  mapped addresses is refused (console and agent, existing tests plus CT4-02/06).
- **Replay:** a second result for the same action → 409. Sequential double undo → 409. Redelivery
  after 5 minutes is guarded by start_ms and by the file being gone.
- **XSS** via `cmdline`/`exe`/`path` (`<img src=x onerror=…>`): stored as text and rendered by React
  (no `dangerouslySetInnerHTML` anywhere), with a strict CSP (`default-src 'self'`). Report text is
  passed through `clean()` (control characters stripped).
- **DoS via correlation:** entity keys capped (`MAX_KEYS`), timeline queries limited (3000 events,
  500 flows, `MAX_TIMELINE`), host batches ≤ 1000 events/1 MiB, list fields bounded in `host_schemas`.
- **Webhook SSRF:** `127.0.0.1`, `0x7f000001`, `2130706433`, `localhost`, `[::ffff:169.254.169.254]`,
  `[64:ff9b::a9fe:a9fe]`, `[2002:a9fe:a9fe::]`, `[fd00:ec2::254]`, `*.nip.io` → metadata, `http://`
  and userinfo URLs are all refused. The vetted IP is pinned, there are no redirects, and a total
  deadline applies.
- **Auth tokens:** verify, reset and change-email tokens are hashed, single-use (atomic `UPDATE`) and
  expire. A reset bumps `token_version`. Google SSO checks state cookie, nonce and PKCE, `next` is
  regex-restricted, and linking to an unverified local account resets its password and sessions.
  Admin APIs return 404 to non-admins. `ADMIN_EMAILS` applies only to verified addresses.
- **Account deletion:** every new table (`incidents`, `response_actions`, `host_events`, webhooks,
  prefs) cascades on `users.id`.
- **Intel feeds:** fixed HTTPS URLs, 8 MB cap, failures keep old data. Bogon CIDRs in feeds cannot
  produce a block (public-only filter).

## CT4-10 — Many accounts can still fill the shared ingest buffer (Low, availability)

**Description.** Residual of CT4-01: the 10 MiB/min budget is per agent, so many accounts with
several devices each can together out-run the worker and fill Redis (`noeviction`), giving every
tenant 503 and turning the Redis-backed login limits off (fail open).

**Fix (status: fixed).** In `_ingest_budget` (`console/app/api/ingest.py`): (1) a per-tenant byte
budget across all of a user's agents (`INGEST_BYTES_PER_MINUTE_USER`, default 30 MiB/min), same
`ratelimit.hit` code, 429 + `Retry-After`; (2) global backpressure: ingest answers 429
(`Retry-After: 5`) while Redis `used_memory` is above `INGEST_HIGH_WATER` (default 0.8) of
`maxmemory`, checked at most once a second, failing open if Redis cannot be read. The agent keeps
its batch on 429. Tests: `test_round4.py::test_ct4_10_per_tenant_ingest_budget` and
`::test_ct4_10_global_backpressure_when_redis_nearly_full`. Residual: a very fast burst can still
overshoot the mark inside the 1 s cache; the 20% headroom absorbs it.
