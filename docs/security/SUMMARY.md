# CyberTron — Security Loop Summary (rounds 1–4)

Red team → blue team loop against the **local** Docker Compose stack (`http://localhost:8080`) and
the source tree. No cloud/AWS hosts were tested. Each round: the red team reports findings as *open*,
the blue team fixes them with regression tests (fail before, pass after), re-runs the PoCs and
records a **Status** and **Fix** note per finding. Details: [round-1.md](round-1.md),
[round-2.md](round-2.md), [round-3.md](round-3.md), [round-4.md](round-4.md). Rounds 1–3: 2026-12-11;
round 4 (SaaS, host telemetry, Phase 4 analyst and one-click response, on an isolated `ctr4` stack):
2026-12-19.

## Findings

| Round | ID | Title | Severity | Status |
|---|---|---|---|---|
| 1 | CT-01 | Poison-pill flow record wedges the scoring worker (cross-tenant DoS) | **High** | fixed |
| 1 | CT-02 | Targeted account lockout via per-email failed-login limit | Low | fixed (residual: per-email ceiling) |
| 1 | CT-03 | Rate limiter trusts left-most `X-Forwarded-For` | Low | fixed |
| 1 | CT-04 | Weak password policy | Low | fixed |
| 1 | CT-05 | Model artifacts unpickled without integrity check | Low | mitigated (sha256-verified; still pickle) |
| 1 | CT-06 | User enumeration when registration is open (409) | Info | accepted |
| 2 | CT2-01 | NUL byte in string fields → unhandled 500 | Low | fixed |
| 2 | CT2-02 | Bidi/control characters in device names (UI spoofing) | Low | fixed (residual: homoglyphs) |
| 2 | CT2-03 | Logout did not revoke the JWT server-side | Low | fixed |
| 2 | CT2-04 | Session cookie not port-isolated on `localhost` (dev only) | Info | accepted (dev); prod uses `__Host-` |
| 2 | CT2-05 | Vulnerable `requests` 2.32.3 in the agent | Low | fixed |
| 3 | CT3-01 | Over-broad allow rule blinds every detection tier | Low | fixed |
| 3 | CT3-02 | U+2028/U+2029 and zero-width characters bypass the name filter | Low | fixed |
| 3 | CT3-03 | Redis without a memory ceiling (also fixed an unbounded stream leak) | Info | fixed |
| 4 | CT4-01 | One agent fills the shared ingest buffer (cross-tenant 503, limiters fail open) | **Medium** | fixed (residual: many accounts) |
| 4 | CT4-02 | Console block guard accepts IPv6 forms embedding IPv4 (NAT64, mapped) | Low | fixed |
| 4 | CT4-03 | Console offers to quarantine the agent's own install | Low | fixed |
| 4 | CT4-04 | Undo restores the wrong file (sha256 parsed from the attacker-chosen path) | Low | fixed |
| 4 | CT4-05 | Unbounded agent action-result detail | Low | fixed |
| 4 | CT4-06 | Agent IP guard: CGNAT 100.64/10, upstream DNS behind systemd-resolved | Low | fixed |
| 4 | CT4-07 | Agent `/etc` path prefixes without a separator | Low | fixed |
| 4 | CT4-08 | Block recommended for a spoofable source address | Low | accepted |
| 4 | CT4-09 | Concurrent undo can be queued twice | Info | accepted |

| Round | Critical | High | Medium | Low | Info |
|---|---|---|---|---|---|
| 1 | 0 | 1 | 0 | 4 | 1 |
| 2 | 0 | 0 | 0 | 4 | 1 |
| 3 | 0 | 0 | 0 | 2 | 1 |
| 4 | 0 | 0 | 1 | 7 | 1 |

Round 3 also listed three **detection gaps** (DG-1 novel-attack detection ≈ 0.43, DG-2 coarse
15-minute anomaly-alert grouping per source, DG-3 scan/aggregation windows keyed on the
agent-reported `flow_start_ms`). They were addressed in the model-improvement loop (behaviour
detectors, alert aggregation v2, receive-time windows, per-device baseline v2).

## Stop criterion

The loop stops after **two consecutive rounds without a High or Critical finding** — **met** in
rounds 2 and 3. Every fix from rounds 1 and 2 also held when round 3 tried to bypass it, and a
dependency audit (pip-audit + npm audit) now runs in CI. The loop was re-opened for round 4 after
the SaaS and one-click-response features. Round 4 found no High or Critical issue either, and
tenant isolation of the new incident and action API held.

## Residual, accepted risks

- **Homoglyph device names** (CT2-02): look-alike letters are normal letters in non-Latin names; the
  "your CyberTron server" label comes only from `GET /console-info`, so a device cannot claim it.
- **Pickled model artifacts** (CT-05): sha256-verified before loading, but anyone who can write
  `deploy/models/` on the host can still run code.
- **User enumeration on open sign-up** (CT-06): production is invite-only after the first account.
- **Per-email login ceiling** (CT-02): failed logins spread across many IPs can still rate-limit one
  email address.
- **Fail-open Redis protections**: while Redis is down or full, rate limits and single-session logout
  fail open; "Sign out everywhere" still works (Postgres); ingest returns 503 and agents retry.
- **Emoji tag sequences** (CT3-02): subdivision flags are refused in chosen names.
- **Allow-rule semantics** (CT3-01): deny beats allow; over-broad legacy allow rules are ignored.
- **Unpinned base image digests**: images use tags, not digests.
- **Dev cookie on `localhost`** (CT2-04): development only.
- **Ingest across many accounts** (CT4-01): the 10 MiB/min budget is per agent; many accounts × devices
  together can still add up (sign-up is rate limited per IP, devices are capped per plan).
- **Spoofable source addresses** (CT4-08): a decoy scan can make the analyst suggest blocking an
  innocent public address; the block needs a click, is per-device, ≤ 7 days and undoable.

## How to re-run the loop

1. Bring up the local stack (`make env`, `make up`) and check it with `make e2e`. Local stack only.
2. **Red team:** give the assessor the previous `round-N.md` files; it (a) tries to bypass every fixed
   finding and (b) explores new areas, writing `docs/security/round-N+1.md` in the same format, with
   `pip-audit` / `npm audit`, a throwaway tenant, and no source or git changes.
3. **Blue team:** fix each finding with regression tests, keep `docs/CONTRACT.md` in sync, run all
   suites, rebuild, `make e2e`, re-run the PoCs, set Status and Fix notes.
4. Update this summary. Re-open the loop after any major feature (e.g. Phase 2 enforcement/blocking).
