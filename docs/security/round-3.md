# CyberTron — Red-Team Assessment, Round 3

Scope: local dev stack at `http://localhost:8080` (Docker Compose on this Mac) + source in this
repo. No external hosts (AWS / sslip.io / GitHub) were contacted; PyPI/npm advisory databases were
queried only for CVE lookups (`pip-audit`, `npm audit`). No source files were modified, no git was
run, the local DB was not destroyed. Load tests were short and bounded. A single throwaway tenant +
agent was created for the live PoCs and then deleted (`DELETE /auth/me`); no poison data was injected
into the shared Redis stream.

Assessor role: red team (attacker), round 3. Goal: (1) try to bypass the round-2 fixes
(CT2-01…CT2-05, session revocation, string validation, dead-letter), (2) break new ground in areas no
round has covered deeply — business logic (rules/promote interplay), detection evasion, alert
suppression, edge-proxy handling, install/systemd/Docker hardening, secrets-in-logs. All findings are
reported open by the red team; the blue team then fixed CT3-01…CT3-03 (see the **Status** column and
the "Fix" note under each finding; remediation date 2026-12-11). Detection-model weaknesses are listed
separately as **Detection gaps** so they feed the model-improvement loop rather than the application
bug tracker — they are **not** addressed here.

Date: 2026-12-11.

---

## Executive summary

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| CT3-01 | Overly-broad **allow** rule (`0.0.0.0/0`, `::/0`, a bare port) silently blinds every detection tier for all of a user's devices; no guardrail | **Low** | **fixed** |
| CT3-02 | CT2-02 residual: line/paragraph separators (U+2028/U+2029) and zero-width characters (U+200B/U+200D/U+FEFF) bypass the control/bidi filter in person-chosen names | **Low** | **fixed** |
| CT3-03 | Redis runs with `maxmemory 0` + `noeviction`; ingest-buffer memory is bounded only by stream `MAXLEN` (defense-in-depth) | **Info** | **fixed** |
| DG-1…3 | Detection gaps (novel-attack rate, coarse anomaly aggregation, agent-chosen event time) | — | handed to the model-improvement loop |

Counts: Critical 0, High 0, Medium 0, Low 2, Info 1.

Headline: **every round-2 fix held up** under the bypass attempts (session revocation, string
validation, DataError→422 mapping, dead-letter bound, rate-limit keying — see "Tested and NOT
vulnerable"). Dependencies re-audited against live advisory DBs: **no known vulnerabilities**
(console, agent, ml via `pip-audit`; frontend via `npm audit`). The two new Low findings are a
business-logic self-blinding path and a residual gap in the round-2 Unicode filter — both
tenant-scoped, no cross-tenant or unauthenticated-privilege path. Separately, three **Detection
gaps** are documented for the model/aggregation loop (notably `novel_detection_rate ≈ 0.43`).

---

## CT3-01 — Overly-broad allow rule silently blinds all detection tiers (Low, business logic)

**Description.** Tier-1 `allow` rules are *final* and take precedence over everything below them
(user allow > user deny > global allow > global deny; `console/app/detection/engine.py` `RuleTier.evaluate`).
`RuleTier` runs first in `DetectionEngine.score_batch`, so a matching allow short-circuits the
port-scan heuristic, the Tier-2 classifier **and** the Tier-3 anomaly/baseline detector — the flow is
returned `benign, confidence 1.0, alert=False` and no alert is ever raised.

`normalize_rule_value` (`console/app/schemas.py`) validates an IP-family rule value with
`ipaddress.ip_network(raw, strict=False)` and therefore accepts the all-addresses networks
`0.0.0.0/0` and `::/0`, and a `dst_port` rule matches a single port across every host. There is **no
guardrail** that rejects or warns on an allow rule broad enough to disable detection. An all-device
allow rule (`agent_id = NULL`, the default and the only option for `POST /rules` without an
`agent_id`) applies that blinding to **every current and future device** of the tenant.

Two realistic ways a non-technical home user reaches this state:
1. Manually creating a broad allow (e.g. told to "allow-list your VPN range" → pastes `0.0.0.0/0`).
2. Promoting a false-positive alert to an allow rule. The alert's `src_ip` is the attacker's address;
   the dashboard button reads *"This is fine — stop warning me"* (`docs/CONTRACT.md` wording contract).
   An attacker who first provokes a benign-looking alert from their IP can get the user to allow-list
   that IP, then attack freely — the allow rule suppresses all later detection of that source on the
   device (`promote` with `action=allow`).

**Files.** `console/app/detection/engine.py` (`RuleTier.evaluate`, allow returns final benign and runs
before scans/ML); `console/app/schemas.py` `normalize_rule_value` (accepts `/0` networks, no breadth
check); `console/app/api/rules.py` `create_rule` / `promote_alert` (no breadth guardrail).

**PoC against localhost (verified).** As a fresh tenant with the live model loaded (ML + anomaly):
```
# 1. A deny rule that would flag traffic to 9.9.9.9:
POST /api/v1/rules  {"action":"deny","field":"dst_ip","value":"9.9.9.9"}          -> 201
# 2. A broad all-device allow on the source:
POST /api/v1/rules  {"action":"allow","field":"src_ip","value":"0.0.0.0/0"}       -> 201 (agent_id:null)
#    ::/0 as dst_ip allow is likewise accepted                                     -> 201
# 3. Ingest a flow to the *denied* 9.9.9.9 and read the worker's verdict:
POST /api/v1/ingest {... "src_ip":"1.2.3.4","dst_ip":"9.9.9.9","dst_port":443 ...} -> 202
GET  /api/v1/flows  -> verdict="benign", tier="rules",
                       reason="Matched user allow rule src_ip=0.0.0.0/0: blind"
```
The explicitly deny-listed destination was scored **benign**; because `RuleTier` short-circuits, the
scan heuristic, Tier-2 classifier and Tier-3 anomaly model never ran for that flow. The allow rule is
`agent_id = null`, so it blinds all of the tenant's devices, not just the one that sent the flow.

**Impact.** Low. Self-scoped to one tenant (no cross-tenant effect), but it defeats the product's whole
purpose for that tenant with a single rule and no warning, and the promote-to-allow + "this is fine"
UX is a plausible social-engineering lever against the non-technical target audience. This is the
"abuse of allow rules to blind detection / silence alerts for another device of the same user" case
from the round-3 brief.

**Suggested fix.** Reject or hard-warn on allow rules whose breadth defeats detection: refuse
`0.0.0.0/0` and `::/0` (and prefixes shorter than, say, /24 v4 // /64 v6) for `allow`; treat a bare
`dst_port` allow as suspiciously broad. In the dashboard, show an explicit "this stops all monitoring
of X" confirmation when an allow rule would cover more than a single host, and never let promote create
an allow broader than the single value from the alert. Consider keeping anomaly/ML scoring running even
under an allow (allow suppresses the *alert*, not the *score*) so the baseline still learns and the
console can surface "you've allow-listed traffic that now looks like an attack".

**Fix (status: fixed).** Two layers — a guardrail on what an allow rule may cover, and new semantics
so that even an allowed flow is still fully scored.
- **(a) Breadth guardrail** (`console/app/schemas.py` `allow_rule_too_broad`, enforced in
  `console/app/api/rules.py` `_check_breadth` for both `POST /rules` and
  `POST /alerts/{id}/promote`): an **allow** rule is refused with 422 `{"detail":"rule_too_broad"}`
  if it is an IP network wider than **/24 (IPv4)** or **/64 (IPv6)** (so `0.0.0.0/0`, `::/0`, `/8`,
  `/16` all fail), a wildcard website broader than one registrable domain (`*`, `*.com`, `*.co.uk` —
  `*.<tld>` always, plus a short built-in list of common two-label public suffixes instead of the full
  PSL), or **any `dst_port` allow** (a port matches every computer in the world). Deny rules may stay
  as broad as the user likes. Over-broad allow rules already stored are **ignored** by the engine
  (`RuleTier._rules_for`, WARNING logged), so an old `0.0.0.0/0` allow is inert after upgrade.
- **(b) Semantics** (`console/app/detection/engine.py`): precedence is now
  **user deny > global deny > user allow > global allow** — *deny beats allow*, so a known-bad
  address can never be silenced. An allow match is no longer a final verdict: the flow still goes
  through the scan heuristics, Tier 2 and Tier 3, keeps its real `verdict`/`tier`/`reason`, gets the
  marker `Verdict.allowed` → new column `flows.allowed_by_rule` (migration `0006_allow_semantics`,
  exposed on `GET /flows`) and **never raises an alert**. It also does not occupy the alert-
  aggregation window, so warnings resume immediately if the rule is deleted or disabled. Chosen over
  a `reason` prefix because it keeps the real reason intact and is trivially queryable.
- **(c) Dashboard**: the "This is fine" dialog (`PromoteDialog.jsx`, copy in `frontend/src/copy.js`
  `promote.*`) now says "stop warning you about this one address, X" and explains that only this
  computer is affected and CyberTron keeps watching it quietly (still checked and shown in Activity);
  `rule_too_broad` maps to a plain sentence. Activity shows a subtle "Marked as fine by you" chip
  (`AllowedChip`, both the list and the technical table). The Rules form hides "Port" for "This is
  fine" and its hints state the limits; the Rules page lead now says that "Always warn me" wins.
- Tests (`console/tests/test_round3.py`): `test_broad_allow_rule_rejected[...]` (/0 v4+v6, /8, /16,
  /23, v6 /48, port, `*.com`, `*.co.uk`), `test_narrow_allow_rule_accepted[...]` (/24, single IP,
  v6 /64, `*.example.com`, `*.example.co.uk`), `test_broad_deny_rule_still_allowed[...]` (deny /8,
  /0, port), `test_promote_allow_too_broad_rejected`, `test_red_team_poc_deny_beats_broad_allow`,
  `test_allowed_flow_to_deny_listed_ip_still_alerts`, `test_legacy_broad_allow_ignored_by_engine`,
  `test_allowed_flow_keeps_real_verdict_but_no_alert[ml|anomaly|benign]`,
  `test_allowed_flow_still_seen_by_scan_heuristic`, `test_removing_the_allow_rule_restores_alerts`,
  `test_flows_api_exposes_allowed_by_rule`. Updated for the new semantics:
  `test_worker_detection.py::test_deny_and_allow_rule_precedence`,
  `test_ml_engine.py::test_rules_beat_models`, `test_phase1c_ux.py::test_device_allow_only_silences_that_device`
  / `::test_promoted_device_allow_scopes_engine`,
  `test_rules_api.py::test_promote_allow_marks_false_positive_and_flow_benign`.
- Live re-run (throwaway tenant, deleted afterwards): allow `0.0.0.0/0`, `::/0`, `10.0.0.0/8`,
  `dst_port 443`, `*.com` → **422 `rule_too_broad`**; allow `1.2.3.0/24` → 201; deny `10.0.0.0/8` →
  201. Flow `1.2.3.4 → 9.9.9.9` (source allow-listed, destination deny-listed) → **malicious / rules,
  alert raised**; a second allow-listed flow → `verdict=benign, tier=ml, allowed_by_rule=true` (scored
  by the live model, no alert).

---

## CT3-02 — CT2-02 residual: U+2028/U+2029 and zero-width characters bypass the name filter (Low)

**Description.** The round-2 fix (CT2-02) blocks C0/C1 controls (U+0000–U+001F, U+007F–U+009F) and a
fixed list of bidi controls in person-chosen display text, with the stated goal of refusing characters
that "reorder or garble how the dashboard shows it". The regex is incomplete:

```
# console/app/schemas.py
_BIDI_CHARS = "؜‎‏‪‫‬‭‮⁦⁧⁨⁩"
_UNSAFE_RE  = re.compile("[\x00-\x1f\x7f-\x9f" + _BIDI_CHARS + "]")
# frontend/src/people.js — same set:
const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f؜‎‏‪-‮⁦-⁩]/g;
```

It does **not** cover **U+2028 LINE SEPARATOR** and **U+2029 PARAGRAPH SEPARATOR** (Unicode Zl/Zp —
line breaks that garble rendered text exactly like the CR/LF that *are* blocked and are classic
newline-equivalent / log-injection characters), nor zero-width characters **U+200B** (ZWSP),
**U+200D** (ZWJ) and **U+FEFF** (ZWNBSP/BOM) that let one device name render identically to another
(invisible-character spoofing, adjacent to the accepted-homoglyph residual). These pass both the API
schema and the frontend `cleanText`, and `unicode-bidi: isolate` does not prevent U+2028/U+2029 line
breaks.

**Files.** `console/app/schemas.py` (`_UNSAFE_RE`, applied to device `name`, rule `reason`/`value`,
`email`, `invite_code`); `frontend/src/people.js` (`UNSAFE_CHARS` / `cleanText`).

**PoC against localhost (verified).** Enrolling agents whose `name` contains each character:
```
name "A B" (LINE SEP)   -> enroll 201, GET /agents returns 'A B' verbatim
name "A B" (PARA SEP)   -> 201, 'A B'
name "A​B" (ZWSP)       -> 201, 'A​B'
name "A‍B" (ZWJ)        -> 201, 'A‍B'
name "A﻿B" (BOM/ZWNBSP) -> 201, 'A﻿B'
name "A\u0085B" (NEL, C1)    -> 422  (correctly blocked — control for comparison)
```

**Impact.** Low, same class as CT2-02: tenant-scoped display spoofing (invisible-character names that
mimic another device; U+2028/U+2029 line-break garbling of the device list) and a latent
log-injection vector (U+2028/U+2029 are newline-equivalent) should any component ever log these fields
unescaped. No XSS (React escaping holds). No cross-tenant path.

**Suggested fix.** Extend the blocked set (both the backend `_UNSAFE_RE` and the frontend
`UNSAFE_CHARS`) to include U+2028, U+2029 and the zero-width/BOM characters U+200B, U+200C, U+200D,
U+2060, U+FEFF; equivalently, reject any character in Unicode categories Cf/Zl/Zp (plus the existing
Cc). NFC-normalising person-chosen text first would also help against the accepted-homoglyph residual.

**Fix (status: fixed).**
- API (`console/app/schemas.py`): the unsafe set is now every character of Unicode category **Cc**
  (C0/C1), **Cf** (format — bidi controls, U+200B–U+200D, U+2060, U+FEFF, soft hyphen, tag
  characters, …), **Zl** (U+2028) and **Zp** (U+2029), via `unicodedata.category`. Person-chosen
  names (`SafeStr`: device `name`, rule `reason`/`value`, `email`, `invite_code`) are
  **NFC-normalised first**, then rejected (422) if any unsafe character remains; machine-reported
  fields keep the round-2 behaviour (stripped, never fatal). Emoji decision: a **U+200D ZERO WIDTH
  JOINER directly between two emoji** (previous char `So` / skin-tone modifier / U+FE0F, next char
  `So`) is legitimate and allowed, so names like "Family iPad 👨‍👩‍👧" or "👩🏽‍💻 laptop" work; a joiner
  next to a letter/digit/space or at either end is refused (or stripped). Emoji *tag* sequences
  (subdivision flags) use Cf tag characters and are refused in chosen names / lose their tags when
  stripped — documented, acceptable.
- Dashboard (`frontend/src/people.js`): `UNSAFE_CHARS` is now
  `[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]` with the same emoji-ZWJ exception (lookbehind/lookahead), and
  `cleanText` NFC-normalises before stripping. Smoke-checked with node (18 cases).
- `docs/CONTRACT.md` "Untrusted strings" updated.
- Tests (`console/tests/test_round3.py`): `test_invisible_chars_rejected_in_device_name[...]`
  (U+2028, U+2029, U+200B, U+200C, U+200D between letters, U+2060, U+FEFF, U+00AD, U+E0041),
  `test_invisible_chars_rejected_in_rule_reason_and_email[...]`,
  `test_legit_names_including_zwj_emoji_accepted[...]`, `test_zwj_outside_emoji_sequence_rejected[...]`,
  `test_names_are_nfc_normalised`, `test_machine_fields_strip_invisible_chars`, `test_unsafe_helpers`;
  the 16 round-2 cases in `test_round2.py::TestUnsafeCharacters` still pass.
- Live re-run: enroll names with LINE SEP, PARA SEP, ZWSP, ZWJ, BOM → **422** (NEL control → 422 as
  before); "Family iPad 👨‍👩‍👧" → 201.

---

## CT3-03 — Redis has no memory ceiling (`maxmemory 0` + `noeviction`) (Info, defense-in-depth)

**Description.** The live Redis (`redis:7-alpine`, `--appendonly yes`) runs with `maxmemory 0`
(unlimited) and `maxmemory-policy noeviction` (verified: `redis-cli config get maxmemory` → `0`,
`maxmemory-policy` → `noeviction`). The ingest buffer `cybertron:flows` is bounded by
`MAXLEN ~200000` (approximate) and each ingest batch is capped at 10 MB by Caddy and 2000 flows by
`IngestBatch`, so the stream has a logical cap — but it is the *only* cap. If an authenticated agent
(any tenant, lowest-privilege credential) sustains large near-max batches faster than the single worker
drains them, the stream can grow toward `200000 × (batch size)` while AOF also grows; with
`noeviction`, once memory is exhausted every Redis write fails. At that point `POST /ingest` returns
503 (correct), but the rate limiter and session-revocation checks **fail open** by design
(`ratelimit`, `sessions.is_revoked`), so a Redis-memory outage degrades those protections too.

**Files.** `deploy/docker-compose.yml` (redis service: no `--maxmemory`), `console/app/core/config.py`
(`flow_stream_maxlen = 200_000`).

**Impact.** Info. Not remotely triggerable to a hard failure in practice (the worker drains
continuously and the stream stays small in normal operation; the attacker needs a valid agent key and
to out-run the worker), and the dead-letter stream is separately bounded (`DEAD_LETTER_MAXLEN = 10_000`).
Flagged only as defense-in-depth: a memory ceiling would make the failure mode explicit and keep an
ingest flood from indirectly weakening the fail-open protections.

**Suggested fix.** Set an explicit `--maxmemory` on the Redis container sized for the stream caps, and
decide the eviction/again-fail-open behaviour deliberately; optionally lower `flow_stream_maxlen` or
add a per-tenant ingest rate limit so one tenant cannot monopolise the shared buffer.

**Fix (status: fixed).**
- `deploy/docker-compose.yml`: `redis-server --appendonly yes --maxmemory ${REDIS_MAXMEMORY:-256mb}
  --maxmemory-policy noeviction`; `REDIS_MAXMEMORY` documented in `deploy/.env.example`.
  `noeviction` was kept deliberately: an eviction policy could silently drop queued flows (or
  revoked-session keys); with `noeviction` a full buffer refuses writes and the failure is explicit.
- Ingest (`console/app/api/ingest.py`): a Redis `OutOfMemoryError` (the `-OOM` reply) is logged
  ("ingest buffer full") and, like any Redis error, answered with **503 + `Retry-After: 30`**; the
  agent keeps the batch in its local buffer and retries (`shipper.py` treats 5xx as retry).
- Root cause of growth fixed (`console/app/worker.py`): the worker used to only `XACK`, so processed
  entries stayed in the stream until `MAXLEN ~200000` trimmed them — in steady state the stream held
  up to 200k already-processed batches (the live stack held 1,481 entries ≈ 74 MB). It now
  `XACK`+`XDEL`s each finished entry (`_done`), and `trim_processed()` at worker start `XTRIM MINID`s
  entries a previous version acked (keeps everything from the oldest pending entry on). After the
  rebuild: `trimmed 1481 already-processed entries`, Redis `used_memory` 74 MB → 1.6 MB, stream length
  0 after `make e2e`.
- Fail-open trade-off unchanged and documented (`docs/CONTRACT.md` round-3 section): while Redis is
  full, rate limits and single-session revocation fail open as when Redis is down; "sign out
  everywhere" (Postgres `token_version`) is unaffected. A per-tenant ingest rate limit was not added
  (residual, see `SUMMARY.md`).
- Tests (`console/tests/test_round3.py`): `test_ingest_maps_redis_oom_to_503` (OOM client → 503,
  `Retry-After: 30`, log line, both ingest endpoints), `test_ingest_maps_fakeredis_oom_to_503`
  (fakeredis `xadd` raising `OutOfMemoryError`), `test_worker_deletes_processed_entries`,
  `test_worker_trims_entries_acked_by_older_versions`, `test_compose_sets_redis_memory_ceiling`.
- Live re-run: `redis-cli config get maxmemory` → `268435456`, policy `noeviction`. Bounded OOM probe:
  `CONFIG SET maxmemory 1mb` → `POST /ingest/batch` → **503, `Retry-After: 30`**, API log "ingest buffer
  full"; restored to 256 MB → 202. Throwaway tenant deleted.

---

## Detection gaps (for the model-improvement loop — NOT application vulnerabilities)

These are weaknesses of the *detection model / aggregation policy*, not security bugs in the console.
They are evidence for retraining and tuning, per the adaptive-feedback design.

**DG-1 — Low novel-attack detection rate.** The loaded model card
(`GET /model`, version `2026.12.10-1`) reports `novel_detection_rate = 0.4255`, i.e. ~57% of
held-out *novel* attack families are scored benign/unknown by Tier 2 + Tier 3 on the current
thresholds (`malicious 0.8 / suspicious 0.5 / anomaly_score -0.6166`). `benign_fpr` is 0.0105 and
`attack_recall` 0.9978 for *known* families — so the gap is specifically zero-day / novel traffic, the
case Tier 3 exists for. Evidence: the model card's own metrics. Feeds the adaptivity test
(run novel attack → retrain/feedback → re-run) and threshold tuning; the per-device baseline
(Phase 1c-c) is the intended mitigation and should be measured against this number.

**DG-2 — Anomaly-tier alert suppression is coarse: one event hides later ones from a source for 15 min.**
`AlertAggregator.admit` (`console/app/detection/engine.py`) groups **anomaly-tier** alerts by
`(agent_id, src_ip)` alone for `anomaly_window_s = 900` s — *whatever the destination, port or reason*.
So the first anomaly alert from a given source IP suppresses **every** subsequent anomaly alert from
that source for 15 minutes (the flows still get their verdict; only the alert is withheld). A noisy or
attacker-seeded first anomaly from an address can therefore mask a genuine anomaly-detected attack from
the same address in the next quarter-hour. This is the "one noisy event hides a later real attack for
15 min" case from the brief. It is bounded: malicious/suspicious verdicts from **rules, scan
heuristics and the Tier-2 classifier** use the finer key
`(agent, src_ip, dst_ip, tier, family/rule)` with a 5-minute window and are **not** suppressed by an
anomaly event, so a strong signal still alerts. Recommendation for the loop: keep a per-(src,dst) or
per-kind sub-key for anomaly alerts, or raise severity/short-circuit the window when the anomaly score
is far below threshold.

**DG-3 — Scan heuristics and aggregation key off the flow's self-reported `flow_start_ms`.**
`PortScanDetector.observe` and `AlertAggregator.admit` both derive event time from
`flow.get("flow_start_ms")`, which is a value carried in the flow record. In the honest threat model
the capturing agent (nfstream) sets this, so a *remote* attacker cannot influence it — but a
**malicious or compromised agent** (holding a valid agent key) can spread a real port scan's
`flow_start_ms` values across the accepted range (2000-01-01 … now+1 day) so that no 20 probes ever
fall within the 60 s sliding window, evading the vertical/horizontal scan heuristic, and can likewise
perturb the aggregation window. Relevance is low (it needs a bad agent, which is largely out of the
Phase-1 model), but the console should not treat a field the agent chooses as trusted event time for
security windowing; consider clamping/using server-receive time for the scan window.

---

## Tested and NOT vulnerable (round-2 fixes that held + new probes)

**Session revocation (CT2-03) held.**
- Single logout then token reuse: `POST /auth/logout` → 204, `GET /auth/me` with the same bearer token
  → **401** (verified live).
- `POST /auth/logout-all` → 204, same token → **401** (verified) — `token_version` bump is durable in
  Postgres.
- `alg:none` / unsigned forged JWT with a plausible payload → **401** (`decode_access_token` pins
  `algorithms=[HS256]` and requires `jti`/`tv`/`sub`/`exp`).
- jti-collision / missing-jti: `decode_access_token` rejects tokens without `jti`/`tv`
  (`options={"require":[...]}`) and bounds `jti` to 8–64 chars; `tv` must be a non-bool int.
- "Cause Redis to be unavailable" to abuse the fail-open jti check: no network path — Redis publishes
  **no** host port (internal compose network only), so an attacker cannot reach or DoS it directly; the
  only indirect pressure (ingest-flood memory) is CT3-03 and bounded by stream `MAXLEN`.
- `token_version` overflow: an `int` column bumped once per "sign out everywhere"; reaching overflow is
  not a practical attack.
- logout-all race: `update(... token_version = token_version + 1)` is a single atomic SQL statement, so
  concurrent calls still strictly increase the version; any token issued before the final value is
  refused.
- Revocation via cookie vs bearer: `logout` revokes whichever token is presented (`request_token`
  returns bearer first, else the scheme-correct session cookie); cookie state-changers still require
  `X-CyberTron-CSRF: 1`.

**String validation (CT2-01/CT2-02) held, with the CT3-02 residual noted above.**
- NUL in device `name` and in `email` → **422** (not 500); DataError→422 mapping present
  (`console/app/main.py` `_data_error`), so a field that slips past the schema cannot produce a bare
  500 or hide another error (the handler is `DataError`-specific; other DB errors still surface
  normally and are not masked).
- C0/C1 controls (incl. the C1 `U+0085 NEL`) and the listed bidi controls in person-chosen names →
  **422**; machine-reported fields are sanitised, not fatal.
- The *only* bypass found is the U+2028/U+2029/zero-width set (CT3-02); overlong-UTF-8 and lone
  surrogates are not reachable as decoded Python `str` through the JSON body (the JSON parser rejects
  them before validation), so they do not add a new vector here.
- Length checks run before stripping for machine fields (`Field(max_length=...)` then
  `strip_unsafe`), so a long string of strippable bytes cannot smuggle an over-length value past the
  cap.

**Dead-letter stream (CT2-01 worker) held.** `cybertron:flows:dead` is `XADD`ed with
`MAXLEN ~10_000` (approximate) and each payload truncated to 5 MB, so it cannot grow without bound.
Reaching the dead-letter path at all requires a message that passes `FlowRecord` re-validation in the
worker yet still raises through commit **5 times** — the round-1/2 fixes (finite numbers, bounded
timestamps/counts, NUL rejection, DataError handling) removed the known ways to do that from the ingest
edge, and bad individual records are *skipped*, never fatal. No practical attacker path to fill it was
found.

**Rate-limit keying (CT-02/CT-03) held.** Unchanged from round 2; `TRUSTED_PROXIES` + uvicorn
`--no-proxy-headers` still mean a client-supplied `X-Forwarded-For` from the real (untrusted) peer is
ignored. api/postgres/redis publish no host ports.

**Business logic / tenant isolation.**
- `DELETE /agents/{id}` sets `revoked_at` (the row persists); the key then 401s on ingest. A
  device-scoped rule referencing a revoked agent is inert (no flows arrive); a re-enrolled device gets
  a new `agent_id`, so stale device rules do not apply to it. Account deletion `DELETE /auth/me`
  removes the agents and cascades flows/alerts/rules/invites.
- Promote is tenant-scoped (`Alert.user_id == user.id`); server_name promotion reads the flow only with
  `Flow.user_id == user.id`. Duplicate-rule 409 check is per `(user, action, field, value, agent_id)`.
  No cross-tenant rule/alert leakage (consistent with round-1 IDOR checks).

**Edge / Caddy.**
- Path normalisation: `/api/../etc/passwd`, `/api/v1/..%2f..%2fetc/passwd`,
  `/downloads/..%2f..%2fetc%2fpasswd` all return the SPA `index.html` (HTTP 200, HTML body), never a
  filesystem file — Caddy collapses `..` before route matching and encoded slashes do not escape the
  static root.
- Request smuggling: a `Content-Length` + `Transfer-Encoding: chunked` desync probe is handled cleanly
  by Caddy/Go (the chunked body wins, `0\r\n\r\n` = empty body → backend 422); no CL.TE/TE.CL desync.
- 16 KB query string on `/api/v1/health` → 200 (no crash / header-length fault).
- Security headers (CSP, nosniff, XFO DENY, Referrer-Policy, Permissions-Policy) present on API
  responses including the smuggling probe's 422.

**install.sh argument handling.** `--name`, `--console`, `--interface`, `--token` are parsed into shell
*variables* and passed to the Python CLI as array elements (`mapfile -t args`, `"${args[@]}"`), never
`eval`'d or interpolated into a command string, so shell metacharacters in `--name` (e.g.
`--name '; reboot'` or `$(...)`) are passed literally as one argv value — no command injection.
`--console` is validated to start with `http(s)://`. `/etc/os-release` is read in subshells to avoid
`NAME=` clobbering `--name`.

**systemd / Docker hardening.** `cybertron-agent.service` is well hardened: `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ProtectKernel*`, `ProtectControlGroups`,
`RestrictSUIDSGID`, `LockPersonality`, `ReadOnlyPaths=/etc/cybertron`, capability bounding set limited
to `CAP_NET_RAW CAP_NET_ADMIN` (required for capture). Console/worker images run as non-root uid 10001;
postgres/redis/api publish no host ports. Base images are current-ish tags (`python:3.12-slim`,
`postgres:16-alpine`, `redis:7-alpine`); not pinned by digest (minor supply-chain note, not a finding).

**Secrets in logs.** No log statement in `console/app` emits a password, JWT, agent key, enrollment/
invite token or `SECRET_KEY` (grep of all `log.*` calls). The DataError handler logs only
`exc.orig`/SQL at WARNING; the dead-letter log records `user_id`/`agent_id`/error, not credentials.

**Dependency CVEs (re-checked live, 2026-12-11).** `pip-audit` against the console
(`fastapi 0.166.0, starlette/uvicorn 0.56.0, sqlalchemy 2.1.10, psycopg 3.3.10, redis 8.2.0,
pydantic 2.14.4, PyJWT 2.15.1, argon2-cffi 25.1.0, numpy 2.5.5, scikit-learn 1.10.0, xgboost 3.4.1,
joblib 1.6.0`), the agent (`requests 2.34.2`) and the ml trees
(`pandas 3.1.2, matplotlib 3.11.2, …`) each report **"No known vulnerabilities found"**; `npm audit`
in `frontend/` (`react 18.3.1, vite 6.4.6`) reports **0 vulnerabilities**. CT2-05's `requests` bump
holds and no new advisories affect the current pins.

---

## Uncertainty / not fully exercised

- CT3-01's broad-allow blinding was proven end-to-end against a deny rule on a throwaway tenant; the
  further claim that it also suppresses a would-be ML/anomaly *malicious* verdict follows from the
  cascade order (`RuleTier` returns before Tier 2/3) and was not separately crafted into a
  model-positive flow.
- DG-1's 0.4255 figure is read from the deployed model card, not re-measured this round.
- DG-3 (timestamp-controlled windowing) was established by source reading; no malicious-agent evasion
  run was performed (out of the realistic Phase-1 threat model and would require a crafted agent).
- CT3-03 was not pushed to an actual Redis OOM (that would risk the shared local stack); it is reported
  from the observed config plus the known fail-open behaviour of the rate limiter and revocation check.
