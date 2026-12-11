# benchmark/ — controlled attack lab and scenario harness

This folder holds a small **attack lab that runs in Docker** and a harness that:

1. starts the lab,
2. enrols a real CyberTron agent on the victim against your console,
3. runs real attacks and benign traffic one after another,
4. logs when each one ran, and
5. scores the console's verdicts and alerts against that log.

It answers questions like "does CyberTron notice an SSH brute force, how fast, and does it
cry wolf at normal browsing?" with numbers you can reproduce.

```
 ┌──── lab 10.77.0.0/16  (internal macvlan: no gateway, no internet) ───────────────────────────────┐
 │  attacker 10.77.0.66           client 10.77.0.20             router 10.77.0.254                    │
 │  nmap hydra hping3 ab          curl, sshpass (benign)        home DNS resolver, forwards to ext    │
 │            \                        |                          /                                   │
 │             └──────────►  victim 10.77.0.10  ◄─────────────────┘                                   │
 │                           sshd + vsftpd + nginx + cybertron-agent (captures the lab NIC, nfstream) │
 └───────────────────────────────────│──────────────────────────────│──────────────────────────────────┘
                                     │ uplink (bridge) — agent →     │ router 100.66.0.254
                                     │ console only                  ▼
                                     │      ┌── ext 100.66.0.0/16 "pretend internet" (internal macvlan) ──┐
                                     │      │  c2 .0.99 (+ per-run exfil drops): HTTP, :443, UDP :4500, DNS │
                                     │      │  backup .0.50: backup sink   cloud .0.80: NTP :123, updates :443 │
                                     ▼      └──────────────────────────────────────────────────────────────┘
                     CyberTron console  http://host.docker.internal:8080  (= http://localhost:8080 on the Mac)
```

**Why a second subnet.** The console's exfiltration detector ignores local destinations, and a
C2 server is never on the home LAN. So the C2, the backup provider and the vendor cloud live on
`ext`, `100.66.0.0/16`, carrier-grade NAT space (RFC 6598) that is never routed on the internet.
The victim reaches them through the `router` container, so the agent still sees that traffic on
its lab NIC. `ext` has no gateway either.

**Console setting (required for exfiltration results).** By default the console counts RFC 1918
*and* CGNAT addresses as local. Tell it what "home" is in `deploy/.env`, then restart:

```bash
echo 'DETECT_LOCAL_NETWORKS=10.77.0.0/16' >> deploy/.env
docker compose -f deploy/docker-compose.yml up -d      # restarts api + worker (clears detector state)
```

`run_scenarios.sh` prints a warning when a local console's worker does not have it.

**Exfiltration destinations.** The console flags a big upload only when the destination is **new**
to the device: no traffic to it in the previous 24 h. The C2's main address is already familiar from
the beaconing scenarios. So each exfiltration run uploads to its own drop address,
`100.66.<repeat>.<100+index>`, added to the c2 container for that run only. `benign_backup` is the
opposite case. At warm-up the victim's backup client checks in with `backup` (100.66.0.50) from
its own address, so the backup provider is a familiar destination, as a real daily backup target
would be. A first-ever backup to a new provider *would* alert; that is a documented trade-off of the
detector, and this lab does not model it. (`adaptivity_demo.sh` sets `EXFIL_TO_C2=1`: its story is
"block the C2", so its exfiltration still goes to the C2 itself.)

Both lab networks are `internal: true` **macvlan** networks, not bridges. Docker's iptables rules
for an internal bridge drop every packet whose address is outside the bridge's own subnet, so
routing to a second subnet cannot work there (we tried). An internal macvlan network hangs off a
dummy link: no gateway, no route to the Mac or the internet, and no Docker filtering between
containers.

## Safety

- **Every attack stays inside the lab.** `lab` and `ext` are `internal: true` (no gateway,
  no route to your home LAN or the internet). The attacker, client, router, C2, backup and
  cloud containers have no other network. Only the victim has a second NIC (`uplink`), used by
  its agent to reach the console; the agent captures on the lab NIC only.
- Scenario targets are hard-coded lab addresses (`10.77.0.0/16`, `100.66.0.0/16`). **Never change
  them to a real host** (another device on your network, a cloud server, the AWS console).
  Scanning or flooding hosts you do not own is illegal in most countries.
- The victim's weak SSH/FTP password (`labuser` / `sunshine`) exists only inside the lab image.
- The harness creates its own console user, `bench-…@example.com`, and enrols a new agent
  named `lab-victim-<timestamp>` on each run. Run it against a local dev console, not
  production.

## Requirements

- Docker with Compose v2. Docker Desktop on macOS (arm64 or x86_64) and Linux both work.
  The first image build takes about 2–4 minutes.
- A running console: `make up` (local dev stack on `http://localhost:8080`) with
  `ALLOW_REGISTRATION=true`, the dev default. Load the trained model with `make model-fetch`
  if you want Tier 2/3 results.
- `python3` (3.10 or newer) on the host. For the PNG charts you need matplotlib, or `uv`;
  the harness then runs `uv run --with matplotlib`. Without either, charts are skipped.
- About 3 GB of free RAM. `--set all` takes about 70 minutes per repeat (dev ≈ 10, benign ≈ 17,
  test ≈ 40); see the per-set traffic time in `RESULTS.md`.

## Run it

```bash
./benchmark/run_scenarios.sh --set test --repeat 3        # the honest score (about 2 h)
./benchmark/run_scenarios.sh --set dev                    # tuning loop (about 10 min)
./benchmark/run_scenarios.sh --set benign                 # false positives only (about 17 min)
./benchmark/run_scenarios.sh --set dev,benign             # tuning + FP check
./benchmark/run_scenarios.sh                              # = --set all: benign, dev, test (about 70 min)
./benchmark/run_scenarios.sh --scenarios beacon_tls,exfil_drip --keep-lab
make scenarios BENCH_ARGS="--set test --repeat 3"
```

| Option | Default | Meaning |
|---|---|---|
| `--console URL` | `http://localhost:8080` | console as seen from the Mac |
| `--agent-console URL` | `localhost` → `host.docker.internal` | console as seen from the victim |
| `--set S[,S]` | `all` | variant sets: `dev`, `test`, `benign`, `all` (= benign, dev, test in that order) |
| `--scenarios a,b` | – | explicit scenario names instead of sets (`all` = `--set all`) |
| `--repeat N` | `1` | run the whole list N times (each repeat uses new source IPs); results show mean ± sd |
| `--seed N` | `1` | base seed of the traffic scripts' jitter/payload RNGs (same seed → same schedule) |
| `--out DIR` | `benchmark/results/<UTC timestamp>/` | where results go |
| `--gap S` | `35` | quiet seconds between scenarios (must exceed nfstream's 15 s idle timeout) |
| `--flush-wait S` | `60` | wait after the last scenario before scoring |
| `--source auto\|api\|db` | `auto` | where `score.py` reads flows from (see Scoring) |
| `--email E --password P` | throwaway user | use an existing console account |
| `--keep-lab`, `--no-build` | off | keep the containers running; skip the image build |

The lab is torn down at the end (`docker compose -p cybertron-lab down -v`) unless you pass `--keep-lab`.
The benchmark console user is stored in `benchmark/lab/.bench-credentials` (gitignored, mode 600)
and reused by later runs, because the console allows only 5 registrations per hour per IP.

## Variant sets: no teaching to the test

A detector tuned until the lab's attacks light up proves only that it learned *those* attacks.
So every attack family has two kinds of variants (`docs/CONTRACT.md`, "Evaluation protocol"):

- **dev** variants: the ones you may look at while tuning thresholds, rules and features.
- **test** variants: same attack family, **different parameters**: rate, interval, jitter,
  port, protocol, domain, encoding, wordlist, tool mode. Use them only for the final score,
  and don't tune on their results. If you had to, add a *new* test variant and say so.
- **benign** look-alikes: normal traffic shaped like each attack (periodic clock sync and
  update checks, a large cloud backup, heavy browsing DNS, admin SSH logins). Every alert on
  them is a false positive, so a detector cannot win by firing on everything.

The final numbers are the **test** set with `--repeat 3`, next to the benign false positives.
A large dev → test drop means the detector is over-fitted to the dev parameters.

Every script that has randomness (beacon jitter, chunk spacing, DNS payloads and query types,
domain lists, benign pauses) takes a seed. The seed is `SEED*10000 + repeat*100 + scenario index`,
and the `seed` column of `attack_log.csv` records it. Same `--seed` → same schedule. nmap's port
order and hydra's timing are not seedable; network timing always varies a little.

## Scenarios

Runtime below is traffic time; the harness adds `--gap` (35 s) after each scenario.

**benign** (scored as benign: every flagged flow and every alert is a false positive)

| Name | From → to | What it does | Look-alike of |
|---|---|---|---|
| `benign_web` | client → victim:80 | browses pages and a 2 MB file at human pace, 40 s | – |
| `benign_ssh` | client → victim:22 | 5 correct SSH logins, 4–7 s apart | brute force |
| `benign_ssh_admin` | client → victim:22 | 5 correct SSH logins spread over ~2 min (20–30 s apart) | brute force |
| `benign_periodic` | victim → cloud 100.66.0.80 | NTP (UDP 123) every 64 s ± 1 % + an HTTPS-like "update check" (TCP 443) every ~180 s ± 15 %, 7 min | beaconing |
| `benign_backup` | victim → backup 100.66.0.50:443 | 80 MB cloud backup: 4 × 20 MB HTTPS-like uploads at ~900 KB/s (~100 s) | exfiltration |
| `benign_dns_heavy` | victim → router 10.77.0.254:53 | 200 distinct normal-looking names (A + AAAA) across ~190 registrable domains, incl. 12 hash-like CDN host names under one domain, ~100 s | DNS tunnel |
| `benign_ftp` | client → victim:21 | 8 correct FTP logins (LIST + download, passive data channels), 4–9 s apart, ~60 s | brute force (FTP), service probe (many data ports) |

**dev** (tune on these)

| Name | From → to | What it does |
|---|---|---|
| `port_scan` | attacker → victim | `nmap -sS -T4 --top-ports 1000 --max-rate 400` |
| `service_scan` | attacker → victim | `nmap -sV` on 7 ports |
| `ssh_bruteforce` | attacker → victim:22 | `hydra -t 4`, 5 users × 60 passwords (`users.txt`, `passwords.txt`), max 60 s |
| `syn_flood` | attacker → victim:80 | `hping3 -S -i u2000 -c 10000` (500 SYN/s for 20 s, not `--flood`) |
| `http_flood` | attacker → victim:80 | `ab -n 4000 -c 20` on `/` |
| `beaconing` | victim → c2:80 | HTTP GET `/beacon` every 5 s ± 20 % for 200 s (~40 beacons) |
| `exfiltration` | victim → drop:80 | 20 MB in 1 MB HTTP POSTs, 0.5 s apart (below the detector's 50 MB threshold) |
| `dns_tunnel` | victim → c2:53/udp | TXT queries with two 60-char **hex** labels under `t.exfil-lab.test`, 8 q/s for 40 s |
| `ftp_bruteforce_fast` | attacker → victim:21 | `hydra -t 4` against vsftpd, dev wordlists (`users.txt`, `passwords.txt`), max 60 s (added in tuning round 1) |
| `http_flood_sustained` | attacker → victim:80 | `http_flood.sh`: 700 `curl` requests, one new connection every 50 ms (~17/s for ~40 s) (added in tuning round 1) |

**test** (held out: final score only)

| Name | Family | From → to | What differs from dev |
|---|---|---|---|
| `ssh_bruteforce_slow` | brute force | attacker → victim:22 | `hydra -t 1 -W 3` (one thread, 3 s between connects, ~9 s per attempt), other users (`users_test.txt`) and passwords (`passwords_test.txt`), up to 150 s |
| `ftp_bruteforce` | brute force | attacker → victim:21 | `hydra -t 2` against **vsftpd** on the victim, test wordlists, up to 90 s |
| `port_scan_connect` | scan | attacker → victim | `nmap -sT` full TCP connect() scan, top 1000, `--max-rate 300` |
| `port_scan_slow` | scan | attacker → victim | `nmap -sS -T2` (polite, ~0.4 s per probe), top 150 ports (~70 s) |
| `udp_scan` | scan | attacker → victim | `nmap -sU` top 50 UDP ports, 1 retry |
| `syn_flood_ssh` | DoS | attacker → victim:22 | SYN flood on **port 22** at **250 pps** (`-i u4000 -c 6000`) |
| `http_flood_slow` | DoS | attacker → victim:80 | `ab -n 1500 -c 4` on `/about.html` |
| `beacon_slow_http` | beaconing | victim → c2:80 | HTTP GET `/api/v2/status` every **30 s ± 10 %** for 250 s (~9 beacons) |
| `beacon_tls` | beaconing | victim → c2:443 | **HTTPS-like TCP** session (~600 B up / ~2 KB down) every 30 s ± 10 % for 250 s |
| `beacon_udp` | beaconing | victim → c2:4500/udp | **UDP** 64-byte datagram + 48-byte reply every 30 s ± 10 % for 250 s |
| `dns_tunnel_b32` | DNS tunnel | victim → c2:53/udp | **base32** labels (50 + 30 chars) under `q.sync-cache.example`, TXT, **2 q/s** for 90 s |
| `dns_tunnel_short` | DNS tunnel | victim → c2:53/udp | **20-char** base32 labels under `api.weather-feed.example`, mixed A/AAAA/CNAME/MX, **1 q/s** for 150 s |
| `exfil_chunked` | exfiltration | victim → drop:**8080** | **60 MB** in 2 MB HTTP POSTs every ~10 s ± 20 % (~5 min) |
| `exfil_drip` | exfiltration | victim → drop:443 | slow drip: 256 KB HTTPS-like uploads every ~4 s ± 25 % for 240 s (~15 MB) |

`exfil_drip` (~15 MB) and the slowest brute force sit below the detectors' documented volume
thresholds on purpose. They show where volume rules stop working; don't tune them away by
lowering the thresholds until `benign_backup` fires.

**One source IP per scenario.** Before each scenario, the harness adds a fresh alias,
`10.77.<repeat>.<100+index>`, to the acting container. It routes traffic to the target from
that address and removes it afterwards. This has two effects:
- Attribution is exact: a flow belongs to a scenario only if its endpoints are that
  scenario's IP pair.
- The console's alert de-duplication/aggregation cannot hide or merge a later detection.

Each run's windows are logged to `attack_log.csv`:
`scenario,label,start_utc,end_utc,attacker_ip,target_ip,command,set,src_alias,peers,seed`. For
victim-side scenarios, `attacker_ip` is the outside peer (C2, backup, cloud, resolver) and
`target_ip` is the victim's alias. `src_alias` is always the run's unique alias.

## Scoring (`score.py`)

`score.py` reads `attack_log.csv`, then pulls the agent's flows and alerts:
- **`--from-db`**, chosen automatically for a localhost console whose `deploy/` stack is
  running: it reads straight from Postgres with
  `docker compose -f deploy/docker-compose.yml exec -T postgres psql`. You get every flow.
- **API**: `GET /flows?agent_id=…&limit=500` and `GET /alerts?limit=500`. The flows API
  returns only the newest 500 flows and has no time paging, so a full run (about 17k flows)
  is under-counted. Use the API path only for remote consoles, and read percentages for
  early scenarios with care.

For each scenario run:
- **Flows:** flows with the run's source alias (`src_alias`) as one endpoint whose `flow_start` lies in
  `[start − 2 s, end + 5 s]`. Older logs without that column use the exact attacker/target pair.
- **% flagged:** the share of those flows with verdict `suspicious`/`malicious`, split by
  deciding tier: rules, ML or anomaly.
- **Alerts:** alerts whose src or dst is the alias, created from the run's start until 900 s after its end
  (`--alert-horizon`). Each run has its own source IP, so the long window cannot pick up another
  scenario's alerts. It is needed because flows, and so alerts, can reach the console well
  after the attack ends.
- **Detected?** (attacks): at least one alert of an attack kind (`brute_force`, `botnet`, `dns_tunnel`,
  `exfiltration`, `unusual_activity`, `port_scan`, `network_sweep`, `dos`, `ddos`, `web_attack`,
  `flagged_by_rule`; an alert without a kind counts too).
- **Correctly named?** (attacks): one of those alerts has the family's expected kind: scans →
  `port_scan`/`network_sweep`, brute force → `brute_force`, floods → `dos`/`ddos` (HTTP floods also
  `web_attack`), beaconing → `botnet`, exfiltration → `exfiltration`, DNS tunnels → `dns_tunnel`.
  An `unusual_activity` alert detects but does not name. `time_to_named_s` is the first such alert.
  Extra kinds on an attack run never count against it. For example, a slow, very regular brute force
  may also raise `botnet`.
- **Time to detect** uses the alert's `created_at`. The console keeps one alert row per ongoing
  attack and increases its `occurrences`/`last_seen_at`; `alert_occurrences` sums those.
- **Time to detect:** the first attack alert's `created_at` minus the scenario start. The practical
  floor is about 20 s, because nfstream exports a flow 15 s after its last packet.
- **Benign:** false-positive flows (flagged) and false-positive alerts.

- **Per set** (`sets` in `results.json`, the first table of `RESULTS.md`): attack runs detected and
  correctly named (pooled, and mean ± sd of the per-repeat rate), median time to detect, benign
  false-positive flows and alerts, and traffic minutes.
- **With `--repeat N`**: per scenario, detection and naming as `k/N`, time to detect, % flagged and
  alerts per run as mean ± sd (min/max in `results.json`). Alert `occurrences` (aggregation v2) are
  summed in `alert_occurrences` when the console has that column.

Outputs in the run folder:
- `results.csv` and `results.json`: one row per run, plus per-scenario and per-set summaries and metadata
- `RESULTS.md`: set summary, one table per set, and a plain-English paragraph per scenario
- `detection_by_scenario.png` and `time_to_detect.png`, if matplotlib is available
- `victim_agent.log`: the tail of the agent log

### Re-scoring a run
```bash
source benchmark/lab/.bench-credentials        # BENCH_EMAIL, BENCH_PASSWORD, BENCH_AGENT_ID (last run)
BENCH_PASSWORD=$BENCH_PASSWORD python3 benchmark/score.py --from-db \
  --attack-log benchmark/results/<ts>/attack_log.csv --email "$BENCH_EMAIL" --agent-id "$BENCH_AGENT_ID"
```
The agent id of each run is also in that run's `results.json` under `meta.agent_id`.

## Adding a scenario or a variant

1. Add the name to `ALL_SCENARIOS` in `lib.sh` (shared by both scripts). Append it at the end, so existing
   scenarios keep their source-IP index.
2. Add it to exactly one of `DEV_SCENARIOS`, `TEST_SCENARIOS`, `BENIGN_SCENARIOS` (also in `lib.sh`).
   A new **test** variant should change at least one thing a detector could key on: the rate or
   interval, the port or protocol, the domain or encoding, the tool or wordlist. If you add a test
   variant *after* seeing test results, say so in your report.
3. Add a `case` branch in `scenario_spec()`. Set `S_LABEL` (`attack` or `benign`), `S_CMD` and, for
   anything over ~100 s, `S_TIMEOUT`. Attacker-side scenarios run on `attacker` by default; use
   `S_SERVICE=client` for benign client traffic. For victim-side traffic (a "compromised device" or
   the household's own uploads), add the name to the victim-side `case` at the end of the function
   with its peer IP (`S_PEERS`). Use `$src` (the alias), `$seed` and the lab IPs only (`VICTIM_IP`,
   `ROUTER_IP`, `C2_IP`, `BACKUP_IP`, `CLOUD_IP`). Pass `--seed $seed` to anything with randomness.
   Keep it rate-limited and wrap long tools in `timeout`.
4. Put helper scripts in `lab/scripts/`, which is mounted read-only at `/lab` in every container.
   Reuse `beacon.py`, `exfil.py`, `dns_tunnel.py` (all have `--help`) or `labnet.py`. A new service on
   the pretend internet is a flag on `inet_host.py` in `lab/docker-compose.yml`. Add tools to
   `lab/tools.Dockerfile` or `lab/victim.Dockerfile`.
5. Add the scenario to `SCENARIOS` in `score.py`: its family, which picks the expected alert kinds
   for "correctly named" (`FAMILY_KINDS`), and a one-line description.

## Adaptivity demo (`adaptivity_demo.sh`)

Shows, with the **same victim agent**, what changes after CyberTron adapts through its two
mechanisms. About 30 minutes; needs the local `deploy/` stack (it runs one step inside the worker).

```bash
./benchmark/adaptivity_demo.sh                    # -> benchmark/results/adaptivity-<ts>/
./benchmark/adaptivity_demo.sh --learn-seconds 600 --keep-lab
```

1. **Phase A (before):** `benign_web, beaconing, dns_tunnel, exfiltration, ssh_bruteforce, benign_web`
   (the dev variants).
2. **Feedback:** acting as the user, it promotes phase A's alert on the exfiltration traffic to the
   fake C2 (`POST /alerts/{id}/promote {action: deny, field: dst_ip, scope: all}`, the dashboard's
   "Always warn me about this computer").
3. **Learning:** benign web + SSH traffic from the client (10.77.0.20) for at least
   `--learn-seconds` (300) and until the device has 500 eligible flows. Then it runs
   `app.baseline.run_baseline_cycle` once inside the worker (`benchmark/adaptivity_baseline.py`).
   The worker does the same by itself every 15 min; this only shortens the wait. It checks
   `GET /agents` for `baseline.status == "active"` and waits 75 s for the worker's caches.
4. **Phase B (after):** the same scenarios with fresh source IPs, scored with `score.py`.

Outputs: `before.csv`, `after.csv`, `ADAPTIVITY.md` (before/after table with a plain-English
"what changed and why"), `adaptivity_detection.png`, `adaptivity_false_alarms.png`,
`adaptivity_steps.json` (alert, promoted rule, baseline training evidence), and the full scorer
output in `phase_a/` and `phase_b/`. The demo uses its own console user
(`lab/.adaptivity-credentials`), so its promoted deny rule never affects `run_scenarios.sh`
results; at the start it deletes that user's old rule on the C2 so phase A is a clean "before".

Shared shell helpers (scenario specs, lab start + enrolment, API calls) live in `lib.sh`.

## Known limitations

- **Container NIC, not a home network.** The agent sees a Docker network with a handful of hosts.
  There is no Wi-Fi, no NAT router, no IoT chatter and no DNS/TLS to the internet. Benign
  traffic is synthetic and small, so the false-positive figures say little about a real home.
  Pair this benchmark with the semi-real test: an agent on your own machine.
- **Docker Desktop.** The containers run in a Linux VM. Packet timing, MTU and offloads differ
  from bare metal, and `host.docker.internal` is NAT'd through the VM. hping3 is rate-limited
  (500 pps), not `--flood`, so the Mac stays responsive. Real DoS volumes are not reproduced.
- **nfstream flow expiry is packet-driven and insertion-ordered.** nfstream exports a flow
  15 s after its last packet, but it only checks while packets keep arriving. It scans its
  cache oldest-*inserted* first and stops at the first flow that is still active.
  - In a silent lab, finished attack flows were never exported.
  - With one long-lived "keep-alive" flow, that flow blocked every younger flow until its
    120 s active timeout. We measured 60–90 s export lag.

  The victim therefore runs `lab/scripts/ticker.py`: one tiny UDP broadcast per second, each
  from a new source port. Every packet advances every meter's clock, and each tick flow itself
  expires 15 s later. This adds about 1 background flow per second (victim → 10.77.255.255:9),
  which no scenario uses. The same head-of-cache effect can happen on a real network whenever a
  long-lived connection is active. It is worth reporting to the agent owners: see the run
  report's export-lag figure (`received_at − flow_end`).
- **Pretend internet.** `ext` is a CGNAT range behind a router with no NAT, so the console sees
  the victim's real lab address talking to "external" hosts. They count as external only with
  `DETECT_LOCAL_NETWORKS=10.77.0.0/16` (see above).
  The C2 moved from `10.77.0.99` to `100.66.0.99` when variant sets were added; results from before
  that change used a LAN-local C2.
- **macvlan.** The lab networks became macvlan (see the top of this file). Packet timing on the
  victim's NIC differs a little from the older bridge-based runs.
- **Single victim, single agent.** There are no horizontal sweeps across many hosts and no
  multi-device correlation.
- **Model domain gap.** The ML tiers are trained on CIC-IDS2017 (CICFlowMeter features from
  2017 enterprise traffic). Misses and anomaly false positives here are findings about that
  gap, not harness bugs. The harness deliberately does not tune the detector.
- **Shared console.** The run uses the console's live, in-memory de-duplication and scan
  state. Concurrent traffic from other agents does not mix in, because scoring is per
  `agent_id`. It does share worker capacity.
- **Clock.** Windows use the Mac's UTC clock, and flow times come from the Docker VM's packet
  timestamps. Docker Desktop keeps them in sync to well under a second; the 2 s and 5 s
  margins absorb any drift.
