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
 ┌────────────── cybertron-lab_lab  (10.77.0.0/16, internal: no gateway, no internet) ──────────────┐
 │  attacker 10.77.0.66        client 10.77.0.20          c2 10.77.0.99                              │
 │  nmap hydra hping3 ab       curl, sshpass (benign)     fake C2: HTTP :80, DNS :53/udp             │
 │            \                     |                      /                                         │
 │             └──────────►  victim 10.77.0.10  ◄─────────┘                                          │
 │                           sshd + nginx + cybertron-agent (captures the lab NIC with nfstream)     │
 └───────────────────────────────────│───────────────────────────────────────────────────────────────┘
                                     │ second NIC (uplink bridge) — agent → console only
                                     ▼
                     CyberTron console  http://host.docker.internal:8080  (= http://localhost:8080 on the Mac)
```

## Safety

- **Every attack stays inside the lab.** The `lab` network is `internal: true`: no gateway,
  no route to your home LAN or the internet. The attacker, client and C2 have no other
  network. Only the victim has a second NIC (`uplink`), used by its agent to reach the
  console; the agent captures on the lab NIC only.
- Scenario targets are hard-coded lab addresses (`10.77.0.10`, `10.77.0.99`). **Never change
  them to a real host** (another device on your network, a cloud server, the AWS console).
  Scanning or flooding hosts you do not own is illegal in most countries.
- The victim's weak SSH password (`labuser` / `sunshine`) exists only inside the lab image.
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
- About 3 GB of free RAM. A full run takes about 15 minutes.

## Run it

```bash
make scenarios                                   # all scenarios once against http://localhost:8080
./benchmark/run_scenarios.sh                     # same thing
./benchmark/run_scenarios.sh --scenarios port_scan,ssh_bruteforce --repeat 3
./benchmark/run_scenarios.sh --keep-lab          # leave the lab up afterwards for poking around
```

| Option | Default | Meaning |
|---|---|---|
| `--console URL` | `http://localhost:8080` | console as seen from the Mac |
| `--agent-console URL` | `localhost` → `host.docker.internal` | console as seen from the victim |
| `--scenarios a,b` | `all` | subset (names below) |
| `--repeat N` | `1` | run the whole list N times (each repeat uses new source IPs) |
| `--out DIR` | `benchmark/results/<UTC timestamp>/` | where results go |
| `--gap S` | `35` | quiet seconds between scenarios (must exceed nfstream's 15 s idle timeout) |
| `--flush-wait S` | `60` | wait after the last scenario before scoring |
| `--source auto\|api\|db` | `auto` | where `score.py` reads flows from (see Scoring) |
| `--email E --password P` | throwaway user | use an existing console account |
| `--keep-lab`, `--no-build` | off | keep the containers running; skip the image build |

The lab is torn down at the end (`docker compose -p cybertron-lab down -v`) unless you pass `--keep-lab`.
The benchmark console user is stored in `benchmark/lab/.bench-credentials` (gitignored, mode 600)
and reused by later runs, because the console allows only 5 registrations per hour per IP.

## Scenarios

| Name | Type | From → to | What it does (each 20–60 s, rate-limited) |
|---|---|---|---|
| `benign_web` | benign | client → victim:80 | browses pages and a 2 MB file at human pace for 40 s |
| `benign_ssh` | benign | client → victim:22 | 5 correct SSH logins, each running a few commands |
| `port_scan` | attack | attacker → victim | `nmap -sS --top-ports 1000 --max-rate 400` |
| `service_scan` | attack | attacker → victim | `nmap -sV` on 7 ports |
| `ssh_bruteforce` | attack | attacker → victim:22 | `hydra -t 4`, 5 users × 60 passwords, max 60 s |
| `syn_flood` | attack | attacker → victim:80 | `hping3 -S -i u2000 -c 10000` (500 SYN/s for 20 s, not `--flood`) |
| `http_flood` | attack | attacker → victim:80 | `ab -n 4000 -c 20` |
| `beaconing` | attack | victim → c2:80 | a "compromised" victim calls home every 5 ± 1 s for 60 s |
| `exfiltration` | attack | victim → c2:80 | the victim uploads 20 MB in 1 MB POSTs |
| `dns_tunnel` | attack ("novel") | victim → c2:53/udp | about 8 unique long-subdomain TXT queries per second for 40 s |

**One source IP per scenario.** Before each scenario, the harness adds a fresh alias,
`10.77.<repeat>.<100+index>`, to the acting container. It routes traffic to the target from
that address and removes it afterwards. This has two effects:
- Attribution is exact: a flow belongs to a scenario only if its endpoints are that
  scenario's IP pair.
- The console's alert de-duplication cannot hide a later detection. That limit is one alert
  per (src, dst, tier, family) per 5 min, and one anomaly alert per source per 15 min.

Each run's windows are logged to `attack_log.csv`:
`scenario,label,start_utc,end_utc,attacker_ip,target_ip,command`. For the victim → c2
scenarios, `attacker_ip` is the C2 server and `target_ip` is the compromised victim's alias.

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
- **Flows:** flows on the run's IP pair whose `flow_start` lies in `[start − 2 s, end + 5 s]`.
- **% flagged:** the share of those flows with verdict `suspicious`/`malicious`, split by
  deciding tier: rules, ML or anomaly.
- **Alerts:** alerts on the IP pair created from the run's start until 900 s after its end
  (`--alert-horizon`). Each run has its own source IP, so the long window cannot pick up another
  scenario's alerts. It is needed because flows, and so alerts, can reach the console well
  after the attack ends.
- **Detected?** (attacks): at least one alert. `kind_match` says whether the alert kind fits
  the attack. For example, `brute_force` is the expected kind for `ssh_bruteforce`.
- **Time to detect:** the first alert's `created_at` minus the scenario start. The practical
  floor is about 20 s, because nfstream exports a flow 15 s after its last packet.
- **Benign:** false-positive flows (flagged) and false-positive alerts.

Outputs in the run folder:
- `results.csv` and `results.json`: one row per run, plus the per-scenario summary and metadata
- `RESULTS.md`: the table and a plain-English paragraph per scenario
- `detection_by_scenario.png` and `time_to_detect.png`, if matplotlib is available
- `victim_agent.log`: the tail of the agent log

### Re-scoring a run
```bash
source benchmark/lab/.bench-credentials        # BENCH_EMAIL, BENCH_PASSWORD, BENCH_AGENT_ID (last run)
BENCH_PASSWORD=$BENCH_PASSWORD python3 benchmark/score.py --from-db \
  --attack-log benchmark/results/<ts>/attack_log.csv --email "$BENCH_EMAIL" --agent-id "$BENCH_AGENT_ID"
```
The agent id of each run is also in that run's `results.json` under `meta.agent_id`.

## Adding a scenario

1. Add the name to `ALL_SCENARIOS` in `lib.sh` (shared by both scripts). Append it at the end, so existing
   scenarios keep their source-IP index.
2. Add a `case` branch in `scenario_spec()` (also in `lib.sh`). Set `S_SERVICE` (`attacker`, `client` or
   `victim`) and `S_LABEL` (`attack` or `benign`), plus `S_CMD`. Use `$src` (the alias) and the
   lab IPs only. For victim-initiated attacks, set `S_ATTACKER=$C2_IP`, `S_TARGET=$src` and
   `S_ROUTE_DST=$C2_IP`. Keep it to 20–60 s and rate-limited, and wrap long tools in `timeout`.
3. Put helper scripts in `lab/scripts/`, which is mounted read-only at `/lab` in every
   container. Add tools to `lab/tools.Dockerfile` or `lab/victim.Dockerfile`.
4. Optionally add the expected alert kinds to `EXPECTED_KINDS` and a one-line description to
   `DESCRIPTIONS` in `score.py`.

## Adaptivity demo (`adaptivity_demo.sh`)

Shows, with the **same victim agent**, what changes after CyberTron adapts through its two
mechanisms. About 30 minutes; needs the local `deploy/` stack (it runs one step inside the worker).

```bash
./benchmark/adaptivity_demo.sh                    # -> benchmark/results/adaptivity-<ts>/
./benchmark/adaptivity_demo.sh --learn-seconds 600 --keep-lab
```

1. **Phase A (before):** `benign_web, beaconing, dns_tunnel, exfiltration, ssh_bruteforce, benign_web`.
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

- **Container NIC, not a home network.** The agent sees a Docker bridge with four hosts.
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
