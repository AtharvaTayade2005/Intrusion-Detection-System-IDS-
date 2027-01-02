# IDS design: detection engine with terminal alerts

Status: approved. Steps 1 to 5 of 8 done (lab, capture, parse, replay; port scan rule, alerts, storage; ARP spoofing rule; SQL injection rule, see [step-4-plan.md](step-4-plan.md); DNS tunnelling rule, see [step-5-plan.md](step-5-plan.md)).

## Goal

A network IDS that reads live traffic or a saved capture (pcap), detects four known attacks by signature, flags unusual traffic against a learned baseline, and prints alerts that say who, what, when and why.

**Not in this version:** dashboard, API, login, blocking traffic, decrypting HTTPS, watching other people's devices.

## Approaches considered

| Approach | For | Against |
|---|---|---|
| **Own engine in Python + Scapy (chosen)** | Every detection decision is ours to explain; runs on Windows ARM64 | Slow; drops packets under heavy load |
| Suricata or Zeek with custom rules | Fast, used in industry | They do most of the detecting, so it proves less |
| Rust or C with our own parsers | Fast | Much more work; hand-written parsers of hostile data are risky |

**SQLite instead of PostgreSQL for now:** one program on one laptop writes the data, SQLite is built into Python, and there is no server to secure. Move to PostgreSQL when the dashboard adds a second program. Cost: the storage file has to be changed then.

## Data flow

```text
live interface --\
                  capture -> parse -> Event -> 4 signature rules --\
saved pcap ------/                      |                           alerts -> terminal
                                        \-> per-minute features     /     \-> SQLite
                                              -> baseline / ML ----/
```

Detection uses the time stamped on each packet, never the computer's clock, so replaying a pcap always gives the same alerts.

## Files

```text
ids/__main__.py       commands
ids/capture.py        live or pcap -> packets, drop counter
ids/parse.py          packet -> Event (time, src, dst, ports, flags, size, DNS, ARP, HTTP bytes)
ids/rules/            portscan.py  arp_spoof.py  sqli.py  dns_tunnel.py
ids/config.py         reads and checks config.toml
ids/anomaly.py        features, baseline, Isolation Forest
ids/alerts.py         merge repeats, print (masking happens in the rule)
ids/store.py          SQLite
config.toml           not in Git, copy config.example.toml: gateway IP and MAC, trusted DNS domains (from step 3; scan limits are constants in the rule)
lab/                  Docker Compose file, attack scripts
tests/                one file per detector, plus hostile input
```

Libraries: scapy, scikit-learn (brings numpy), pytest.

## Commands

| Command | Does |
|---|---|
| `python -m ids run --iface "Wi-Fi"` | Watch live traffic, print alerts |
| `python -m ids replay file.pcap` | Same detection on a saved capture |
| `python -m ids train file.pcap` | Learn normal traffic from a clean capture |
| `python -m ids alerts --last 24h` | List stored alerts |

Example alert:

```text
[HIGH] 14:02:11 PORT_SCAN  172.20.0.3 -> 172.20.0.2
  why: 20 different ports tried within 10 s
  evidence: SYN only, ports 21, 22, 23, 25, 80... | repeated x10
```

## Detection

Thresholds are starting values, to be tuned on measured results.

| Attack | How it works | Rule | Known blind spot |
|---|---|---|---|
| Port scan | Tries many ports to find open services | One source sends SYNs to 20+ ports on one host, or one port on 20+ hosts, in 10 s | Scans slower than 20 ports in 10 s, scans split over many sources, UDP and FIN/NULL/Xmas scans |
| ARP spoofing | Attacker claims the gateway's IP so traffic passes through them | An IP's MAC changes, or a MAC claims 3 IPs in 60 s; critical if it is the gateway | Attack already running at start, unless the gateway MAC is set in config; attacks on other devices that do not reach the sensor. An IP reused by a new device gives one false alarm |
| SQL injection | SQL typed into a web input reaches the database | Join the HTTP request, URL-decode at most twice, remove SQL comments, score patterns (`UNION SELECT`, `OR 1=1`, `SLEEP(`, stacked queries) | HTTPS; cookies and headers; after the first 8 KB; encoded three times; other spellings such as `or true` (full list in [step-4-plan.md](step-4-plan.md)) |
| DNS tunnelling | Data hidden in subdomain names | Per source and domain in 60 s: at least 10 unique subdomains, and two of three: 30 or more, long, high entropy | DNS over HTTPS; slow tunnels; data spread over many domains |

### Anomaly detection

- **Features** per device per minute: packets, bytes in, bytes out, different IPs contacted, different ports contacted, SYNs, DNS queries.
- **Step 1, statistical baseline:** median and MAD (typical distance from the median) for each feature. Alert when a value is far outside, and name the feature. Median and MAD are used because one spike barely moves them, unlike mean and standard deviation.
- **Step 2, Isolation Forest:** trained on the same clean traffic, compared on the same untouched test captures.
- **Metrics:** precision, recall, false alerts per hour. The simpler method stays unless ML measurably wins.
- **Proof it catches unknown attacks:** a large data upload, for which no signature exists.
- With under 60 minutes of training data it says "still learning" and sends no anomaly alerts.

## Database (SQLite)

| Table | Columns |
|---|---|
| `alerts` | id, first_seen, last_seen, type, severity, src, dst, reason, evidence (masked), count |
| `windows` | device, minute, the seven features, is_training; unique on device + minute |

Both are deleted after 30 days, except training windows. Full packets are never stored. The model is rebuilt from training windows at start, with a fixed seed, because loading a tampered pickle file can run an attacker's code.

## Security of the IDS itself

An IDS reads data written by attackers, so it is a target.

| Threat (STRIDE) | Control | Test |
|---|---|---|
| Malformed packet crashes it (denial of service) | Errors caught per packet, counted and skipped | Random and cut-off packets |
| Fake source IPs fill memory (denial of service) | Fixed limit on tracked hosts and flows, oldest removed; 8 KB per HTTP request | 100,000 fake sources |
| Alert flood hides the real attack (denial of service) | Repeats merged for 60 s with a count | Repeated scan |
| Flood blinds the sensor while the real attack passes (denial of service). Measured in step 1: about 100,000 packets in a burst, 96% dropped | Alert on dropped packets while running, not only at exit ; larger capture buffer. Step 2 result: alert appears while running, but about 95% of a 150,000 packet burst is still missed | Repeat the flood: `lab/attacks/flood.py` |
| Slow regex (denial of service) | Simple patterns, limited input length | Long hostile string, time limit |
| Payload contains terminal control codes (tampering) | Non-printable characters escaped before printing | Payload with escape codes |
| SQL in a payload reaches our database (tampering) | Parameterised queries only | Store an injection string |
| Attacker trains it to accept attacks (tampering) | Learns only through `train`, never automatically | Attack traffic leaves baseline unchanged |
| Passwords leak through evidence (information disclosure) | Store only the matched part; mask password and token values | Request with a password |
| Forged source gets blamed (spoofing) | Alert only, never block; README says source can be forged | None, documented limit |
| Sensor has too many rights (elevation of privilege) | Lab sensor gets only the raw-network capability; laptop sensor runs as a normal user | Inspect container |

**Npcap decision:** any program on the laptop can capture packets today. Limiting Npcap to administrators would fix that, but this IDS would then parse hostile packets as administrator, which is worse. Recommendation: leave it and document the risk.

## Lab

Three containers on an internal Docker network with no internet access: `attacker`, `victim` (small HTTP server) and `sensor`. The sensor shares the victim's network, so it sees everything sent to or from the victim. Attack scripts have the victim's address fixed, so they cannot be pointed elsewhere by accident.

## Build order

Each step is tested and explained before the next.

1. Lab, capture, parse and replay. **Check first that the sensor sees the attacker's packets.**
2. Port scan rule, plus alerts, terminal output and storage
3. ARP spoofing rule
4. SQL injection rule
5. DNS tunnelling rule
6. Statistical baseline
7. Isolation Forest and comparison
8. Live run on the laptop, threshold tuning, README

## Done when

- Each of the four attacks raises the right alert in the lab and from a saved pcap.
- The large upload raises an anomaly alert and no signature alert.
- A normal-traffic capture gives a measured false alert rate, reported in the README.
- Every test in the security table passes.
