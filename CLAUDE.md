# IDS

Network intrusion detection system: signature rules plus anomaly detection, alerts in the terminal. Alert only, never block. Full plan and build order: `docs/design.md`.

## Commands (PowerShell, from this folder)

- Setup: `python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt`
- Tests: `.\.venv\Scripts\python -m pytest -q`
- Live: `.\.venv\Scripts\python -m ids run --iface "Wi-Fi" --seconds 15`
- Saved capture: `.\.venv\Scripts\python -m ids replay file.pcap`
- Router's address for ARP spoofing, and trusted DNS domains: copy `config.example.toml` to `config.toml` (not in Git)
- Stored alerts: `.\.venv\Scripts\python -m ids alerts --last 24h` (add `-v` to `run` or `replay` to print every event)
- Lab attacks: `docker compose -f lab/compose.yaml exec attacker python attacks/portscan.py` (or `arp_spoof.py`, `sqli.py`, `dns_tunnel.py`, `flood.py`)
- Lab: `docker compose -f lab/compose.yaml up -d --build`, then `logs -f sensor`, and `down` when finished

## Folder map

- `ids/capture.py` live or pcap -> packets; `ids/parse.py` packet -> `Event`; `ids/__main__.py` commands
- `ids/rules/` one file per attack; `ids/alerts.py` merge and print; `ids/store.py` SQLite; `ids/config.py` checks `config.toml`
- `lab/` attacker, victim and sensor containers; `tests/` pytest

## Data flow

capture -> `parse()` -> `Event` -> each rule's `check()` -> `Alerts.add()` -> terminal and SQLite (`ids.db`). Replay stores nothing unless `--db` is given. Detectors read `Event` only, never Scapy objects, and use the packet's own time.

## Security

| Threat | Control | File | Tested |
|---|---|---|---|
| Broken packet crashes sensor | Errors caught per packet | `ids/__main__.py` | Yes |
| Terminal control codes in DNS names | `ascii()` | `ids/parse.py` | Yes |
| Sensor takeover | Non-root, only `NET_RAW`, read-only disk | `lab/` | Yes, by hand |
| Lab attacks escape | Internal network, no internet route | `lab/compose.yaml` | Yes, by hand |
| Flood blinds sensor | Drops checked every second, `SENSOR_OVERLOAD` alert; most packets are still missed | `ids/capture.py` | Yes, by hand |
| Fake sources fill memory | 10,000 tracked, quietest removed | `ids/rules/portscan.py`, `ids/alerts.py` | Yes (rule) |
| Fake ARP claims push the real router out of memory | Router MAC from `config.toml` cannot be changed by packets | `ids/rules/arp_spoof.py` | Yes |
| Typo in config switches protection off | Any unknown or wrong setting stops the start | `ids/config.py` | Yes |
| Alert flood | Repeats merged for 60 s | `ids/alerts.py` | Yes |
| SQL injection into our database | Parameterised queries | `ids/store.py` | Yes |
| Passwords in web requests reach `ids.db` | Matched text only, masked; secret fields hidden | `ids/rules/sqli.py` | Yes |
| Data hidden in DNS names reaches `ids.db` | Domain and numbers only | `ids/rules/dns_tunnel.py` | Yes |
| Fake domains fill memory | 2,000 device and domain pairs, 30 names each | `ids/rules/dns_tunnel.py` | Yes |
| Short decoy names hide a DNS tunnel | Long names are also judged alone; three or more decoys per name still hide it | `ids/rules/dns_tunnel.py` | Yes |
| Trusted list too wide | Known shared endings such as `com` or `co.in` stop the start (short list) | `ids/config.py` | Yes |
| Unfinished web requests fill memory | 8 KB + 8 KB waiting per connection, 2,000 connections | `ids/rules/sqli.py` | Yes |
| Slow pattern freezes sensor | Limited patterns, 8 KB per request; harmless values skipped | `ids/rules/sqli.py` | Yes, per request; a flood of tiny requests can still overload it |
| Full disk or faulty rule stops sensor | Error caught, alert printed first | `ids/alerts.py`, `ids/__main__.py` | Yes |

## Decisions

- Scapy, not Suricata: every detection must be explainable. Cost: slow.
- Sensor shares the victim's network connection, so it sees all the victim's traffic.
- Npcap stays open to normal users, so the IDS does not parse hostile packets as administrator.
- Campus version is postponed until the network team is consulted.
