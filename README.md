# Intrusion Detection System (IDS)

A network IDS in Python. It watches live traffic or reads a saved capture, detects known attacks, and prints alerts that say who, what, when and why. It only alerts; it never blocks traffic.

**Status: work in progress, 5 of 8 steps done.** The plan is in [docs/design.md](docs/design.md).

| Detection | State |
|---|---|
| Port scan and host sweep | Working |
| ARP spoofing | Working |
| SQL injection over HTTP | Working |
| DNS tunnelling | Working |
| Anomaly detection (statistical baseline, then Isolation Forest) | Planned |

## What an alert looks like

Real output from the Docker lab, listed with `ids alerts`:

```text
[HIGH] 30 Dec 06:06:39 PORT_SCAN  172.18.0.2 -> 172.18.0.3
  why: 20 different ports tried within 10 s
  evidence: SYN only, ports 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 | repeated x10
[HIGH] 30 Dec 06:06:42 ARP_SPOOF  2a:d7:7d:b3:36:6e -> 172.18.0.1
  why: 172.18.0.1 belongs to e2:ae:23:f5:66:df, but 2a:d7:7d:b3:36:6e now claims it
  evidence: ARP reply sent to 172.18.0.3 | repeated x10
[HIGH] 31 Dec 17:21:09 SQL_INJECTION  172.18.0.2 -> 172.18.0.3
  why: SQL found in a web request to port 80
  evidence: value 'q', always-true test: 'or 1=1' | repeated x8
[HIGH] 01 Jan 07:08:12 DNS_TUNNEL  172.19.0.2 -> evil.example
  why: 10 different names under one domain within 60 s
  evidence: long and random names, average length 48, entropy 4.4 | repeated x4
```

## How it works

```text
live interface or pcap -> parse -> Event -> rules -> merge repeats -> terminal + SQLite
```

| Alert | Raised when |
|---|---|
| `PORT_SCAN` | One source tries 20 different ports on one host within 10 s |
| `HOST_SWEEP` | One source tries the same port on 20 hosts within 10 s |
| `ARP_SPOOF` | A device claims an IP address that belongs to another MAC address |
| `ARP_MANY_IPS` | One device claims 3 IP addresses within 60 s |
| `SQL_INJECTION` | An unencrypted web request, on any TCP port, contains SQL patterns worth 5 points or more |
| `DNS_TUNNEL` | One device asks for at least 10 different names under one domain within 60 s, with two of three signs: many (30), long or random-looking names |
| `SENSOR_OVERLOAD` | The sensor missed packets, so an attack may be hidden |

The ARP alerts are `CRITICAL` when they involve the router address set in `config.toml`. Repeats of an alert are merged for 60 seconds.

![Flowchart of ARP spoofing detection](diagrams/step-3-arp-spoof-flow.png)

More diagrams are in [diagrams/](diagrams/).

## Setup

Developed on Windows 11 (ARM64) with Python 3.14. Live capture on Windows needs [Npcap](https://npcap.com/). The lab needs Docker.

```powershell
git clone https://github.com/AtharvaTayade2005/Intrusion-Detection-System-IDS-.git
cd Intrusion-Detection-System-IDS-
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
```

To protect your router's address, copy the example settings and fill in the router's IP and MAC. `config.toml` is ignored by Git.

```powershell
Copy-Item config.example.toml config.toml
```

## Usage

Watch only networks you own or have permission to monitor.

```powershell
# Watch live traffic (Ctrl+C to stop, or add --seconds 60)
.\.venv\Scripts\python -m ids run --iface "Wi-Fi"

# Read a saved capture
.\.venv\Scripts\python -m ids replay file.pcap

# List stored alerts
.\.venv\Scripts\python -m ids alerts --last 24h

# Run the tests
.\.venv\Scripts\python -m pytest -q
```

## Attack lab

Three containers (attacker, victim and sensor) on an internal Docker network with no internet route. **The attack scripts are for this lab only**, and their target is fixed to the victim container.

```powershell
docker compose -f lab/compose.yaml up -d --build
docker compose -f lab/compose.yaml exec attacker python attacks/portscan.py
docker compose -f lab/compose.yaml exec attacker python attacks/arp_spoof.py
docker compose -f lab/compose.yaml exec attacker python attacks/sqli.py
docker compose -f lab/compose.yaml exec attacker python attacks/dns_tunnel.py
docker compose -f lab/compose.yaml exec attacker python attacks/flood.py
docker compose -f lab/compose.yaml logs sensor
docker compose -f lab/compose.yaml down
```

## Results so far

Measured from 29 December 2026 to 1 January 2027.

| Check | Result |
|---|---|
| Automated tests | 393 passed |
| Port scan in the lab (200 ports) | Detected |
| ARP spoofing in the lab | Detected |
| ARP spoofing already running when the sensor starts | Detected only if the router's MAC is configured |
| SQL injection in the lab (5 normal, then 8 hostile requests) | All 8 counted, none of the 5 normal ones |
| DNS tunnelling in the lab (42 normal, then 40 hidden-data questions) | All 40 counted, none of the 42 normal ones |
| Flood of 50,000 SYN packets in the lab | `SENSOR_OVERLOAD` raised, but about 95% of packets were missed |
| Own Wi-Fi, two runs of about 40 s each (3,564 packets), before the SQL rule | 0 alerts |
| Own Wi-Fi, 45 s with the SQL rule (17,467 packets, including 4 normal searches over plain HTTP), before the review fixes | 0 alerts |
| The same again after the fixes (3,806 packets) | 0 alerts |
| A larger managed Wi-Fi network, 2 minutes with all rules (28,623 packets, 244 DNS questions) | 0 `DNS_TUNNEL`, 0 `SQL_INJECTION`, but 5 `ARP_SPOOF` alerts, probably false (see Known limits). Run before the DNS review fixes |
| Speed of `replay` with the DNS rule, 3,000 DNS questions only | About 6% slower (median of 12 back-to-back pairs), before the review fixes; the rule now takes about 11 instead of 9 microseconds per question |
| Speed of `replay` with the SQL rule, 5,000 packets of web requests only | About 21% slower (median of 10 back-to-back pairs, laptop on battery) |

The Wi-Fi sample is far too small to give a false alarm rate. `HOST_SWEEP` and `ARP_MANY_IPS` have been tested only with generated events, not with a real attack.

## Security of the sensor

An IDS reads data written by attackers, so it is a target too.

| Threat | Control |
|---|---|
| A broken packet crashes the sensor | Errors are caught per packet and counted |
| Control codes in a DNS name change the terminal | Names are escaped before printing |
| Fake source addresses fill memory | At most 10,000 entries per table, quietest removed first |
| A flood of alerts hides the real one | Repeats are merged and counted |
| SQL in packet data reaches the alert database | Parameterised queries only |
| Passwords in web requests end up in the alert database | Only the matched text is kept; words in quotes and long numbers become `...`, and values of secret fields are hidden |
| Data hidden in DNS names ends up in the alert database | Only the domain and numbers are kept |
| A mistake in the trusted domain list switches detection off | Any wrong entry, or a known shared ending such as `com` or `co.in`, stops the start |
| Many unfinished web requests fill memory | At most 8 KB collected and 8 KB waiting per connection, 2,000 connections |
| The sensor is taken over | In the lab: non-root, only the `NET_RAW` capability, read-only disk |

## Known limits

- Scans slower than 20 ports in 10 seconds, scans split over many sources, and UDP, FIN, NULL and Xmas scans are missed.
- The first MAC address seen for an IP is trusted, unless it is the router's and set in `config.toml`.
- An IP address reused by a new device within 10 minutes gives a false `ARP_SPOOF` alert.
- On managed networks, several access points can use the same IP address, which gives false `ARP_SPOOF` alerts. This is the likely cause of the 5 alerts above; it is not proven.
- An attacker who copies the owner's MAC address is not noticed.
- SQL injection is found only in unencrypted HTTP/1 requests, not in HTTPS, cookies, headers or after the first 8 KB. Some spellings are missed, such as `or true`; the full list is in [docs/step-4-plan.md](docs/step-4-plan.md).
- `SQL_INJECTION` means someone tried, not that the database was broken into. Pages where people discuss SQL can give false alarms.
- DNS tunnelling is missed over HTTPS or TLS (many browsers use it), when it is slow, when it is spread over many domains, or when it is mixed with many short decoy names. Services and cloud machines with long random names can give false alarms; add them to `safe_domains` in `config.toml`. The full list is in [docs/step-5-plan.md](docs/step-5-plan.md).
- The sensor sees only traffic that reaches its own network interface.
- Source addresses can be forged, so an alert is a lead, not proof.
- Packets filled with many tiny web requests are slow to check, so a flood of them can overload the sensor.
- Scapy is easy to read and explain but slow, so heavy traffic is not fully inspected.

## Stack

Python, Scapy, SQLite, pytest, Docker Compose.
