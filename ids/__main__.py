"""Commands: python -m ids run --iface "Wi-Fi"  |  replay file.pcap  |  alerts --last 24h"""

import argparse
import re
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path

from scapy.error import Scapy_Exception

from ids import capture, config
from ids.alerts import Alert, Alerts
from ids.parse import parse
from ids.rules.arp_spoof import ArpSpoof
from ids.rules.dns_tunnel import DnsTunnel
from ids.rules.portscan import PortScan
from ids.rules.sqli import SqlInjection
from ids.store import Store


def duration(text) -> int:
    """'30m', '24h' or '7d' in seconds."""
    match = re.fullmatch(r"(\d{1,4})([mhd])", text, re.ASCII)
    if not match:
        raise argparse.ArgumentTypeError("use a number and m, h or d, for example 24h")
    return int(match[1]) * {"m": 60, "h": 3600, "d": 86400}[match[2]]


def arguments(argv):
    parser = argparse.ArgumentParser(prog="ids")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="watch live traffic")
    run.add_argument("--iface", required=True)
    run.add_argument("--seconds", type=int, help="stop after this long (default: Ctrl+C)")
    replay = commands.add_parser("replay", help="read a saved capture")
    replay.add_argument("file")
    for command in (run, replay):
        command.add_argument("-v", "--verbose", action="store_true", help="also print every event")
        command.add_argument("--config", help="settings file (default: config.toml, if it exists)")
    stored = commands.add_parser("alerts", help="list stored alerts")
    stored.add_argument("--last", type=duration, default="24h", help="30m, 24h, 7d (default: 24h)")
    for command, path in ((run, "ids.db"), (replay, ":memory:"), (stored, "ids.db")):
        command.add_argument("--db", default=path, help="alert database (default: %(default)s)")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = arguments(argv)
    try:
        store = Store(args.db)
        try:
            if args.command == "alerts":
                rows = store.recent(time.time() - args.last)
                print("\n".join(alert.text(count) for alert, count in rows) or "no alerts")
            else:
                watch(args, Alerts(store))
        finally:
            store.close()
    except (OSError, ValueError, Scapy_Exception, sqlite3.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


def watch(args, alerts):
    counts = Counter()
    path = args.config or ("config.toml" if Path("config.toml").exists() else None)
    gateway_ip, gateway_mac = config.gateway(path) if path else (None, None)
    safe_domains = config.safe_domains(path) if path else ()
    if args.command == "run" and not gateway_mac:
        print("note: no gateway MAC in config.toml, so ARP spoofing that is already running"
              " will not be noticed", file=sys.stderr)
    rules = [PortScan(), ArpSpoof(gateway_ip, gateway_mac), SqlInjection(), DnsTunnel(safe_domains)]

    def handle(packet):
        counts["packets"] += 1
        try:
            event = parse(packet)
            line = str(event) if args.verbose else ""
        except Exception:  # hostile input must never stop the sensor
            counts["malformed"] += 1
            return
        if event is None:
            counts["ignored"] += 1
            return
        if args.verbose:
            print(line)
        for rule in rules:
            try:
                found = rule.check(event)
            except Exception:  # one faulty rule must not stop the others
                counts["rule_errors"] += 1
                continue
            for alert in found:
                alerts.add(alert)

    def on_drop(total):
        alerts.add(Alert(
            time.time(), "HIGH", "SENSOR_OVERLOAD", "sensor", args.iface,
            f"{total} packets were missed since start, so an attack may be hidden",
            "drop counter of the operating system",
        ))

    dropped = 0
    if args.command == "run":
        dropped = capture.live(args.iface, handle, on_drop, args.seconds)
    else:
        capture.replay(args.file, handle)
    print(
        f"packets={counts['packets']} malformed={counts['malformed']} "
        f"ignored={counts['ignored']} dropped={dropped} rule_errors={counts['rule_errors']}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    sys.exit(main())
