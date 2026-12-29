import sqlite3
import time

import pytest
from scapy.all import IP, TCP, Ether, wrpcap

from ids import capture, store
from ids.__main__ import main
from ids.alerts import Alert, Alerts
from ids.parse import Event
from ids.rules import portscan

ATTACKER, VICTIM = "172.20.0.3", "172.20.0.2"
T = 1_700_000_000.0


def syn(port, at=0.0, src=ATTACKER, dst=VICTIM, flags="S"):
    return Event(time=T + at, protocol="TCP", src=src, dst=dst, size=60, dst_port=port, flags=flags)


def run(events):
    rule = portscan.PortScan()
    return [alert for event in events for alert in rule.check(event)]


def scan_alert(at=0.0, src=ATTACKER):
    return Alert(T + at, "HIGH", "PORT_SCAN", src, VICTIM, "why", "evidence")


# --- the rule ---

def test_twenty_ports_is_a_scan_and_nineteen_is_not():
    assert run(syn(port) for port in range(1, 20)) == []
    [alert] = run(syn(port) for port in range(1, 21))
    assert (alert.type, alert.src, alert.dst) == ("PORT_SCAN", ATTACKER, VICTIM)


def test_one_port_on_twenty_hosts_is_a_sweep():
    [alert] = run(syn(22, dst=f"172.20.0.{n}") for n in range(1, 21))
    assert (alert.type, alert.dst) == ("HOST_SWEEP", "*:22")


def test_normal_traffic_is_not_a_scan():
    assert run(syn(443) for _ in range(500)) == []  # one busy port
    assert run(syn(port, flags="SA") for port in range(100)) == []  # a server answering
    assert run(syn(port, flags="A") for port in range(100)) == []


def test_ports_spread_over_a_long_time_are_not_counted_together():
    assert run(syn(port, at=port) for port in range(1, 100)) == []  # 1 per second: known blind spot


def test_two_attackers_are_not_mixed():
    events = [syn(port, src=f"172.20.0.{10 + port % 2}") for port in range(1, 31)]
    assert run(events) == []


def test_fake_sources_cannot_fill_memory_or_hide_an_active_scan():
    rule = portscan.PortScan()
    alerts = []
    for n in range(100_000):
        rule.check(syn(80, src=f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}", at=n / 100_000))
        if n % 1000 == 0:
            alerts += rule.check(syn(n // 1000 + 1, at=n / 100_000))
    assert len(rule.ports) <= portscan.MAX_TRACKED and len(rule.hosts) <= portscan.MAX_TRACKED
    assert alerts


# --- merging, printing, storing ---

def test_repeats_within_a_minute_are_merged(capsys):
    db = store.Store(":memory:")
    alerts = Alerts(db)
    for at in (0, 30, 59, 61):
        alerts.add(scan_alert(at))
    alerts.add(scan_alert(61, src="172.20.0.9"))
    assert [count for _, count in db.recent(0)] == [3, 1, 1]
    assert capsys.readouterr().out.count("PORT_SCAN") == 3


def test_sql_in_an_alert_is_stored_as_text():
    db = store.Store(":memory:")
    evil = "x'); DROP TABLE alerts;--"
    Alerts(db).add(Alert(T, "HIGH", "PORT_SCAN", evil, VICTIM, evil, evil))
    [(alert, _)] = db.recent(0)
    assert alert.src == alert.reason == alert.evidence == evil


def test_alerts_older_than_30_days_are_deleted(tmp_path):
    path = str(tmp_path / "a.db")
    db, now = store.Store(path), time.time()
    db.add(Alert(now - 31 * 86400, "HIGH", "OLD", "a", "b", "", ""))
    db.add(Alert(now, "HIGH", "NEW", "a", "b", "", ""))
    db.close()
    assert [alert.type for alert, _ in store.Store(path).recent(0)] == ["NEW"]


def test_full_disk_does_not_stop_the_sensor_or_hide_the_alert(capsys):
    db = store.Store(":memory:")
    db.close()  # every write now fails
    Alerts(db).add(scan_alert())
    out, err = capsys.readouterr()
    assert "PORT_SCAN" in out and "not stored" in err


# --- the whole program ---

def scan_file(tmp_path):
    packets = [Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(dport=p, flags="S") for p in range(1, 201)]
    for i, packet in enumerate(packets):
        packet.time = time.time() + i / 100
    path = str(tmp_path / "scan.pcap")
    wrpcap(path, packets)
    return path


def test_scan_is_alerted_stored_and_listed(tmp_path, capsys):
    db = str(tmp_path / "a.db")
    assert main(["replay", scan_file(tmp_path), "--db", db]) == 0
    assert capsys.readouterr().out.count("PORT_SCAN") == 1
    assert main(["alerts", "--last", "1h", "--db", db]) == 0
    out = capsys.readouterr().out
    assert ATTACKER in out and "repeated x10" in out


def test_faulty_rule_does_not_stop_the_sensor(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(portscan.PortScan, "check", lambda self, event: 1 / 0)
    assert main(["replay", scan_file(tmp_path)]) == 0
    assert "packets=200" in (err := capsys.readouterr().err) and "rule_errors=200" in err


def test_replay_does_not_store_by_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    main(["replay", scan_file(tmp_path)])
    assert not list(tmp_path.glob("*.db"))


@pytest.mark.parametrize("bad", ["24", "h", "-1h", "1h; DROP", "9999999999999d"])
def test_bad_duration_is_refused(bad):
    with pytest.raises(SystemExit):
        main(["alerts", f"--last={bad}"])


def test_bad_database_gives_clean_error(tmp_path, capsys):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database" * 100)
    assert main(["alerts", "--db", str(bad)]) == 1
    assert "error:" in capsys.readouterr().err


def test_dropped_packets_raise_an_alert_while_running(tmp_path, monkeypatch, capsys):
    db = str(tmp_path / "a.db")

    def flooded(iface, handle, on_drop, seconds=None):
        on_drop(500)
        assert "SENSOR_OVERLOAD" in capsys.readouterr().out  # before the program ends
        on_drop(96_446)
        return 96_446

    monkeypatch.setattr(capture, "live", flooded)
    assert main(["run", "--iface", "x", "--db", db]) == 0
    [(alert, count)] = store.Store(db).recent(0)
    assert "96446" in alert.reason and count == 2


@pytest.mark.parametrize("platform, readings", [("linux", [5, 0, 7]), ("win32", [5, 5, 12])])
def test_drop_total_is_right_on_both_systems(monkeypatch, platform, readings):
    """Linux resets its counter when read; Npcap keeps a running total."""
    readings = iter(readings)

    def one_second(**_):
        if not live_socket.rounds:
            raise KeyboardInterrupt
        live_socket.rounds -= 1

    class live_socket:
        rounds = 3
        close = staticmethod(lambda: None)

    monkeypatch.setattr(capture.sys, "platform", platform)
    monkeypatch.setattr(capture, "_open", lambda iface: live_socket)
    monkeypatch.setattr(capture, "sniff", one_second)
    monkeypatch.setattr(capture, "_read_drops", lambda sock: next(readings, 0 if platform == "linux" else 12))
    reported = []
    assert capture.live("x", None, reported.append) == 12
    assert reported == [5, 12]
