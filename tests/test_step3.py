import pytest
from scapy.all import ARP, Ether, wrpcap

from ids import config
from ids.__main__ import main
from ids.parse import Event
from ids.rules import arp_spoof

ROUTER_IP, ROUTER, EVIL = "172.20.0.1", "02:00:00:00:00:01", "02:00:00:00:00:66"
T = 1_700_000_000.0


def arp(ip, mac, at=0.0, reply=True):
    return Event(time=T + at, protocol="ARP", src=ip, dst="172.20.0.2", size=42, src_mac=mac, arp_reply=reply)


def run(events, *gateway):
    rule = arp_spoof.ArpSpoof(*gateway)
    return [alert for event in events for alert in rule.check(event)]


# --- the rule ---

@pytest.mark.parametrize("reply", [True, False])  # both can poison a device's ARP table
def test_changed_mac_is_alerted(reply):
    [alert] = run([arp(ROUTER_IP, ROUTER), arp(ROUTER_IP, EVIL, 5, reply)])
    assert (alert.type, alert.severity, alert.src, alert.dst) == ("ARP_SPOOF", "HIGH", EVIL, ROUTER_IP)
    assert ROUTER in alert.reason


def test_gateway_is_critical():
    [alert] = run([arp(ROUTER_IP, ROUTER), arp(ROUTER_IP, EVIL, 5)], ROUTER_IP)
    assert alert.severity == "CRITICAL"


def test_attack_already_running_needs_the_gateway_mac():
    attack = [arp(ROUTER_IP, EVIL, at) for at in range(3)]
    assert run(attack) == []  # known blind spot
    assert len(run(attack, ROUTER_IP, ROUTER)) == 3


def test_the_real_owner_is_not_blamed_when_it_answers_during_an_attack():
    events = [arp(ROUTER_IP, EVIL if at % 2 else ROUTER, at) for at in range(10)]
    assert {alert.src for alert in run(events)} == {EVIL}


def test_address_given_to_a_new_device_is_alerted_once():
    quiet = arp_spoof.OWNER_QUIET + 1
    events = [arp("172.20.0.9", ROUTER)] + [arp("172.20.0.9", EVIL, quiet + n) for n in range(5)]
    assert len(run(events)) == 1


def test_one_mac_claiming_three_addresses_is_alerted():
    def claims(count, gap):
        return [arp(f"172.20.0.{n}", EVIL, n * gap) for n in range(1, count + 1)]

    assert run(claims(2, 1)) == []
    [alert] = run(claims(3, 1))
    assert (alert.type, alert.severity, alert.src) == ("ARP_MANY_IPS", "HIGH", EVIL)
    [alert] = run(claims(3, 1), ROUTER_IP)
    assert alert.severity == "CRITICAL"
    assert run(claims(20, arp_spoof.WINDOW)) == []  # slowly changing address is normal


def test_normal_arp_is_quiet():
    probes = [arp("0.0.0.0", f"02:00:00:00:01:{n:02x}", n) for n in range(50)]  # "is this address free?"
    steady = [arp(f"172.20.0.{n}", f"02:00:00:00:00:{n:02x}", n + r * 60) for r in range(5) for n in range(1, 50)]
    assert run(probes + steady, ROUTER_IP, ROUTER) == []


def test_fake_addresses_cannot_fill_memory_or_remove_the_configured_gateway():
    rule = arp_spoof.ArpSpoof(ROUTER_IP, ROUTER)
    for n in range(30_000):
        rule.check(arp(f"10.0.{n >> 8}.{n & 255}", f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}", n / 1000))
    assert len(rule.owners) <= arp_spoof.MAX_TRACKED and len(rule.claims) <= arp_spoof.MAX_TRACKED
    assert rule.check(arp(ROUTER_IP, EVIL, 31))


# --- config.toml ---

def write(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text)
    return str(path)


def test_config_accepts_the_mac_as_windows_prints_it(tmp_path):
    path = write(tmp_path, f'[gateway]\nip = "{ROUTER_IP}"\nmac = "02-00-00-00-00-AB"')
    assert config.gateway(path) == (ROUTER_IP, "02:00:00:00:00:ab")
    assert config.gateway(write(tmp_path, f'[gateway]\nip = "{ROUTER_IP}"')) == (ROUTER_IP, None)
    assert config.gateway(write(tmp_path, "")) == (None, None)


@pytest.mark.parametrize("text", [
    'gateway = "x"',
    '[gateway]\nip = "999.1.1.1"',
    '[gateway]\nip = 5',
    '[gateway]\nmac = "02:00:00:00:00:01"',  # a MAC without its IP protects nothing
    f'[gateway]\nip = "{ROUTER_IP}"\nmac = "02:00"',
    f'[gateway]\nip = "{ROUTER_IP}"\nmca = "{ROUTER}"',  # a typo must not switch protection off silently
    f'[gatway]\nip = "{ROUTER_IP}"',
    "not toml",
])
def test_bad_config_stops_with_a_clean_error(tmp_path, capsys, text):
    assert main(["replay", "none.pcap", "--config", write(tmp_path, text)]) == 1
    err = capsys.readouterr().err
    assert "config" in err and "Traceback" not in err


def test_missing_config_is_fine_only_when_not_asked_for(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["replay", attack_file(tmp_path)]) == 0
    assert "ARP_SPOOF" not in capsys.readouterr().out
    assert main(["replay", attack_file(tmp_path), "--config", "missing.toml"]) == 1


# --- the whole program ---

def attack_file(tmp_path):
    path = str(tmp_path / "arp.pcap")
    packet = Ether(src=EVIL) / ARP(op=2, psrc=ROUTER_IP, hwsrc=EVIL, pdst="172.20.0.2")
    packet.time = T
    wrpcap(path, [packet])
    return path


def test_config_in_this_folder_is_used(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write(tmp_path, f'[gateway]\nip = "{ROUTER_IP}"\nmac = "{ROUTER}"')
    assert main(["replay", attack_file(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "[CRITICAL]" in out and "ARP_SPOOF" in out and EVIL in out
