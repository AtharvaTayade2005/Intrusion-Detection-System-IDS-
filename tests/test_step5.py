import base64
import random
import sqlite3
import time

import pytest
from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw, wrpcap

from ids import config
from ids.__main__ import main
from ids.parse import Event, Malformed, parse
from ids.rules import dns_tunnel
from ids.rules.dns_tunnel import DnsTunnel, split_name

T = 1_700_000_000.0


def ask(*names, at=0.0, src="10.0.0.3", port=53, protocol="UDP"):
    """One packet with DNS questions."""
    return Event(time=T + at, protocol=protocol, src=src, dst="10.0.0.1", size=80,
                 src_port=40000, dst_port=port, dns_queries=names)


def run(*events, safe=()):
    rule = DnsTunnel(safe)
    return [alert for event in events for alert in rule.check(event)]


def coded(count, size, how="base32"):
    """Made-up stolen data, written as letters. The same on every run."""
    data = random.Random(5)
    encode = {"base32": base64.b32encode, "hex": base64.b16encode}[how]
    return [encode(data.randbytes(size)).decode().rstrip("=") for _ in range(count)]


def tunnel(names, domain="evil.com", gap=0.1, **more):
    return [ask(f"{name}.{domain}", at=n * gap, **more) for n, name in enumerate(names)]


WORDS = [f"{a}{b}" for a in ("www", "mail", "img", "shop", "news", "api") for b in range(1, 11)]  # 60 short names
LONG_WORDS = [f"{'a' * 30}{n}" for n in range(60)]  # long, but not random


# --- the alert ---

def test_alert_says_who_and_why():
    [alert] = run(*tunnel(coded(10, 30)))
    assert (alert.type, alert.severity, alert.src, alert.dst) == ("DNS_TUNNEL", "HIGH", "10.0.0.3", "evil.com")
    assert alert.reason == "10 different names under one domain within 60 s"
    assert alert.evidence.startswith("long and random names, average length 48, entropy 4.")


def test_hidden_data_is_never_shown():
    names = coded(30, 30)
    for alert in run(*tunnel(names)):
        shown = f"{alert.dst} {alert.reason} {alert.evidence}".lower()
        assert not any(name[:6].lower() in shown for name in names)


def test_escape_codes_in_the_domain_do_not_reach_the_terminal():
    [alert] = run(*tunnel(coded(10, 30), domain="\x1b[2J" + "b" * 200 + ".com"))
    assert alert.dst.isprintable() and alert.dst.isascii() and len(alert.dst) <= 80


# --- two of three signs ---

def test_long_and_random():
    assert len(run(*tunnel(coded(10, 20)))) == 1


def test_many_and_long():
    [alert] = run(*tunnel(LONG_WORDS[:30]))
    assert alert.evidence.startswith("many and long names")
    text = [f"the secret report number {n} is here"[:30].encode().hex() for n in range(30)]
    assert len(run(*tunnel(text))) == 1


def test_many_and_random():
    [alert] = run(*tunnel(coded(30, 15)))  # 24 characters: not long
    assert alert.evidence.startswith("many and random names")


@pytest.mark.parametrize("names", [
    WORDS,  # only many
    LONG_WORDS[:29],  # only long
    coded(29, 15),  # only random
    coded(9, 30),  # long and random, but too few
    coded(1, 30) * 50,  # the same name again and again
])
def test_one_sign_or_too_few_names_is_not_enough(names):
    assert run(*tunnel(names)) == []


@pytest.mark.parametrize("how, size", [("base32", 20), ("base32", 38), ("hex", 16), ("hex", 30)])
def test_common_codes_are_caught(how, size):
    assert run(*tunnel(coded(30, size, how)))


def test_data_spread_over_several_labels():
    names = [".".join(name[i:i + 8] for i in range(0, 48, 8)) for name in coded(10, 30)]
    assert len(run(*tunnel(names))) == 1


def test_capitals_do_not_make_a_name_different():
    name = "a" * 15 + "b" * 15
    assert run(*tunnel([name[:n].upper() + name[n:] for n in range(30)])) == []


@pytest.mark.parametrize("decoys", [1, 2])
def test_short_decoys_do_not_hide_a_tunnel(decoys):
    names = [n for i, name in enumerate(coded(40, 35))
             for n in (name, *(chr(97 + (i * decoys + d) % 26) for d in range(decoys)))]
    alerts = run(*tunnel(names))
    assert alerts
    assert all(a.evidence.startswith("long and random names, average length 56") for a in alerts)


def test_a_few_strange_names_on_a_busy_domain_are_normal():
    assert run(*tunnel(WORDS[:20] + coded(9, 30))) == []


def test_the_least_random_data_is_still_random():
    [alert] = run(*tunnel(coded(10, 30, "hex")))  # only 16 different characters
    assert alert.evidence.startswith("long and random names")


# --- time, devices and domains ---

def test_old_names_are_forgotten():
    names = coded(10, 30)
    assert len(run(*tunnel(names, gap=6.6))) == 1  # the first is 59.4 s old
    assert run(*tunnel(names, gap=6.7)) == []  # 60.3 s


def test_old_names_do_not_count_in_the_average():
    old = [ask(f"{name}.evil.com") for name in WORDS[:20]]
    new = [ask(f"{name}.evil.com", at=100) for name in coded(10, 30)]
    assert len(run(*old, *new)) == 1


def test_normal_names_first_do_not_hide_a_tunnel():
    assert run(*tunnel(WORDS + coded(60, 30)))


def test_a_long_tunnel_keeps_raising_alerts():
    assert len(run(*tunnel(coded(40, 30)))) == 4  # alerts.py merges them


def test_devices_and_domains_are_counted_apart():
    names = coded(10, 30)
    assert run(*tunnel(names[:5]), *tunnel(names[5:], src="10.0.0.4")) == []
    assert run(*tunnel(names[:5]), *tunnel(names[5:], domain="other.com")) == []


def test_several_questions_in_one_packet():
    assert len(run(ask(*[f"{name}.evil.com" for name in coded(10, 30)]))) == 1


def test_other_traffic_is_ignored():
    names = coded(30, 30)
    assert run(*tunnel(names, port=5353)) == []  # devices looking for each other on the local network
    assert run(*tunnel(names, protocol="TCP"))  # DNS may also use TCP
    assert run(ask(), ask("")) == []


# --- splitting a name ---

@pytest.mark.parametrize("name, hidden, domain", [
    ("abc.evil.com", "abc", "evil.com"),
    ("a.b.evil.com", "ab", "evil.com"),
    ("WWW.Evil.Com", "www", "evil.com"),
    ("abc.shop.co.in", "abc", "shop.co.in"),
    ("abc.vit.ac.in", "abc", "vit.ac.in"),
    ("shop.co.in", "", "shop.co.in"),
    ("co.in", "", "co.in"),
    *((f"abc.evil.{ending}", "abc", f"evil.{ending}") for ending in (
        "com.au", "net.in", "org.uk", "gov.in", "edu.in", "gen.in", "firm.in", "ind.in", "nic.in", "res.in",
        "go.jp", "ne.jp", "or.jp")),
    ("abc.co.com", "abc", "co.com"),
    ("abc.evil.in", "abc", "evil.in"),
    ("evil.com", "", "evil.com"),
    ("localhost", "", "localhost"),
    ("in", "", "in"),
    ("", "", ""),
])
def test_split_name(name, hidden, domain):
    assert split_name(name) == (hidden, domain)


def test_reverse_lookups_are_ignored():
    names = [".".join(f"{n:032x}") for n in range(60)]
    assert run(*tunnel(names, domain="ip6.arpa")) == []


def test_reverse_lookups_of_ipv4_are_ignored():
    names = [f"{n}.2.0.192" for n in range(60)]
    assert run(*tunnel(names, domain="in-addr.arpa")) == []


@pytest.mark.parametrize("domain", ["8.b.d.0.1.0.0.2.ip6.arpa", "2.0.192.in-addr.arpa", "evil.arpa", "evilarpa.com"])
def test_arpa_is_not_a_hiding_place(domain):
    assert run(*tunnel(coded(10, 30), domain=domain))


# --- trusted domains ---

def write(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_trusted_domain_is_not_checked():
    names = coded(10, 30)
    assert run(*tunnel(names), safe=("evil.com",)) == []
    assert run(*tunnel(names, domain="a.Evil.com"), safe=("evil.com",)) == []
    assert run(*tunnel(names, domain="a.evil.com"), safe=("a.evil.com",)) == []
    assert len(run(*tunnel(names, domain="b.evil.com"), safe=("a.evil.com",))) == 1  # only that part is trusted


def test_a_name_that_only_looks_trusted_is_checked():
    assert len(run(*tunnel(coded(10, 30), domain="notevil.com"), safe=("evil.com",))) == 1
    assert len(run(*tunnel(coded(10, 30), domain="evil.com.bad.net"), safe=("evil.com",))) == 1


def test_a_trusted_name_does_not_shield_others_in_the_same_packet():
    names = [f"{name}.evil.com" for name in coded(10, 30)]
    assert len(run(ask("www.good.com", *names), safe=("good.com",))) == 1


def test_the_trusted_name_itself_is_not_counted():
    trusted = "a" * 40 + ".evil.com"
    assert run(ask(trusted, *[f"{name}.evil.com" for name in coded(9, 30)]), safe=(trusted,)) == []


def test_config_reads_the_trusted_list(tmp_path):
    path = write(tmp_path, '[gateway]\nip = "192.0.2.1"\n[dns]\nsafe_domains = ["Good.com", "cdn.shop.co.in"]')
    assert config.safe_domains(path) == ("good.com", "cdn.shop.co.in")
    assert config.gateway(path) == ("192.0.2.1", None)
    assert config.safe_domains(write(tmp_path, "")) == config.safe_domains(write(tmp_path, "[dns]")) == ()


def test_the_example_config_is_valid():
    assert config.safe_domains("config.example.toml") == ()
    assert config.gateway("config.example.toml")[0] == "192.0.2.1"


@pytest.mark.parametrize("text", [
    'safe_domains = ["good.com"]',  # outside [dns]
    'dns = "good.com"',
    '[dns]\nsafe_domain = ["good.com"]',
    '[dns]\nsafe_domains = "good.com"',
    "[dns]\nsafe_domains = [5]",
    "[dns]\nsafe_domains = 5",
    '[dns]\nsafe_domains = ["com"]',  # would trust every .com name
    '[dns]\nsafe_domains = ["co.in"]',
    '[dns]\nsafe_domains = ["gen.in"]',
    "[dns]\nsafe_domains = [1.55]",
    '[dns]\nsafe_domains = ["192.0.2.10"]',
    '[dns]\nsafe_domains = [""]',
    '[dns]\nsafe_domains = ["*.good.com"]',
    '[dns]\nsafe_domains = [".good.com"]',
    '[dns]\nsafe_domains = ["good.com."]',
    '[dns]\nsafe_domains = ["https://good.com"]',
    '[dns]\nsafe_domains = ["good.com", "bad com"]',
])
def test_bad_trusted_list_stops_with_a_clean_error(tmp_path, capsys, text):
    assert main(["replay", "none.pcap", "--config", write(tmp_path, text)]) == 1
    err = capsys.readouterr().err
    assert "config" in err and "Traceback" not in err


# --- real packets ---

@pytest.mark.parametrize("carrier", [UDP(sport=40000, dport=53), TCP(sport=40000, dport=53, flags="PA")])
def test_real_packets(carrier):
    events = [parse(Ether(bytes(Ether() / IP(src="10.0.0.3", dst="10.0.0.1") / carrier
                                / DNS(qd=DNSQR(qname=f"{name}.evil.com", qtype="TXT"))))) for name in coded(10, 30)]
    assert len(run(*events)) == 1


def test_broken_question_does_not_hide_the_good_one():
    header = b"\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00"  # says 2 questions
    question = b"\x03abc\x04evil\x03com\x00\x00\x10\x00\x01"
    packet = Ether() / IP() / UDP(sport=40000, dport=53) / Raw(header + question + b"\x01")
    assert parse(Ether(bytes(packet))).dns_queries == ("abc.evil.com",)


def over_tcp(*messages):
    """DNS over TCP: each message starts with its length, and one packet can hold several."""
    data = b"".join(len(m).to_bytes(2, "big") + m for m in messages)
    return parse(Ether(bytes(Ether() / IP() / TCP(sport=40000, dport=53, flags="PA") / Raw(data)))).dns_queries


def question(name, **more):
    return bytes(DNS(qd=DNSQR(qname=name), **more))


def test_every_question_in_a_tcp_packet_is_read():
    names = tuple(f"n{n}.evil.com" for n in range(10))
    assert over_tcp(*map(question, names)) == names


@pytest.mark.parametrize("first", [
    b"", b"\x00", b"\xff" * 40, question("x.com", qr=1), question("x.com")[:-3],
    b"\x12\x34\x01\x00\xff\xff" + b"\x00" * 200,  # says 65,535 questions
])
def test_a_useless_first_message_does_not_hide_the_next(first):
    assert over_tcp(first, question("abc.evil.com"))[-1:] == ("abc.evil.com",)


@pytest.mark.parametrize("data", [
    bytes(DNS(qd=[DNSQR(qname=f"n{n}.evil.com") for n in range(101)])),  # Scapy reads at most 100
    b"not dns",
])
def test_unreadable_dns_is_counted(data):
    with pytest.raises(Malformed):
        parse(Ether(bytes(Ether() / IP() / UDP(sport=40000, dport=53) / Raw(data))))


def test_other_ports_are_not_read_as_dns():
    data = question("abc.evil.com")
    web = Ether() / IP() / TCP(sport=40000, dport=80, flags="PA") / Raw(len(data).to_bytes(2, "big") + data)
    game = Ether() / IP() / UDP(sport=40000, dport=9999) / Raw(b"not dns")
    assert parse(Ether(bytes(web))).dns_queries == parse(Ether(bytes(game))).dns_queries == ()


def test_empty_udp_to_port_53_is_not_malformed():
    packet = bytes(Ether() / IP() / UDP(sport=40000, dport=53))
    assert parse(Ether(packet)).dns_queries == parse(Ether(packet + b"\x00" * 18)).dns_queries == ()


def test_answers_are_not_counted():
    answer = Ether() / IP() / UDP(sport=53, dport=53) / DNS(qr=1, qd=DNSQR(qname="abc.evil.com"))
    assert parse(Ether(bytes(answer))).dns_queries == ()


# --- memory and speed ---

def test_fake_devices_and_domains_cannot_fill_memory():
    rule = DnsTunnel()
    began = time.perf_counter()
    for n in range(50_000):
        rule.check(ask("abc.evil.com", src=f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}"))
        rule.check(ask(f"abc.evil{n}.com"))
    assert len(rule.names) == 2000
    assert time.perf_counter() - began < 10


def test_names_cannot_fill_memory():
    rule = DnsTunnel()
    for n in range(5000):
        rule.check(ask(f"w{n}.evil.com"))
    [names] = rule.names.values()
    assert len(names) == 30


def test_the_quietest_domain_is_removed_first(monkeypatch):
    monkeypatch.setattr(dns_tunnel, "MAX_TRACKED", 2)
    first, *rest = [f"{name}.evil.com" for name in coded(10, 30)]
    # evil.com is used again after b.com, so c.com pushes out b.com
    assert len(run(ask(first), ask("x.b.com"), ask(rest[0]), ask("x.c.com"), *map(ask, rest[1:]))) == 1
    rule = DnsTunnel()
    for name in ("x.a.com", "x.b.com", "x.c.com"):
        rule.check(ask(name))
    assert [domain for _, domain in rule.names] == ["b.com", "c.com"]


def test_a_flood_of_questions_is_fast():
    events = tunnel([f"{'a' * 20}{n}" for n in range(10_000)], gap=0)
    began = time.perf_counter()
    run(*events)
    assert time.perf_counter() - began < 3


# --- the whole pipeline ---

def test_replay_prints_and_stores_the_attack(tmp_path, capsys):
    capture, database = str(tmp_path / "a.pcap"), str(tmp_path / "a.db")
    wrpcap(capture, [Ether() / IP(src="10.0.0.3", dst="10.0.0.1") / UDP(sport=40000, dport=53)
                     / DNS(qd=DNSQR(qname=f"{name}.{domain}"))
                     for names, domain in ((WORDS, "shop.com"), (coded(20, 30), "evil.com")) for name in names])
    assert main(["replay", capture, "--db", database, "--config", write(tmp_path, "")]) == 0
    printed = capsys.readouterr()
    assert printed.out.count("DNS_TUNNEL") == 1 and "shop.com" not in printed.out
    assert "rule_errors=0" in printed.err
    db = sqlite3.connect(database)
    assert db.execute("select type, dst, count from alerts").fetchall() == [("DNS_TUNNEL", "evil.com", 2)]
    db.close()
    trusted = write(tmp_path, '[dns]\nsafe_domains = ["evil.com"]')
    assert main(["replay", capture, "--config", trusted]) == 0
    assert "DNS_TUNNEL" not in capsys.readouterr().out
