import random

import pytest
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, IPv6, Raw, wrpcap

from ids.__main__ import main
from ids.parse import Malformed, parse

ETH = Ether(src="02:00:00:00:00:03", dst="02:00:00:00:00:02")
NET = IP(src="172.20.0.3", dst="172.20.0.2")


def wire(packet, cut=None):
    """Round-trip through bytes, as a real capture does."""
    received = Ether(bytes(packet)[:cut])
    received.time = 1_700_000_000.5
    return received


def test_syn():
    event = parse(wire(ETH / NET / TCP(sport=40000, dport=22, flags="S")))
    assert (event.protocol, event.src, event.dst) == ("TCP", "172.20.0.3", "172.20.0.2")
    assert (event.src_port, event.dst_port, event.flags) == (40000, 22, "S")
    assert event.time == 1_700_000_000.5


def test_http_payload_is_kept_but_ethernet_padding_is_not():
    http = b"GET /?id=1 HTTP/1.1\r\n\r\n"
    assert parse(wire(ETH / NET / TCP(dport=80, flags="PA") / Raw(http))).payload == http
    assert parse(wire(ETH / NET / TCP(dport=80, flags="S") / Raw(b"")  )).payload == b""
    padded = Ether(bytes(ETH / NET / TCP(dport=80, flags="S")) + b"\0" * 6)
    assert parse(padded).payload == b""


def test_dns_question_and_answer():
    question = DNS(rd=1, qd=DNSQR(qname="a.example.com"))
    assert parse(wire(ETH / NET / UDP(dport=53) / question)).dns_queries == ("a.example.com",)
    answer = DNS(qr=1, qd=DNSQR(qname="a.example.com"))
    assert parse(wire(ETH / NET / UDP(sport=53, dport=5000) / answer)).dns_queries == ()


def test_arp_reply():
    arp = ARP(op=2, psrc="172.20.0.1", hwsrc="02:00:00:00:00:99", pdst="172.20.0.2")
    event = parse(wire(ETH / arp))
    assert (event.protocol, event.src, event.src_mac) == ("ARP", "172.20.0.1", "02:00:00:00:00:99")
    assert event.arp_reply


def test_ipv6_and_icmp():
    v6 = parse(wire(ETH / IPv6(src="fe80::1", dst="fe80::2") / TCP(dport=443, flags="S")))
    assert (v6.src, v6.dst_port) == ("fe80::1", 443)
    assert parse(wire(ETH / NET / ICMP())).protocol == "ICMP"


def test_other_traffic_is_ignored():
    assert parse(wire(ETH / Raw(b"x" * 50))) is None


def test_later_fragment_is_not_malformed():
    fragment = IP(src="172.20.0.3", dst="172.20.0.2", proto=6, frag=100) / Raw(b"x" * 20)
    assert parse(wire(ETH / fragment)).dst_port is None


@pytest.mark.parametrize("cut", [20, 40])  # inside the IP header, inside the TCP header
def test_cut_off_header_is_malformed(cut):
    with pytest.raises(Malformed):
        parse(wire(ETH / NET / TCP(dport=22), cut=cut))


def test_random_packets_never_stop_the_program(tmp_path, capsys):
    rng = random.Random(1)
    good = bytes(ETH / NET / UDP(dport=53) / DNS(qd=DNSQR(qname="a.example.com")))
    packets = [Ether(rng.randbytes(rng.randint(14, 200))) for _ in range(1000)]
    for _ in range(1000):  # damage a valid packet: gets deeper than pure noise
        data = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(12, len(data))] = rng.randrange(256)
        packets.append(Ether(bytes(data[: rng.randint(14, len(data))])))
    packets.append(ETH / NET / TCP(dport=4242, flags="S"))
    path = str(tmp_path / "hostile.pcap")
    wrpcap(path, packets)

    assert main(["replay", path, "-v"]) == 0
    out, err = capsys.readouterr()
    assert "172.20.0.2:4242" in out  # still working after all the junk
    assert "packets=2001" in err and "malformed=0" not in err


def test_replay_is_repeatable(tmp_path, capsys):
    packets = [ETH / NET / TCP(sport=40000, dport=port, flags="S") for port in range(1, 50)]
    for i, packet in enumerate(packets):
        packet.time = 1_700_000_000 + i
    path = str(tmp_path / "scan.pcap")
    wrpcap(path, packets)
    main(["replay", path, "-v"])
    first = capsys.readouterr().out
    main(["replay", path, "-v"])
    assert first == capsys.readouterr().out
    assert first.count("flags=S") == 49


def test_terminal_control_codes_are_escaped(tmp_path, capsys):
    path = str(tmp_path / "escape.pcap")
    wrpcap(path, [ETH / NET / UDP(dport=53) / DNS(qd=DNSQR(qname=b"\x1b[2Jevil.com"))])
    main(["replay", path, "-v"])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "evil.com" in out


def test_bad_file_gives_clean_error(tmp_path, capsys):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"this is not a capture file")
    assert main(["replay", str(bad)]) == 1
    assert main(["replay", str(tmp_path / "missing.pcap")]) == 1
    assert "error:" in capsys.readouterr().err
