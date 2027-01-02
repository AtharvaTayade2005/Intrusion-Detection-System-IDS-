"""Turn a raw packet into an Event: the only thing detectors are allowed to read."""

from dataclasses import dataclass
from datetime import datetime

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, IPv6, NoPayload, Padding

IP_TCP, IP_UDP = 6, 17


class Malformed(Exception):
    """The packet claims to be a type that it could not be read as."""


@dataclass(frozen=True)
class Event:
    time: float
    protocol: str
    src: str
    dst: str
    size: int
    src_mac: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    flags: str = ""
    dns_queries: tuple[str, ...] = ()
    arp_reply: bool = False
    seq: int = 0  # TCP sequence number: where this data belongs in the stream
    payload: bytes = b""

    def __str__(self):
        when = datetime.fromtimestamp(self.time).strftime("%H:%M:%S.%f")[:-3]
        src = self.src if self.src_port is None else f"{self.src}:{self.src_port}"
        dst = self.dst if self.dst_port is None else f"{self.dst}:{self.dst_port}"
        parts = [when, f"{self.protocol:<5}", f"{src} -> {dst}", f"size={self.size}"]
        if self.flags:
            parts.append(f"flags={self.flags}")
        if self.protocol == "ARP":
            parts.append(f"{'reply' if self.arp_reply else 'request'} mac={self.src_mac}")
        if self.dns_queries:
            # ascii() escapes control codes: an attacker chooses these names.
            parts.append(f"dns={ascii(self.dns_queries)}")
        if self.payload:
            parts.append(f"payload={len(self.payload)}B")
        return " ".join(parts)


def parse(packet) -> Event | None:
    """Return an Event, or None for traffic we don't inspect. Raise Malformed if broken."""
    ether = packet.getlayer(Ether)
    base = {"time": float(packet.time), "size": packet.wirelen or len(packet)}

    if arp := packet.getlayer(ARP):
        return Event(
            **base, protocol="ARP", src=arp.psrc, dst=arp.pdst,
            src_mac=arp.hwsrc, arp_reply=arp.op == 2,
        )

    ip = packet.getlayer(IP) or packet.getlayer(IPv6)
    if ip is None:
        # Scapy leaves unreadable layers as raw bytes instead of raising.
        if ether and ether.type in (0x0800, 0x0806, 0x86DD):
            raise Malformed("unreadable IP or ARP header")
        return None

    base |= {"src": ip.src, "dst": ip.dst, "src_mac": ether.src if ether else ""}
    number = ip.proto if ip.version == 4 else ip.nh

    if tcp := packet.getlayer(TCP):
        has_data = not isinstance(tcp.payload, (NoPayload, Padding))
        return Event(
            **base, protocol="TCP", src_port=tcp.sport, dst_port=tcp.dport,
            flags=str(tcp.flags), seq=tcp.seq,
            dns_queries=_tcp_dns_queries(tcp.payload.original) if has_data and tcp.dport == 53 else (),
            payload=tcp.payload.original if has_data else b"",
        )
    if udp := packet.getlayer(UDP):
        if udp.dport == 53 and not isinstance(udp.payload, (DNS, NoPayload, Padding)):
            raise Malformed("unreadable DNS question")
        return Event(
            **base, protocol="UDP", src_port=udp.sport, dst_port=udp.dport,
            dns_queries=_dns_queries(packet.getlayer(DNS)),
        )

    # Later fragments of a split IPv4 packet have no TCP/UDP header; that is normal.
    later_fragment = ip.version == 4 and ip.frag > 0
    if number in (IP_TCP, IP_UDP) and not later_fragment:
        raise Malformed("unreadable TCP or UDP header")
    return Event(**base, protocol="ICMP" if packet.haslayer(ICMP) else f"IP-{number}")


def _tcp_dns_queries(data) -> tuple[str, ...]:
    """Over TCP, one packet can hold several DNS messages. Each starts with its length in 2 bytes."""
    queries = ()
    while len(data) > 2:
        end = 2 + int.from_bytes(data[:2], "big")
        try:
            queries += _dns_queries(DNS(data[2:end]))
        except Exception:  # Scapy raises many kinds of error: a broken message must not hide the next one
            pass
        data = data[end:]
    return queries


def _dns_queries(dns) -> tuple[str, ...]:
    if dns is None or dns.qr != 0:  # qr 0 = question, 1 = answer
        return ()
    return tuple(q.qname.decode("ascii", "backslashreplace").rstrip(".") for q in dns.qd
                 if isinstance(q, DNSQR))  # a broken question must not hide the good ones
