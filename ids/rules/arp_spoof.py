"""ARP spoofing: a device claims an IP address that belongs to another device."""

from collections import OrderedDict

from ids.alerts import Alert
from ids.rules.portscan import MAX_TRACKED, limit_reached

OWNER_QUIET = 600  # seconds without a word before an address may pass to a new device
LIMIT = 3  # addresses claimed by one MAC
WINDOW = 60  # seconds


class ArpSpoof:
    def __init__(self, gateway_ip=None, gateway_mac=None):
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac
        self.owners = OrderedDict()  # IP -> (MAC, last time it claimed the IP)
        self.claims = OrderedDict()  # MAC -> {IP: last time claimed}

    def check(self, event) -> list[Alert]:
        # Requests count too: devices also learn addresses from them. 0.0.0.0 claims nothing.
        if event.protocol != "ARP" or event.src == "0.0.0.0":
            return []
        ip, mac, now = event.src, event.src_mac, event.time
        kind = "reply" if event.arp_reply else "request"
        alerts = []

        owner = self._owner(ip, mac, now)
        if mac != owner:
            alerts.append(Alert(
                now, self._severity([ip], mac), "ARP_SPOOF", mac, ip,
                f"{ip} belongs to {owner}, but {mac} now claims it",
                f"ARP {kind} sent to {event.dst}",
            ))
        if ips := limit_reached(self.claims, mac, ip, now, LIMIT, WINDOW):
            alerts.append(Alert(
                now, self._severity(ips, mac), "ARP_MANY_IPS", mac, "*",
                f"one device claimed {len(ips)} addresses within {WINDOW} s",
                f"ARP {kind}, addresses {', '.join(ips)}",
            ))
        return alerts

    def _owner(self, ip, mac, now) -> str:
        """Return who owned the IP before this claim, and note the claim."""
        if ip == self.gateway_ip and self.gateway_mac:
            return self.gateway_mac  # set by the user, so no packet can change it
        owner, seen = self.owners.get(ip, (mac, now))
        # The first owner keeps the IP while it is active, so it is not blamed for answering.
        self.owners[ip] = (mac, now) if mac == owner or now - seen > OWNER_QUIET else (owner, seen)
        self.owners.move_to_end(ip)
        if len(self.owners) > MAX_TRACKED:
            self.owners.popitem(last=False)
        return owner

    def _severity(self, ips, mac) -> str:
        return "CRITICAL" if self.gateway_ip in ips and mac != self.gateway_mac else "HIGH"
