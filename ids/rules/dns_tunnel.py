"""DNS tunnelling: one device hides data in many strange names under one domain."""

import re
from collections import Counter, OrderedDict
from math import log2

from ids.alerts import Alert

WINDOW = 60  # seconds
FEWEST = 10  # different names before judging: one strange cloud name is normal
MANY = 30  # different names, and the most we remember per domain
LONG = 30  # characters in the hidden part, on average
RANDOM = 3.6  # entropy of the hidden part, on average
MAX_TRACKED = 2000  # (device, domain) pairs; fake ones must not fill memory

# In "shop.co.in" the domain has three parts, because "co.in" is shared by everyone.
SHARED = {"co", "com", "net", "org", "ac", "gov", "edu", "gen", "firm", "ind", "nic", "res", "go", "ne", "or"}

# IPv6 reverse lookups (address -> name) are long, but normal: "1.0.0. ... .2.ip6.arpa". IPv4 ones are too short to alert.
REVERSE = re.compile(r"([0-9a-f]\.){1,32}ip6\.arpa")


class DnsTunnel:
    def __init__(self, safe_domains=()):
        self.safe = tuple("." + domain for domain in safe_domains)  # the dot stops notgood.com passing as good.com
        self.names = OrderedDict()  # (src, domain) -> {hidden part: (last time asked, entropy)}

    def check(self, event) -> list[Alert]:
        if event.dst_port != 53:
            return []
        alerts = []
        for name in event.dns_queries:
            if f".{name.lower()}".endswith(self.safe) or REVERSE.fullmatch(name.lower()):
                continue
            hidden, domain = split_name(name)
            if hidden:
                names = self._remember((event.src, domain), hidden, event.time)
                evidence = judge(names)
                if not evidence:  # short decoys pull the averages down, so judge the long names alone too
                    names = {part: value for part, value in names.items() if len(part) >= LONG}
                    evidence = judge(names)
                if evidence:
                    del self.names[event.src, domain]
                    alerts.append(Alert(
                        event.time, "HIGH", "DNS_TUNNEL", event.src,
                        ascii(domain)[1:-1][:80],  # escaped: an attacker chooses this name
                        f"{len(names)} different names under one domain within {WINDOW} s", evidence,
                    ))
        return alerts

    def _remember(self, key, hidden, now) -> dict[str, float]:
        """Note the name. Return the recent names of this device and domain, with their entropy."""
        names = self.names.setdefault(key, {})
        self.names.move_to_end(key)
        if len(self.names) > MAX_TRACKED:
            self.names.popitem(last=False)  # the pair that has been quiet longest
        names[hidden] = (now, entropy(hidden))
        if len(names) > MANY:
            del names[next(iter(names))]  # the one we met first
        return {name: value for name, (asked, value) in names.items() if asked > now - WINDOW}


def split_name(name) -> tuple[str, str]:
    """"a.b.evil.com" -> ("ab", "evil.com"). Lower case, because some resolvers mix capitals."""
    parts = name.lower().split(".")
    shared = len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SHARED
    size = 3 if shared else 2
    return "".join(parts[:-size]), ".".join(parts[-size:])


def entropy(text) -> float:
    """How evenly mixed the characters are: 0 for "aaaa", 2 for "abcd", about 4.5 for long random text."""
    return -sum(n / len(text) * log2(n / len(text)) for n in Counter(text).values())


def judge(names) -> str | None:
    """Return the evidence if at least two of the three signs are there."""
    if len(names) < FEWEST:
        return None
    length = sum(map(len, names)) / len(names)
    mixed = sum(names.values()) / len(names)
    signs = [sign for sign, found in (
        ("many", len(names) >= MANY), ("long", length >= LONG), ("random", mixed >= RANDOM),
    ) if found]
    if len(signs) < 2:
        return None
    return f"{', '.join(signs[:-1])} and {signs[-1]} names, average length {length:.0f}, entropy {mixed:.1f}"
