"""Port scan: one source opens many ports on a host, or one port on many hosts."""

from collections import OrderedDict

from ids.alerts import Alert

LIMIT = 20  # different ports (or hosts)
WINDOW = 10  # seconds
MAX_TRACKED = 10_000  # fake source addresses must not fill memory


class PortScan:
    def __init__(self):
        self.ports = OrderedDict()  # (src, dst)  -> {port: last time tried}
        self.hosts = OrderedDict()  # (src, port) -> {dst: last time tried}

    def check(self, event) -> list[Alert]:
        # SYN without ACK = a new connection attempt, not a reply.
        if event.protocol != "TCP" or "S" not in event.flags or "A" in event.flags:
            return []
        src, dst, port, now = event.src, event.dst, event.dst_port, event.time
        alerts = []
        if ports := limit_reached(self.ports, (src, dst), port, now):
            alerts.append(Alert(
                now, "HIGH", "PORT_SCAN", src, dst,
                f"{len(ports)} different ports tried within {WINDOW} s",
                f"SYN only, ports {', '.join(map(str, ports))}",
            ))
        if hosts := limit_reached(self.hosts, (src, port), dst, now):
            alerts.append(Alert(
                now, "HIGH", "HOST_SWEEP", src, f"*:{port}",
                f"port {port} tried on {len(hosts)} different hosts within {WINDOW} s",
                f"SYN only, hosts {', '.join(hosts[:5])}...",
            ))
        return alerts


def limit_reached(table, key, value, now, limit=LIMIT, window=WINDOW) -> list:
    """Note the value. Return all recent values once there are `limit`, then start again."""
    seen = table.setdefault(key, {})
    table.move_to_end(key)
    seen[value] = now
    if len(table) > MAX_TRACKED:
        table.popitem(last=False)  # the source that has been quiet longest
    if len(seen) < limit:
        return []
    for old in [v for v, tried in seen.items() if tried <= now - window]:
        del seen[old]
    if len(seen) < limit:
        return []
    del table[key]
    return list(seen)
