"""Read config.toml. Any mistake in it stops the program: a typo must not switch protection off."""

import re
import tomllib
from ipaddress import IPv4Address


def gateway(path) -> tuple[str | None, str | None]:
    """Return the gateway's (IP, MAC). Either can be None if it is not set."""
    with open(path, "rb") as file:
        try:
            settings = tomllib.load(file)
        except ValueError as error:
            raise ValueError(f"config {path}: {error}") from None
    section = settings.get("gateway", {})
    if settings.keys() - {"gateway"} or not isinstance(section, dict) or section.keys() - {"ip", "mac"}:
        raise ValueError(f"config {path}: only [gateway] with ip and mac is allowed")
    if not section:
        return None, None

    ip, mac = section.get("ip"), section.get("mac")
    try:
        IPv4Address(ip if isinstance(ip, str) else "")
    except ValueError:
        raise ValueError(f"config {path}: gateway ip must be like \"192.0.2.1\"") from None
    if mac is None:
        return ip, None
    mac = str(mac).lower().replace("-", ":")  # Windows prints AA-BB-..., Scapy gives aa:bb:...
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError(f"config {path}: gateway mac must be like \"02:00:00:00:00:01\"")
    return ip, mac
