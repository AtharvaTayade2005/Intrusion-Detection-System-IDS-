"""Read config.toml. Any mistake in it stops the program: a typo must not switch protection off."""

import re
import tomllib
from ipaddress import IPv4Address

from ids.rules.dns_tunnel import split_name

ALLOWED = {"gateway": {"ip", "mac"}, "dns": {"safe_domains"}}
DOMAIN = re.compile(r"([a-z0-9_-]{1,63}\.)+(?!\d+$)[a-z0-9-]{2,63}")  # the last part is never only digits: that is an IP address


def load(path) -> dict:
    with open(path, "rb") as file:
        try:
            settings = tomllib.load(file)
        except ValueError as error:
            raise ValueError(f"config {path}: {error}") from None
    for name, section in settings.items():
        if name not in ALLOWED or not isinstance(section, dict) or section.keys() - ALLOWED[name]:
            raise ValueError(f"config {path}: only [gateway] with ip and mac, and [dns] with safe_domains, are allowed")
    return settings


def safe_domains(path) -> tuple[str, ...]:
    """Domains that the DNS tunnelling rule does not check."""
    domains = load(path).get("dns", {}).get("safe_domains", [])
    if not isinstance(domains, list) or not all(isinstance(domain, str) for domain in domains):
        raise ValueError(f"config {path}: safe_domains must be a list of names like [\"example.com\"]")
    domains = tuple(domain.lower() for domain in domains)
    for domain in domains:
        # "com" or "co.in" would trust everyone: nothing is left in front of it as the hidden part.
        if not DOMAIN.fullmatch(domain) or not split_name("x." + domain)[0]:
            raise ValueError(f"config {path}: {ascii(domain)} is not a domain like \"example.com\"")
    return domains


def gateway(path) -> tuple[str | None, str | None]:
    """Return the gateway's (IP, MAC). Either can be None if it is not set."""
    section = load(path).get("gateway", {})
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
