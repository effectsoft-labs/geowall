"""`geowall check`: explain what GeoWall does with an address, and why."""

from __future__ import annotations

import ipaddress
import os
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .config import Config
from .countries import EXCLUDED, lookup
from .firewall import LOCAL_NETS
from .ipdeny import STATE_DIR
from .sources import open_store

Address = ipaddress._BaseAddress  # IPv4Address | IPv6Address
Finder = Callable[[Address, Sequence[str]], List[str]]  # codes whose list contains ip


def parse_ip(text: str) -> Address:
    ip = ipaddress.ip_address(text.strip())
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def zone_contains(path: str, ip: Address) -> bool:
    """True if a cached zone file (one network per line) contains ip."""
    bits = ip.max_prefixlen
    target = int(ip)
    try:
        with open(path, encoding="ascii") as fh:
            for line in fh:
                net, _, plen = line.strip().partition("/")
                if not net:
                    continue
                shift = bits - int(plen or bits)
                if int(ipaddress.ip_address(net)) >> shift == target >> shift:
                    return True
    except (OSError, ValueError):
        pass
    return False


def names(codes: Sequence[str]) -> str:
    return ", ".join("%s %s" % (c.upper(), lookup(c)[0]) for c in codes)


def _match(ip: Address, nets: Sequence[str]) -> Optional[str]:
    for n in nets:
        net = ipaddress.ip_network(n, strict=False)
        if net.version == ip.version and ip in net:
            return str(net)
    return None


def explain(ip: Address, cfg: Config, find: Finder, other_codes: Sequence[str] = (),
            source_name: str = "ipdeny",
            whitelisted: Sequence[Tuple[str, Sequence[str]]] = ()) -> Tuple[bool, str, List[str]]:
    """-> (blocked, reason, selected lists containing ip).

    Follows the rule order in the GeoWall chain. other_codes are unselected
    countries to search, to say where the data source lists it instead.
    whitelisted: (name, networks) per whitelist that isn't limited to some
    ports; they share the trusted set (see port_exceptions for the others).
    """
    local = _match(ip, LOCAL_NETS[ip.version])
    if local:
        return False, "local network (%s), never filtered" % local, []
    if ip.version == 6 and not cfg.ipv6:
        return False, "IPv6 is not filtered (ipv6 = no)", []
    trusted = _match(ip, cfg.trusted)
    if trusted:
        return False, "trusted (%s)" % trusted, []
    for name, nets in whitelisted:
        hit = _match(ip, nets)
        if hit:
            return False, "whitelisted by %s (%s)" % (name, hit), []
    selected = [c for c in cfg.countries if c not in EXCLUDED]
    hits = find(ip, selected)
    if hits:
        return cfg.mode == "block", "listed as %s" % names(hits), hits
    reason = "not in any selected country's list"
    elsewhere = find(ip, [c for c in other_codes if c not in selected and c not in EXCLUDED])
    if elsewhere:
        reason += "; %s lists it as %s" % (source_name, names(elsewhere))
    return cfg.mode == "allow", reason, []


def port_exceptions(ip: Address, lists: Sequence[Tuple[str, Sequence[str], Sequence[str]]]
                    ) -> List[str]:
    """For whitelists limited to some ports, (name, networks, ports): where
    an address gets through anyway. Matched before the country rules."""
    out = []
    for name, nets, ports in lists:
        hit = _match(ip, nets)
        if hit:
            out.append("except on %s: whitelisted by %s (%s)" % (", ".join(ports), name, hit))
    return out


class ZoneFiles:
    """Read cached zones from the system cache and the caller's own cache
    (they differ for non-root users), downloading into the latter."""

    def __init__(self, source: str) -> None:
        self.own = open_store(source)
        self.stores = [self.own]
        system = open_store(source, STATE_DIR)
        if system.state_dir != self.own.state_dir and \
                os.path.isdir(os.path.dirname(system.zone_path("xx", 4))):
            self.stores.insert(0, system)

    def path(self, code: str, family: int) -> Optional[str]:
        for s in self.stores:
            p = s.zone_path(code, family)
            if os.path.exists(p):
                return p
        return None

    def cached_codes(self, family: int) -> List[str]:
        codes = set()
        for s in self.stores:
            d = os.path.dirname(s.zone_path("xx", family))
            try:
                codes.update(n[:-5] for n in os.listdir(d) if n.endswith(".zone") and len(n) == 7)
            except OSError:
                pass
        return sorted(codes)

    def find(self, ip: Address, codes: Sequence[str]) -> List[str]:
        out = []
        for c in codes:
            p = self.path(c, ip.version)
            if p and zone_contains(p, ip):
                out.append(c)
        return out

    def missing(self, codes: Sequence[str], family: int) -> List[str]:
        return [c for c in codes if self.path(c, family) is None]


def by_family(ips: Sequence[Address]) -> Dict[int, List[Address]]:
    out: Dict[int, List[Address]] = {}
    for ip in ips:
        out.setdefault(ip.version, []).append(ip)
    return out
