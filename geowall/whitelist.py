"""Whitelists: addresses that are never blocked, fetched from a URL.

Uptime monitors, cron services and the like publish the addresses they
connect from, each in its own JSON shape. A small INI file per list, in
/etc/geowall/whitelists/<name>.conf, says where the list is and how to pick
the addresses out of it:

    [whitelist]
    url = https://ohdear.app/used-ips.json
    select = [].ipv4, [].ipv6
    ports = 80, 443

The addresses go into GeoWall's trusted sets, or with `ports` into its port
sets, which are matched before the country rules in both modes, on the host
and the Docker chain.
"""

from __future__ import annotations

import configparser
import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .config import WHITELIST_NAME_RE as NAME_RE
from .config import EveryAddressError, check_owner, parse_network, read_config_text, write_atomic
from .ipdeny import cache_dir, http_get_bytes, safe_text

SECTION = "whitelist"
KEYS = ("url", "format", "select", "ipv6_prefix", "max_ipv4", "max_ipv6", "ports")
FORMATS = ("json", "text")

# One step of a select path: a key (the first, or after a dot), [] for every
# element, or [key=value] for the elements whose key has that value.
# (Every part is followed by something it can't contain: no backtracking blow-up.)
_STEP_RE = re.compile(r"\.?([^.\[\]\s]+)|(\[\])|\[\s*([^\[\]=\s]+)\s*=([^\[\]]*)\]")
Step = Union[str, Tuple[str, str]]  # a key, "[]", or (key, value)

# `ports`: a number (TCP and UDP, as in ufw), a number with /tcp or /udp, or ping.
_PORT_RE = re.compile(r"([0-9]{1,5})(?:/(tcp|udp))?")
MAX_PORTS = 15

# A list that is bigger than this is broken or tampered with, and is refused
# (the cached copy stays in use). Real lists are a few dozen entries; GitHub's
# webhook list, one of the larger ones, is 10,288 IPv4 addresses, a /29 and a /32.
MAX_ENTRIES = 10000
DEFAULT_MAX_IPV4 = 1 << 16      # a /16's worth, per list; `max_ipv4` raises it
DEFAULT_MAX_IPV6 = 1 << 80      # a /48's worth, per list; `max_ipv6` raises it
LIMIT_IPV4 = 1 << 24            # max_ipv4 can't be raised beyond a /8's worth,
LIMIT_IPV6 = 1 << 104           # nor max_ipv6 beyond a /24's
_SIZE_RE = re.compile(r"/([0-9]{1,3})|([0-9]+)")
# IPv6 prefixes that stand for IPv4 addresses (mapped, compatible, NAT64,
# 6to4, Teredo): on a list they would count as IPv6 but let IPv4 in.
IPV4_IN_IPV6 = [ipaddress.ip_network(n) for n in (
    "::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")]
MAX_FILE = 8 << 20              # bytes; AWS's ip-ranges.json, the largest, is about 3 MB


class ListError(Exception):
    """A downloaded list that can't be used."""


def enabled(lists: Sequence["Whitelist"], disabled: Sequence[str]) -> List["Whitelist"]:
    return [w for w in lists if w.name not in disabled]


def whitelist_dir(config_path: str) -> str:
    """The whitelists directory belongs next to the config file."""
    return os.path.join(os.path.dirname(os.path.abspath(config_path)), "whitelists")


def _parse_path(path: str) -> List[Step]:
    """'prefixes[service=EC2].ip_prefix' -> ['prefixes', ('service', 'EC2'), 'ip_prefix']."""
    steps: List[Step] = []
    pos = 0
    while pos < len(path):
        m = _STEP_RE.match(path, pos)
        if not m:
            raise ValueError("invalid select path %r" % path)
        key, every, fkey, fvalue = m.groups()
        steps.append(key if key is not None else every if every else (fkey, fvalue.strip()))
        pos = m.end()
    if not steps:
        raise ValueError("invalid select path %r" % path)
    return steps


def parse_size(key: str, text: str, bits: int) -> int:
    """max_ipv4 / max_ipv6: '65536', '65_536', or '/16' for a /16's worth."""
    m = _SIZE_RE.fullmatch(text.strip().replace("_", ""))
    if not m or (m.group(1) is not None and int(m.group(1)) > bits):
        raise ValueError("%s: %r is not a number of addresses or a prefix like /%d"
                         % (key, text.strip(), bits // 2))
    return 1 << (bits - int(m.group(1))) if m.group(1) is not None else int(m.group(2))


def size_text(n: int, bits: int) -> str:
    """65536 -> 'a /16's worth' (IPv4); other numbers as they are."""
    if n & (n - 1) == 0 and n.bit_length() - 1 <= bits:
        return "a /%d's worth" % (bits - (n.bit_length() - 1))
    return "{:,} addresses".format(n)


def parse_ports(text: str) -> List[str]:
    """'80, 443/TCP  ping' -> ['80', '443/tcp', 'ping'] (checked by validate)."""
    out: List[str] = []
    for token in re.split(r"[,\s]+", text.strip().lower()):
        if token and token not in out:
            out.append(token)
    return out


@dataclass
class Whitelist:
    name: str
    url: str
    format: str = "json"
    select: List[str] = field(default_factory=list)
    ipv6_prefix: int = 128
    max_ipv4: int = DEFAULT_MAX_IPV4
    max_ipv6: int = DEFAULT_MAX_IPV6
    ports: List[str] = field(default_factory=list)  # none: every port

    def validate(self) -> "Whitelist":
        if not NAME_RE.fullmatch(self.name):
            raise ValueError("invalid name %r: use a-z, 0-9, '-' and '_'" % self.name)
        if urllib.parse.urlsplit(self.url).scheme not in ("https", "file"):
            raise ValueError("url must start with https:// (or file:// for a local file), "
                             "so the list can't be changed on its way here: %r" % self.url)
        if self.format not in FORMATS:
            raise ValueError("format must be one of %s" % ", ".join(FORMATS))
        if self.format == "json" and not self.select:
            raise ValueError("select is required for JSON lists, e.g. select = ipv4, ipv6")
        for p in self.select:
            _parse_path(p)
        if not 1 <= self.ipv6_prefix <= 128:
            raise ValueError("ipv6_prefix must be between 1 and 128")
        if not 1 <= self.max_ipv4 <= LIMIT_IPV4:
            raise ValueError("max_ipv4 must be between 1 and 16777216 (/8)")
        if not 1 <= self.max_ipv6 <= LIMIT_IPV6:
            raise ValueError("max_ipv6 must be at most /24")
        if len(self.ports) > MAX_PORTS:
            raise ValueError("ports: at most %d" % MAX_PORTS)
        for p in self.ports:
            m = _PORT_RE.fullmatch(p)
            if p != "ping" and not (m and 1 <= int(m.group(1)) <= 65535):
                raise ValueError("invalid port %r in ports: use a number (443), a number and "
                                 "protocol (53/udp), or ping" % p)
        return self

    def ports_label(self) -> str:
        return ", ".join(self.ports) if self.ports else "all ports"

    def port_specs(self, family: int) -> List[str]:
        """The port part of the entries in a hash:net,port set, e.g. 'tcp:443'."""
        out: List[str] = []
        for p in self.ports:
            if p == "ping":
                specs = ["icmp:8/0" if family == 4 else "icmpv6:128/0"]  # echo request
            else:
                num, _, proto = p.partition("/")
                specs = ["%s:%d" % (pr, int(num)) for pr in ([proto] if proto else ["tcp", "udp"])]
            out.extend(sp for sp in specs if sp not in out)
        return out

    def port_entries(self, nets: Sequence[str]) -> Dict[int, List[str]]:
        """{family: ['net,tcp:443', ...]} for the port sets."""
        out: Dict[int, List[str]] = {4: [], 6: []}
        for n in nets:
            f = 6 if ":" in n else 4
            out[f].extend("%s,%s" % (n, sp) for sp in self.port_specs(f))
        return out

    def fingerprint(self) -> str:
        """Identifies the definition, so a cached copy from another one isn't
        used. Ports don't change what is downloaded, so they aren't in it."""
        return "%s | %s | %s | %d | %d" % (self.url, self.format, ", ".join(self.select),
                                           self.ipv6_prefix, self.max_ipv4)


# --------------------------------------------------------------------------
# definitions
# --------------------------------------------------------------------------

def load_file(path: str) -> Whitelist:
    name = os.path.basename(path)[:-len(".conf")]
    cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";", "#"))
    try:
        cp.read_string(read_config_text(path), source=path)
        if not cp.has_section(SECTION):
            raise ValueError("no [%s] section" % SECTION)
        sec = cp[SECTION]
        unknown = [k for k in sec if k not in KEYS]
        if unknown:
            raise ValueError("unknown option %s (known: %s)"
                             % (", ".join(repr(k) for k in unknown), ", ".join(KEYS)))
        if not sec.get("url", "").strip():
            raise ValueError("url is missing")
        try:
            prefix = int(sec.get("ipv6_prefix", "128"))
        except ValueError:
            raise ValueError("ipv6_prefix must be a number")
        max_ipv4 = parse_size("max_ipv4", sec.get("max_ipv4", str(DEFAULT_MAX_IPV4)), 32)
        max_ipv6 = parse_size("max_ipv6", sec.get("max_ipv6", str(DEFAULT_MAX_IPV6)), 128)
        return Whitelist(
            name=name,
            url=sec["url"].strip(),
            format=sec.get("format", "json").strip().lower(),
            select=[p.strip() for p in sec.get("select", "").split(",") if p.strip()],
            ipv6_prefix=prefix,
            max_ipv4=max_ipv4,
            max_ipv6=max_ipv6,
            ports=parse_ports(sec.get("ports", "")),
        ).validate()
    except (OSError, UnicodeDecodeError, configparser.Error, ValueError) as e:
        raise ValueError("%s: %s" % (path, " ".join(str(e).split())))


def load_dir(path: str) -> List[Whitelist]:
    """Every <name>.conf in the directory, sorted by name; none if it's missing."""
    try:
        names = sorted((n for n in os.listdir(path) if n.endswith(".conf")),
                       key=lambda n: n[:-len(".conf")])  # pingdom before pingdom-ipv6
        check_owner(path)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        raise ValueError("%s: %s" % (path, e))
    return [load_file(os.path.join(path, n)) for n in names]


def dumps(lists: Sequence[Whitelist]) -> str:
    return json.dumps([asdict(w) for w in lists], indent=1, sort_keys=True) + "\n"


def loads(text: str) -> List[Whitelist]:
    try:
        return [Whitelist(**d).validate() for d in json.loads(text)]
    except (TypeError, ValueError, AttributeError) as e:
        raise ValueError("damaged whitelist snapshot: %s" % e)


# --------------------------------------------------------------------------
# parsing a downloaded list
# --------------------------------------------------------------------------

def _matches(value: Any, want: str) -> bool:
    """[key=want]: a string equal to want, a number or true/false written as
    want, or a list that contains one."""
    if isinstance(value, list):
        return any(_matches(v, want) for v in value)
    if isinstance(value, (bool, int, float)):
        return json.dumps(value) == want
    return value == want


def select(doc: Any, paths: Sequence[str]) -> List[Any]:
    """Values picked out of a JSON document. A path is keys separated by
    dots; '[]' stands for every element of a list (or value of an object),
    '[key=value]' for those of them that are objects whose key has that
    value; a selected list is taken element by element."""
    out: List[Any] = []
    for path in paths:
        values = [doc]
        for step in _parse_path(path):
            nxt: List[Any] = []
            for v in values:
                if isinstance(step, tuple) or step == "[]":
                    items = v if isinstance(v, list) else \
                        list(v.values()) if isinstance(v, dict) else []
                    if isinstance(step, tuple):
                        items = [x for x in items
                                 if isinstance(x, dict) and _matches(x.get(step[0]), step[1])]
                    nxt.extend(items)
                elif isinstance(v, dict) and step in v:
                    nxt.append(v[step])
            values = nxt
        for v in values:
            out.extend(v if isinstance(v, list) else [v])
    return out


def parse_entries(values: Sequence[Any], ipv6_prefix: int = 128, max_ipv4: int = DEFAULT_MAX_IPV4,
                  max_ipv6: int = DEFAULT_MAX_IPV6) -> Tuple[List[str], int]:
    """(normalised networks, number of entries skipped as not addresses).
    ListError if the result can't be trusted: empty, /0 or too large."""
    if len(values) > MAX_ENTRIES:
        raise ListError("it has %d entries; more than %d is refused" % (len(values), MAX_ENTRIES))
    nets: List[str] = []
    seen = set()
    skipped = 0
    size = {4: 0, 6: 0}
    for v in values:
        if v is None or (isinstance(v, str) and not v.strip()):
            continue  # an empty field, e.g. a location without IPv6
        if not isinstance(v, str):
            skipped += 1
            continue
        text = v.strip()
        try:
            net = parse_network(text)
        except EveryAddressError:
            raise ListError("%s would whitelist every address" % safe_text(text, 60))
        except ValueError:
            skipped += 1
            continue
        if net.version == 6 and "/" not in text and ipv6_prefix < 128:
            net = net.supernet(new_prefix=ipv6_prefix)
        if net.version == 6 and any(net.overlaps(n) for n in IPV4_IN_IPV6):
            skipped += 1
            continue
        key = str(net)
        if key not in seen:
            seen.add(key)
            nets.append(key)
            size[net.version] += net.num_addresses
    if size[4] > max_ipv4:
        raise ListError("it covers {:,} IPv4 addresses; the limit for this list is {:,} "
                        "(max_ipv4)".format(size[4], max_ipv4))
    if size[6] > max_ipv6:
        raise ListError("it covers about %s of IPv6 addresses; the limit for this list is %s "
                        "(max_ipv6)" % (size_text(1 << (size[6].bit_length() - 1), 128),
                                        size_text(max_ipv6, 128)))
    if not nets:
        raise ListError("no addresses found%s" % (" (%d entries were not addresses)" % skipped
                                                  if skipped else ""))
    return nets, skipped


def extract(wl: Whitelist, data: bytes) -> Tuple[List[str], int]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ListError("not UTF-8 text")
    if wl.format == "text":
        values: List[Any] = [ln.split("#", 1)[0].strip() for ln in text.splitlines()]
        values = [v for v in values if v]
    else:
        try:
            doc = json.loads(text, parse_int=str)  # no slow huge-number parsing
        except ValueError as e:
            raise ListError("not valid JSON (%s)" % e)
        values = select(doc, wl.select)
        if not values:
            raise ListError("select %r matched nothing" % ", ".join(wl.select))
    return parse_entries(values, wl.ipv6_prefix, wl.max_ipv4, wl.max_ipv6)


# --------------------------------------------------------------------------
# download and cache
# --------------------------------------------------------------------------

def download(url: str) -> bytes:
    u = urllib.parse.urlsplit(url)
    if u.scheme == "file":
        with open(urllib.request.url2pathname(u.path), "rb") as fh:
            data = fh.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise ListError("the file is larger than %d MB" % (MAX_FILE >> 20))
        return data
    return http_get_bytes(url, limit=MAX_FILE)


@dataclass
class Result:
    nets: Optional[List[str]]  # None: nothing usable
    source: str                # "download" or "cache"
    warning: Optional[str] = None


class WhitelistStore:
    """Downloaded lists, one cache file per definition:
    <state>/whitelists/<name>-<hash of the definition>.txt, with the full
    fingerprint on the first line. Previewing an edited definition so never
    replaces the copy the applied one falls back on (at boot, offline)."""

    def __init__(self, state_dir: Optional[str] = None, fetch=download, now=time.time):
        self.state_dir = os.path.join(state_dir or cache_dir(), "whitelists")
        self._fetch = fetch
        self._now = now

    def path(self, wl: Whitelist) -> str:
        digest = hashlib.sha256(wl.fingerprint().encode("utf-8")).hexdigest()[:12]
        return os.path.join(self.state_dir, "%s-%s.txt" % (wl.name, digest))

    def cached(self, wl: Whitelist) -> Optional[List[str]]:
        try:
            with open(self.path(wl), encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except (OSError, ValueError):
            return None
        if not lines or lines[0] != "# " + wl.fingerprint():
            return None  # a hash collision, or not written by GeoWall
        try:
            nets = [str(parse_network(ln)) for ln in lines[1:] if ln]
            parse_entries(nets, 128, wl.max_ipv4, wl.max_ipv6)  # the limits may be lower now
        except (ValueError, ListError):
            return None
        return nets

    def prune(self, keep: Sequence[Whitelist]) -> None:
        """Delete cached copies of definitions that are no longer applied."""
        wanted = {os.path.basename(self.path(wl)) for wl in keep}
        try:
            names = os.listdir(self.state_dir)
        except OSError:
            return
        for n in names:
            if n.endswith(".txt") and n not in wanted:
                try:
                    os.unlink(os.path.join(self.state_dir, n))
                except OSError:
                    pass

    def _fresh(self, wl: Whitelist, max_age: Optional[float]) -> bool:
        if max_age is None:
            return False
        try:
            return self._now() - os.path.getmtime(self.path(wl)) < max_age
        except OSError:
            return False

    def fetch(self, wl: Whitelist, offline: bool = False,
              max_age: Optional[float] = None) -> Result:
        """Download the list (unless the cache is younger than max_age);
        fall back to the cached copy if the download fails or looks wrong."""
        old = self.cached(wl)
        if offline:
            return Result(old, "cache", None if old is not None else "no cached copy")
        if old is not None and self._fresh(wl, max_age):
            return Result(old, "cache")
        try:
            nets, skipped = extract(wl, self._fetch(wl.url))
        except Exception as e:  # noqa: BLE001 - network, HTTP and parse errors alike
            reason = ("refused: %s" if isinstance(e, ListError) else "download failed: %s") \
                % safe_text(e)
            if old is not None:
                return Result(old, "cache", reason + "; using the cached copy")
            return Result(None, "cache", reason)
        try:
            write_atomic(self.path(wl), "# %s\n%s\n" % (wl.fingerprint(), "\n".join(nets)))
        except (OSError, ValueError):
            pass  # the cache is best effort (e.g. a read-only one)
        return Result(nets, "download",
                      "%d entries skipped (not addresses)" % skipped if skipped else None)
