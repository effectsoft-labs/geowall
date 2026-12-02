"""Load and save /etc/geowall/geowall.conf (INI format)."""

from __future__ import annotations

import configparser
import ipaddress
import os
import re
import stat
import tempfile
import textwrap
from dataclasses import dataclass, field
from typing import List, Optional, Union

DEFAULT_PATH = "/etc/geowall/geowall.conf"
SECTION = "geowall"

MODES = ("block", "allow")
BACKENDS = ("auto", "ufw", "iptables")
ACTIONS = ("DROP", "REJECT")
DOCKER_OPTS = ("auto", "yes", "no")
SOURCES = ("dbip", "ipdeny")
KEYS = ("mode", "source", "backend", "ipv6", "action", "log", "docker", "trusted", "countries",
        "disabled_whitelists")

_CODE_RE = re.compile(r"^[a-z]{2}$")
WHITELIST_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")  # also the cache file name

# Only hex digits, dots, colons and one prefix length. ipaddress alone is not
# enough: since Python 3.9 it accepts IPv6 zone ids ("fe80::1%eth0"), and
# keeps whatever follows the % - spaces and newlines included - in str().
_NETWORK_RE = re.compile(r"[0-9A-Fa-f.:]+(?:/[0-9]{1,3})?")

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class EveryAddressError(ValueError):
    """A /0: it would match (and so trust or block) every address."""


def parse_network(text: str, family: Optional[int] = None) -> Network:
    """The one way GeoWall turns text into a network: strict characters,
    host bits ignored, /0 refused. ValueError on anything else."""
    text = text.strip()
    if not _NETWORK_RE.fullmatch(text):
        raise ValueError("not an IP address or network: %r" % text[:60])
    net = ipaddress.ip_network(text, strict=False)
    if family is not None and net.version != family:
        raise ValueError("expected IPv%d, got %s" % (family, net))
    if net.prefixlen == 0:
        raise EveryAddressError("%s would match every address" % net)
    return net


MAX_CONFIG_FILE = 1 << 20


def open_lock(path: str):
    """A lock file only its owner can open. flock() needs no write access,
    so a lock file others can read is one they can hold forever."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)  # created by an older version
    except OSError:
        pass
    return os.fdopen(fd, "w")


def check_owner(path: str) -> None:
    """As root, refuse a file or directory another user may have written,
    so `sudo geowall -c /tmp/x.conf` can't pick up files planted in /tmp."""
    if os.geteuid() != 0:
        return
    st = os.stat(path)
    owners = {0}
    sudo_uid = os.environ.get("SUDO_UID", "")
    if sudo_uid.isdigit():
        owners.add(int(sudo_uid))  # the admin's own file
    if st.st_uid not in owners or st.st_mode & 0o022:
        raise ValueError("refusing to use it as root: it belongs to another user, or others "
                         "may write to it")


def read_config_text(path: str) -> str:
    """A small, regular file's text, after check_owner (a fifo or /dev/zero
    would hang the reader)."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("not a regular file")
    if st.st_size > MAX_CONFIG_FILE:
        raise ValueError("larger than %d KB" % (MAX_CONFIG_FILE >> 10))
    check_owner(path)
    with open(path, encoding="utf-8") as fh:
        return fh.read(MAX_CONFIG_FILE)


def write_atomic(path: str, text: str, mode: int = 0o644, encoding: str = "utf-8") -> None:
    """Replace path with text in one step, flushed to disk, readable by
    other users whatever the umask (non-root commands read GeoWall's state)."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".geowall.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    try:
        dfd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)  # make the rename itself durable
    except OSError:
        pass
    finally:
        os.close(dfd)

HEADER = """\
# GeoWall configuration. Edit with `sudo geowall` or by hand, then run
# `sudo geowall apply`.
#
# mode      = block   drop traffic FROM the selected countries
#             allow   drop traffic from everywhere EXCEPT the selected
#                     countries, LAN/loopback and the trusted list
# source    = dbip    DB-IP Lite: where addresses are actually used (default)
#             ipdeny  ipdeny.com: where address blocks are registered; VPN and
#                     cloud addresses often show up as the hoster's country
# backend   = auto | ufw | iptables   (auto = ufw when ufw is enabled)
# ipv6      = yes | no                (no = IPv6 traffic is not filtered)
# action    = DROP | REJECT
# log       = yes | no                (rate-limited kernel log, prefix [GEOWALL])
# docker    = auto | yes | no         (also filter Docker published ports)
# trusted   = IPs/CIDRs that are never blocked, comma separated
# countries = ISO 3166 alpha-2 codes, comma separated
# disabled_whitelists = whitelists (files in whitelists/) that are switched off
"""


def _split(value: str) -> List[str]:
    return [x for x in re.split(r"[\s,]+", value or "") if x]


def _bool(value: str) -> bool:
    v = value.strip().lower()
    if v in ("1", "yes", "true", "on"):
        return True
    if v in ("0", "no", "false", "off"):
        return False
    raise ValueError("expected yes/no, got %r" % value)


@dataclass
class Config:
    mode: str = "block"
    source: str = "dbip"
    backend: str = "auto"
    ipv6: bool = True
    action: str = "DROP"
    log: bool = False
    docker: str = "auto"
    trusted: List[str] = field(default_factory=list)
    countries: List[str] = field(default_factory=list)
    disabled_whitelists: List[str] = field(default_factory=list)

    def validate(self) -> "Config":
        """Normalise fields in place; raise ValueError on bad values."""
        self.mode = self.mode.strip().lower()
        if self.mode not in MODES:
            raise ValueError("mode must be one of %s" % ", ".join(MODES))
        self.source = self.source.strip().lower()
        if self.source not in SOURCES:
            raise ValueError("source must be one of %s" % ", ".join(SOURCES))
        self.backend = self.backend.strip().lower()
        if self.backend not in BACKENDS:
            raise ValueError("backend must be one of %s" % ", ".join(BACKENDS))
        self.action = self.action.strip().upper()
        if self.action not in ACTIONS:
            raise ValueError("action must be one of %s" % ", ".join(ACTIONS))
        self.docker = self.docker.strip().lower()
        if self.docker not in DOCKER_OPTS:
            raise ValueError("docker must be one of %s" % ", ".join(DOCKER_OPTS))
        codes = []
        for c in self.countries:
            c = c.strip().lower()
            if not _CODE_RE.match(c):
                raise ValueError("invalid country code %r" % c)
            if c not in codes:
                codes.append(c)
        self.countries = sorted(codes)
        names = set()
        for n in self.disabled_whitelists:
            n = n.strip().lower()
            if not WHITELIST_NAME_RE.fullmatch(n):
                raise ValueError("invalid whitelist name %r" % n)
            names.add(n)
        self.disabled_whitelists = sorted(names)
        nets = []
        for t in self.trusted:
            try:
                n = str(parse_network(t))
            except EveryAddressError as e:
                raise ValueError("trusted: %s; to stop filtering, use `geowall remove`" % e)
            except ValueError as e:
                raise ValueError("invalid trusted address: %s" % e)
            if n not in nets:
                nets.append(n)
        self.trusted = nets
        return self


def load(path: str = DEFAULT_PATH) -> Config:
    """Read the config; a missing file yields the defaults. Every problem,
    from unreadable files to unknown keys, is a ValueError naming the file."""
    cfg = Config()
    if not os.path.exists(path):
        return cfg
    # Comments may follow a value after ';' or '#' (with a space before them).
    cp = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";", "#"))
    try:
        cp.read_string(read_config_text(path), source=path)
    except (OSError, UnicodeDecodeError, configparser.Error, ValueError) as e:
        raise ValueError("%s: %s" % (path, " ".join(str(e).split())))
    if not cp.has_section(SECTION):
        raise ValueError("%s: no [%s] section" % (path, SECTION))
    sec = cp[SECTION]
    unknown = [k for k in sec if k not in KEYS]
    if unknown:
        raise ValueError("%s: unknown option %s (known: %s)"
                         % (path, ", ".join(repr(k) for k in unknown), ", ".join(KEYS)))
    try:
        cfg.mode = sec.get("mode", cfg.mode)
        cfg.source = sec.get("source", cfg.source)
        cfg.backend = sec.get("backend", cfg.backend)
        cfg.ipv6 = _bool(sec.get("ipv6", "yes"))
        cfg.action = sec.get("action", cfg.action)
        cfg.log = _bool(sec.get("log", "no"))
        cfg.docker = sec.get("docker", cfg.docker)
        cfg.trusted = _split(sec.get("trusted", ""))
        cfg.countries = _split(sec.get("countries", ""))
        cfg.disabled_whitelists = _split(sec.get("disabled_whitelists", ""))
        cfg.validate()
    except ValueError as e:
        raise ValueError("%s: %s" % (path, e))
    return cfg


def _wrap(key: str, items: List[str]) -> str:
    text = ", ".join(items)
    lines = textwrap.wrap(text, width=72) or [""]
    return ("%s = %s" % (key, lines[0])) + "".join("\n    " + ln for ln in lines[1:])


def dumps(cfg: Config, header: str = HEADER) -> str:
    cfg.validate()
    yn = {True: "yes", False: "no"}
    body = [
        "[%s]" % SECTION,
        "mode = %s" % cfg.mode,
        "source = %s" % cfg.source,
        "backend = %s" % cfg.backend,
        "ipv6 = %s" % yn[cfg.ipv6],
        "action = %s" % cfg.action,
        "log = %s" % yn[cfg.log],
        "docker = %s" % cfg.docker,
        _wrap("trusted", cfg.trusted),
        _wrap("countries", cfg.countries),
    ]
    if cfg.disabled_whitelists:
        body.append(_wrap("disabled_whitelists", cfg.disabled_whitelists))
    return header + "\n" + "\n".join(body) + "\n"


def save(cfg: Config, path: str = DEFAULT_PATH, header: str = HEADER) -> None:
    """Atomically write the config file."""
    write_atomic(path, dumps(cfg, header))
