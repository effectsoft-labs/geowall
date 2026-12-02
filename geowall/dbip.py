"""DB-IP Lite country data (https://db-ip.com, CC BY 4.0).

DB-IP publishes one file per month with every IPv4 and IPv6 range and the
country where it is used (geolocation), which is far more accurate than
registration data for VPN, cloud and hosting addresses. The file is split
into per-country zone files in the same layout ZoneStore uses, so boot
restore, statistics and `geowall check` work the same for both sources.
"""

from __future__ import annotations

import contextlib
import csv
import fcntl
import gzip
import io
import os
import shutil
import socket
import threading
import time
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple

from .config import _CODE_RE, open_lock
from .countries import EXCLUDED
from .ipdeny import ZoneError, cache_dir, http_get_bytes, parse_cached, safe_text

URL = "https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz"
MIN_ROWS = 100000  # sanity check: the real file has ~730k
# A broken or hostile file must not exhaust memory. The real one (2026) is
# 4.6 MB packed, 32.5 MB unpacked, 730k rows and 1.4 million networks.
MAX_FILE = 64 << 20
MAX_UNPACKED = 128 << 20
MAX_ROWS = 2000000
MAX_NETWORKS = 3000000
MAX_COUNTRY_NETWORKS = 500000  # per family; the most today is about 150k (US, AU)


def download(url: str) -> bytes:
    return http_get_bytes(url, limit=MAX_FILE)


def usable_v6(net: int, plen: int) -> bool:
    """Only global unicast (2000::/3), without Teredo (2001::/32) and 6to4
    (2002::/16): DB-IP files those under one country, but their real source
    can be anywhere. Unallocated space DB-IP fills in is dropped too."""
    if plen < 3 or net >> 125 != 1:
        return False
    if plen >= 32 and net >> 96 == 0x20010000:
        return False
    return not (plen >= 16 and net >> 112 == 0x2002)


def month(offset: int = 0, now: Optional[float] = None) -> str:
    """'YYYY-MM' of the current UTC month plus offset months."""
    t = time.gmtime(time.time() if now is None else now)
    m = t.tm_year * 12 + (t.tm_mon - 1) + offset
    return "%04d-%02d" % (m // 12, m % 12 + 1)


def range_to_cidrs(start: int, end: int, bits: int) -> Iterator[Tuple[int, int]]:
    """Smallest list of (network, prefixlen) covering start..end inclusive."""
    while start <= end:
        size = (start & -start).bit_length() - 1 if start else bits  # alignment
        size = min(size, (end - start + 1).bit_length() - 1)          # what fits
        yield start, bits - size
        start += 1 << size


def _fmt(n: int, family: int) -> str:
    if family == 4:
        return socket.inet_ntop(socket.AF_INET, n.to_bytes(4, "big"))
    return socket.inet_ntop(socket.AF_INET6, n.to_bytes(16, "big"))


class _Limited(io.RawIOBase):
    """A reader that refuses to unpack more than `limit` bytes."""

    def __init__(self, raw, limit: int) -> None:
        self.raw, self.limit, self.total = raw, limit, 0

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int:
        n = self.raw.readinto(buf)
        self.total += n
        if self.total > self.limit:
            raise ValueError("unpacks to more than %d MB; not a DB-IP file" % (self.limit >> 20))
        return n


def split_csv(data: bytes, min_rows: int = MIN_ROWS) -> Dict[Tuple[str, int], List[str]]:
    """{(code, family): [cidr, ...]} from a dbip-country-lite .csv.gz."""
    out: Dict[Tuple[str, int], List[str]] = {}
    rows = networks = 0
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        fh = io.TextIOWrapper(io.BufferedReader(_Limited(gz, MAX_UNPACKED)), encoding="ascii")
        for row in csv.reader(fh):
            if len(row) < 3:
                continue
            a, b, code = row[0], row[1], row[2].strip().lower()
            rows += 1
            if rows > MAX_ROWS:
                raise ValueError("more than %d rows; not a DB-IP file" % MAX_ROWS)
            if not _CODE_RE.match(code) or code in EXCLUDED:
                continue
            if ":" in a:
                family, af, bits = 6, socket.AF_INET6, 128
            else:
                family, af, bits = 4, socket.AF_INET, 32
            start = int.from_bytes(socket.inet_pton(af, a), "big")
            end = int.from_bytes(socket.inet_pton(af, b), "big")
            nets = out.setdefault((code, family), [])
            for net, plen in range_to_cidrs(start, end, bits):
                if plen == 0:
                    raise ValueError("a row covers every address; not a DB-IP file")
                if family == 6 and not usable_v6(net, plen):
                    continue
                nets.append("%s/%d" % (_fmt(net, family), plen))
                networks += 1
            if networks > MAX_NETWORKS or len(nets) > MAX_COUNTRY_NETWORKS:
                raise ValueError("more networks than any real DB-IP file has (%s IPv%d: %d, "
                                 "all: %d)" % (code.upper(), family, len(nets), networks))
    if rows < min_rows:
        raise ValueError("only %d rows; not a complete DB-IP file" % rows)
    return {k: v for k, v in out.items() if v}  # e.g. a code whose IPv6 was all filtered out


class DbipStore:
    """Same interface as ipdeny.ZoneStore, backed by the monthly DB-IP file.

    The cache is one directory, zones/, holding a zone file per country and
    family plus month.txt. A new month is written next to it and swapped in
    with a rename, so readers always see one complete month.
    """

    name = "DB-IP"

    def __init__(self, state_dir: Optional[str] = None,
                 fetch: Callable[[str], bytes] = download,
                 write_cache: bool = True, now: Callable[[], float] = time.time):
        self.state_dir = os.path.join(state_dir or cache_dir(), "dbip")
        self._fetch = fetch
        self._now = now
        self.write_cache = write_cache
        self.min_rows = MIN_ROWS
        self.force = False  # download this month's file even if it is installed
        self._lock = threading.Lock()
        self._checked = False
        self.downloaded = False
        self.error: Optional[str] = None

    def zone_path(self, code: str, family: int) -> str:
        return os.path.join(self.state_dir, "zones", "v%d" % family, "%s.zone" % code.lower())

    def _dir(self, name: str) -> str:
        return os.path.join(self.state_dir, name)

    def data_month(self) -> Optional[str]:
        """Month of the DB-IP file the cached zones were made from."""
        try:
            with open(os.path.join(self._dir("zones"), "month.txt"), encoding="ascii") as fh:
                return fh.read().strip() or None
        except OSError:
            return None

    def _checked_recently(self, max_age: Optional[float]) -> bool:
        if max_age is None:
            return False
        try:
            return self._now() - os.path.getmtime(self._dir("checked")) < max_age
        except OSError:
            return False

    def _touch(self) -> None:
        """Remember when DB-IP was last checked for a new month."""
        try:
            with open(self._dir("checked"), "w"):
                pass
        except OSError:
            pass

    def _recover(self) -> None:
        """A crash between the two renames in _install leaves only zones.old."""
        if not os.path.isdir(self._dir("zones")) and os.path.isdir(self._dir("zones.old")):
            try:
                os.rename(self._dir("zones.old"), self._dir("zones"))
            except OSError:
                pass

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
        """Serialise installs between processes (the timer and a user's run)."""
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            fh = open_lock(self._dir(".lock"))
        except OSError:  # read-only cache: _install refuses anyway
            yield
            return
        with fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            yield

    def update(self, offline: bool = False, max_age: Optional[float] = None) -> None:
        """Download a newer monthly file if there is one (once per process).

        DB-IP publishes early each month; until then the previous month's
        file is current. max_age skips even that check if one was made
        recently (apply); None always checks (daily update). force
        downloads the current file again.
        """
        with self._lock:
            if self._checked:
                return
            self._checked = True
            self._recover()
            if offline:
                return
            if not self.force and self.data_month() and self._checked_recently(max_age):
                return
            with self._file_lock():
                self._update_locked()

    def _update_locked(self) -> None:
        have = None if self.force else self.data_month()  # re-read: another run may have installed
        now = self._now()
        for m in (month(0, now), month(-1, now)):
            if have and m <= have:
                break  # nothing newer can exist
            try:
                data = self._fetch(URL % m)
            except Exception as e:  # noqa: BLE001 - network errors of all kinds
                if getattr(e, "status", None) == 404 or getattr(e, "code", None) == 404:
                    continue  # this month's file isn't out yet
                self.error = "DB-IP download failed: %s" % safe_text(e)
                return
            try:
                self._install(split_csv(data, self.min_rows), m)
            except Exception as e:  # noqa: BLE001 - corrupt gzip (zlib.error), csv.Error, disk full
                self.error = "DB-IP data not updated: %s" % safe_text(e)
                return
            self.downloaded = True
            return
        self._touch()

    def _install(self, zones: Dict[Tuple[str, int], List[str]], m: str) -> None:
        """Write all zone files and month.txt into a new directory, flush them
        to disk and swap the directory in: the cache always holds one complete
        month, even after a crash or power loss."""
        if not self.write_cache:
            raise OSError("cache is read-only")
        new, old, cur = self._dir("zones.new"), self._dir("zones.old"), self._dir("zones")
        for d in (new, old):
            shutil.rmtree(d, ignore_errors=True)
        for f in (4, 6):
            os.makedirs(os.path.join(new, "v%d" % f))
        for d in (new, os.path.join(new, "v4"), os.path.join(new, "v6")):
            os.chmod(d, 0o755)  # readable by non-root `check` and `list`, whatever the umask
        for (code, f), nets in zones.items():
            path = os.path.join(new, "v%d" % f, code + ".zone")
            with open(path, "w", encoding="ascii") as fh:
                fh.write("\n".join(nets) + "\n")
            os.chmod(path, 0o644)
        with open(os.path.join(new, "month.txt"), "w", encoding="ascii") as fh:
            fh.write(m + "\n")
        os.chmod(os.path.join(new, "month.txt"), 0o644)
        os.sync()  # the data must be on disk before the rename makes it current
        if os.path.isdir(cur):
            os.rename(cur, old)
        os.rename(new, cur)
        shutil.rmtree(old, ignore_errors=True)
        self._touch()
        try:
            os.unlink(self._dir("month.txt"))  # location used by pre-release versions
        except OSError:
            pass

    def notes(self) -> List[str]:
        """Store-level warnings, reported once per run."""
        if not self.error:
            return []
        have = self.data_month()
        return [self.error + ("; using data from %s" % have if have else "")]

    # ---- ZoneStore interface ------------------------------------------

    def index(self, family: int, offline: bool = False,
              max_age: Optional[float] = None) -> Optional[Set[str]]:
        self.update(offline=offline, max_age=max_age)
        try:
            names = os.listdir(os.path.dirname(self.zone_path("xx", family)))
        except OSError:
            return None
        codes = {n[:-5] for n in names if n.endswith(".zone") and len(n) == 7}
        return codes or None

    def cached(self, code: str, family: int) -> Optional[List[str]]:
        try:
            with open(self.zone_path(code, family), encoding="ascii") as fh:
                return parse_cached(fh.read(), family) or None  # empty: an unfinished write
        except (OSError, ValueError, ZoneError):  # ValueError: not ASCII
            return None

    def fetch(self, code: str, family: int,
              max_age: Optional[float] = None) -> Tuple[Optional[List[str]], str]:
        self.update(max_age=max_age)
        nets = self.cached(code, family)
        if nets is None:
            return None, "no DB-IP data" + (" (%s)" % self.error if self.error else "")
        return nets, "download" if self.downloaded else "cache"
