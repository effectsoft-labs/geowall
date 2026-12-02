"""Download, validate and cache country zone files from ipdeny.com."""

from __future__ import annotations

import http.client
import os
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
from typing import Callable, List, Optional, Set, Tuple

from . import __version__
from .config import parse_network, write_atomic

BASE_URLS = {
    4: "https://www.ipdeny.com/ipblocks/data/aggregated/",
    6: "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/",
}
STATE_DIR = "/var/lib/geowall"
TIMEOUT = 30          # seconds for each network operation
DEADLINE = 120        # seconds for a whole download, however slowly the data trickles in
# bytes, for ipdeny's zones and index (the largest zone, US, is about 450 KB);
# DB-IP and whitelists pass their own limits
MAX_DOWNLOAD = 4 << 20
MAX_REDIRECTS = 5
REDIRECTS = (301, 302, 303, 307, 308)
ALLOWED_SCHEMES = ("https",)  # every source is https; tests may add http
MAX_AGE = 24 * 3600  # cached zones younger than this are reused by apply/config


def cache_dir() -> str:
    """/var/lib/geowall for root; ~/.cache/geowall for non-root previews."""
    if os.geteuid() == 0:
        return STATE_DIR
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "geowall")

_INDEX_RE = re.compile(r'href="([a-z]{2})-aggregated\.zone"')


def safe_text(text: object, limit: int = 300) -> str:
    """Text from the network made safe to print or store: control
    characters (terminal escapes, newlines) become '?'."""
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


class ZoneError(Exception):
    pass


class DownloadError(Exception):
    """A download that was refused: too big, too slow, or redirected badly."""


class HTTPStatusError(OSError):
    def __init__(self, status: int, reason: str, location: Optional[str] = None):
        super().__init__("HTTP %d %s" % (status, safe_text(reason, 80)))
        self.status = status
        self.location = location


# ipdeny fair use (https://www.ipdeny.com/usagelimits.php): at most 5
# concurrent connections per IP, and a 0.5-1 s pause between requests.
# The gap is kept across all download threads, not per thread.
REQUEST_GAP = 0.5
_local = threading.local()  # one keep-alive connection per download thread
_pace_lock = threading.Lock()
_next_slot = [0.0]  # monotonic time the next request may start


def _pace() -> None:
    with _pace_lock:
        now = time.monotonic()
        start = max(now, _next_slot[0])
        _next_slot[0] = start + REQUEST_GAP
    if start > now:
        time.sleep(start - now)


def close_connection() -> None:
    """Close this thread's idle keep-alive connection, e.g. before starting
    download threads, so no more connections are open than intended."""
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()
        _local.conn = None


def http_get(url: str, timeout: float = TIMEOUT, limit: int = MAX_DOWNLOAD) -> str:
    """GET a text file (see http_get_bytes)."""
    return http_get_bytes(url, timeout, limit).decode("ascii", "replace")


def _check_scheme(url: str) -> None:
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme not in ALLOWED_SCHEMES:
        raise DownloadError("refusing to download over %s: %s" % (scheme or "?", safe_text(url)))


def http_get_bytes(url: str, timeout: float = TIMEOUT, limit: int = MAX_DOWNLOAD) -> bytes:
    """GET a file over https, reusing this thread's connection to the host.

    ipdeny takes seconds to set up each TLS connection, so keep-alive more
    than halves download time. Uses urllib instead when a proxy is set.
    Bodies over `limit` bytes, downloads slower than DEADLINE and
    redirects away from https are refused (DownloadError).
    """
    headers = {"User-Agent": "geowall/%s" % __version__}
    deadline = time.monotonic() + DEADLINE
    for _ in range(MAX_REDIRECTS + 1):
        _check_scheme(url)
        u = urllib.parse.urlsplit(url)
        _pace()
        if urllib.request.getproxies().get(u.scheme):
            return _get_proxied(url, headers, timeout, limit, deadline)
        try:
            return _get_keepalive(u, headers, timeout, limit, deadline)
        except HTTPStatusError as e:
            if e.status in REDIRECTS and e.location:
                url = urllib.parse.urljoin(url, e.location)
                continue
            raise
    raise DownloadError("too many redirects")


def _read_limited(resp: http.client.HTTPResponse, limit: int, deadline: float,
                  sock: Optional[socket.socket] = None) -> bytes:
    length = resp.getheader("Content-Length") or ""
    if length.isdigit() and int(length) > limit:
        raise DownloadError("the file is larger than %d MB" % (limit >> 20))
    chunks, total = [], 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _too_slow()
        if sock is not None:
            sock.settimeout(min(TIMEOUT, left))
        chunk = resp.read1(65536)  # returns as soon as some data is there
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > limit:
            raise DownloadError("the file is larger than %d MB" % (limit >> 20))
        chunks.append(chunk)


class _HTTPSOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        _check_scheme(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _too_slow() -> DownloadError:
    return DownloadError("the download took longer than %d seconds" % DEADLINE)


def _abort(conn: http.client.HTTPConnection) -> None:
    """Wake a read that a server keeps alive by dripping bytes. Shuts down a
    duplicate of the socket, so the TLS state isn't touched from this thread."""
    sock = conn.sock
    if sock is None:
        return
    try:
        dup = socket.socket(fileno=os.dup(sock.fileno()))
    except OSError:
        return
    try:
        dup.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    finally:
        dup.close()


def _get_proxied(url: str, headers: dict, timeout: float, limit: int, deadline: float) -> bytes:
    """Through urllib, in a thread: the deadline must also cover connecting
    and the headers, which urllib gives no handle on."""
    result: dict = {}

    def fetch() -> None:
        try:
            opener = urllib.request.build_opener(_HTTPSOnlyRedirects)
            with opener.open(urllib.request.Request(url, headers=headers), timeout=timeout) as resp:
                result["body"] = _read_limited(resp, limit, deadline)
        except BaseException as e:  # noqa: BLE001 - handed to the caller
            result["error"] = e

    worker = threading.Thread(target=fetch, daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()) + 1)
    if worker.is_alive():
        raise _too_slow()
    if "error" in result:
        raise result["error"]
    return result["body"]


def _get_keepalive(u: urllib.parse.SplitResult, headers: dict, timeout: float,
                   limit: int, deadline: float) -> bytes:
    path = u.path + ("?" + u.query if u.query else "")
    key = (u.scheme, u.hostname, u.port)
    while True:
        conn = getattr(_local, "conn", None)
        reused = conn is not None and getattr(_local, "key", None) == key
        if not reused:
            if conn is not None:
                conn.close()
            cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
            conn = _local.conn = cls(u.hostname, u.port, timeout=timeout)
            _local.key = key
        # The deadline covers connecting, TLS and the headers too: a server
        # sending one byte every few seconds never trips the socket timeout.
        watchdog = threading.Timer(max(0.0, deadline - time.monotonic()), _abort, (conn,))
        watchdog.daemon = True
        watchdog.start()
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            if resp.status == 200:
                body = _read_limited(resp, limit, deadline, conn.sock)
            else:
                _read_limited(resp, 1 << 20, deadline, conn.sock)  # drain, to reuse the connection
        except (http.client.HTTPException, OSError):
            conn.close()
            _local.conn = None
            if time.monotonic() >= deadline:
                raise _too_slow()
            if reused:
                continue  # the server closed an idle connection; retry once on a new one
            raise
        except DownloadError:
            conn.close()
            _local.conn = None
            raise
        finally:
            watchdog.cancel()
        if resp.will_close:
            conn.close()
            _local.conn = None
        if resp.status != 200:
            raise HTTPStatusError(resp.status, resp.reason, resp.getheader("Location"))
        return body


def zone_url(code: str, family: int) -> str:
    return "%s%s-aggregated.zone" % (BASE_URLS[family], code.lower())


def parse_index(html: str) -> Set[str]:
    """Country codes listed in an ipdeny directory index page."""
    return set(_INDEX_RE.findall(html))


def parse_zone(text: str, family: int) -> List[str]:
    """Validate a zone file and return normalised CIDR strings.

    ipdeny answers unknown zones with an HTML page and status 200, so any
    HTML or invalid line rejects the whole file rather than half-loading it.
    """
    if text.lstrip().startswith("<"):
        raise ZoneError("not a zone file (got HTML)")
    nets = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            net = parse_network(line, family)
        except ValueError as e:
            raise ZoneError("line %d: %s" % (lineno, e))
        nets.append(str(net))
    return nets


_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_CACHED_LINE = {
    4: re.compile(r"(?:%s\.){3}%s/(?:[1-9]|[12]\d|3[0-2])" % (_OCTET, _OCTET)),
    6: re.compile(r"[0-9a-f:]{2,39}/(?:[1-9]|[1-9]\d|1[01]\d|12[0-8])"),
}


def parse_cached(text: str, family: int) -> List[str]:
    """Read a zone file GeoWall wrote itself (one normalised network per
    line). A format check is about 10x faster than parse_zone, which matters
    at boot, before the firewall starts; anything unusual gets the full check."""
    lines = text.split()
    check = _CACHED_LINE[family].fullmatch
    if all(check(ln) for ln in lines):
        return lines
    return parse_zone(text, family)


def _write_atomic(path: str, text: str) -> None:
    write_atomic(path, text, encoding="ascii")


class ZoneStore:
    """Zone downloads with an on-disk cache.

    The cache is reused while fresh (max_age), used as a fallback when a
    download fails, and is the only source at boot.
    """

    name = "ipdeny"
    force = False  # apply --refresh: max_age=None already downloads every list

    def __init__(
        self,
        state_dir: Optional[str] = None,
        fetch: Callable[[str], str] = http_get,
        write_cache: bool = True,
    ):
        self.state_dir = state_dir or cache_dir()
        self._fetch = fetch
        self.write_cache = write_cache

    def notes(self) -> List[str]:
        return []  # problems are reported per country

    def zone_path(self, code: str, family: int) -> str:
        return os.path.join(self.state_dir, "zones", "v%d" % family, "%s.zone" % code.lower())

    def _index_path(self, family: int) -> str:
        return os.path.join(self.state_dir, "index-v%d.txt" % family)

    def _store(self, path: str, text: str) -> None:
        if not self.write_cache:
            return
        try:
            _write_atomic(path, text)
        except OSError:
            pass  # cache is best effort (e.g. not running as root)

    @staticmethod
    def _fresh(path: str, max_age: Optional[float]) -> bool:
        if max_age is None:
            return False
        try:
            return time.time() - os.path.getmtime(path) < max_age
        except OSError:
            return False

    def index(self, family: int, offline: bool = False,
              max_age: Optional[float] = None) -> Optional[Set[str]]:
        """Codes ipdeny publishes for a family, or None if unknown."""
        if not offline and not self._fresh(self._index_path(family), max_age):
            try:
                codes = parse_index(self._fetch(BASE_URLS[family]))
            except Exception:
                codes = set()
            if codes:
                self._store(self._index_path(family), "\n".join(sorted(codes)) + "\n")
                return codes
        try:
            with open(self._index_path(family), encoding="ascii") as fh:
                codes = {ln.strip() for ln in fh if ln.strip()}
            return codes or None
        except OSError:
            return None

    def cached(self, code: str, family: int) -> Optional[List[str]]:
        """The cached zone; None if missing, damaged or empty (GeoWall never
        caches an empty list, so an empty file is a write that didn't finish)."""
        try:
            with open(self.zone_path(code, family), encoding="ascii") as fh:
                return parse_cached(fh.read(), family) or None
        except (OSError, ValueError, ZoneError):  # ValueError: not ASCII
            return None

    def fetch(self, code: str, family: int,
              max_age: Optional[float] = None) -> Tuple[Optional[List[str]], str]:
        """Download a zone, unless the cached copy is younger than max_age;
        falls back to the cache if the download fails.

        Returns (networks or None, source): "download", "cache", "cache
        (download failed: ...)" or "unavailable: ...".
        """
        if self._fresh(self.zone_path(code, family), max_age):
            nets = self.cached(code, family)
            if nets is not None:
                return nets, "cache"
        old = self.cached(code, family)
        try:
            text = self._fetch(zone_url(code, family))
            nets = parse_zone(text, family)
            if not nets:
                raise ZoneError("empty list")
            if old and len(old) >= 20 and len(nets) < len(old) // 2:
                raise ZoneError("only %d networks, %d before; looks truncated"
                                % (len(nets), len(old)))
        except Exception as e:  # network, HTTP and parse errors alike
            if old is not None:
                return old, "cache (download failed: %s)" % safe_text(e)
            return None, "unavailable: %s" % safe_text(e)
        self._store(self.zone_path(code, family), "\n".join(nets) + "\n")
        return nets, "download"
