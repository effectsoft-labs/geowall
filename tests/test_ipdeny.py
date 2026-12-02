import http.server
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from geowall import ipdeny

INDEX = '''<html><body><pre><a href="../">../</a>
<a href="MD5SUM">MD5SUM</a>
<a href="ad-aggregated.zone">ad-aggregated.zone</a>   23-Nov-2026 11:22   413
<a href="se-aggregated.zone">se-aggregated.zone</a>   23-Nov-2026 11:22   32049
</pre></body></html>'''


class ParseTest(unittest.TestCase):
    def test_index(self):
        self.assertEqual(ipdeny.parse_index(INDEX), {"ad", "se"})

    def test_zone_v4_and_v6_normalised(self):
        self.assertEqual(ipdeny.parse_zone("2.0.0.0/15\n\n2.2.0.1/16\n", 4),
                         ["2.0.0.0/15", "2.2.0.0/16"])
        self.assertEqual(ipdeny.parse_zone("2001:0678:00ac:0000:0000:0000:0000:0000/48\n", 6),
                         ["2001:678:ac::/48"])
        self.assertEqual(ipdeny.parse_zone("", 4), [])

    def test_zone_rejects_html_garbage_wrong_family_and_everything(self):
        for text, fam in (("<html>404</html>", 4), ("1.2.3.0/24\nbogus\n", 4), ("1.2.3.0/24\n", 6),
                          ("1.2.3.0/24\n0.0.0.0/0\n", 4), ("::/0\n", 6)):
            with self.assertRaises(ipdeny.ZoneError):
                ipdeny.parse_zone(text, fam)

    def test_parse_cached_fast_path_matches_full_check(self):
        text = "1.0.1.0/24\n2.0.0.0/7\n"
        self.assertEqual(ipdeny.parse_cached(text, 4), ipdeny.parse_zone(text, 4))
        self.assertEqual(ipdeny.parse_cached("2001:db8::/32\n", 6), ["2001:db8::/32"])
        # anything that isn't GeoWall's own format gets the full check
        self.assertEqual(ipdeny.parse_cached("1.0.1.7/24 # x\n", 4), ["1.0.1.0/24"])
        for text, fam in (("0.0.0.0/0\n", 4), ("1.2.3.0/24\n", 6), ("999.1.1.1/8\n", 4)):
            with self.assertRaises(ipdeny.ZoneError):
                ipdeny.parse_cached(text, fam)

    def test_request_gap_holds_across_threads(self):
        # No real clock: each request is given the next free slot, REQUEST_GAP apart.
        clock = [100.0]
        slept = []
        lock = threading.Lock()

        def sleep(seconds):
            with lock:
                slept.append(round(seconds, 6))
        with mock.patch.object(ipdeny, "_next_slot", [0.0]), \
                mock.patch.object(ipdeny.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(ipdeny.time, "sleep", sleep):
            ts = [threading.Thread(target=ipdeny._pace) for _ in range(4)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(sorted(slept), [0.5, 1.0, 1.5])  # the first one goes at once

    def test_zone_ids_and_injected_lines_are_refused(self):
        for text in ("fe80::1%eth0/128\n", "2001:db8::%x y/32\n"):
            with self.assertRaises(ipdeny.ZoneError):
                ipdeny.parse_zone(text, 6)
            with self.assertRaises(ipdeny.ZoneError):
                ipdeny.parse_cached(text, 6)

    def test_safe_text(self):
        self.assertEqual(ipdeny.safe_text("OK\x1b[2J\nnext"), "OK?[2J?next")


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.responses = {}

    def tearDown(self):
        self.dir.cleanup()

    def fetch(self, url):
        resp = self.responses.get(url)
        if isinstance(resp, Exception) or resp is None:
            raise resp or OSError("offline")
        return resp

    def store(self):
        return ipdeny.ZoneStore(self.dir.name, fetch=self.fetch)

    def test_fetch_caches_and_falls_back(self):
        url = ipdeny.zone_url("se", 4)
        self.responses[url] = "1.2.3.0/24\n"
        nets, src = self.store().fetch("se", 4)
        self.assertEqual((nets, src), (["1.2.3.0/24"], "download"))
        self.assertTrue(os.path.exists(self.store().zone_path("se", 4)))
        self.responses[url] = "<html>error</html>"
        nets, src = self.store().fetch("se", 4)
        self.assertEqual(nets, ["1.2.3.0/24"])
        self.assertTrue(src.startswith("cache"))

    def test_fresh_cache_is_reused_stale_is_downloaded(self):
        url = ipdeny.zone_url("se", 4)
        self.responses[url] = "1.2.3.0/24\n"
        self.store().fetch("se", 4)
        self.responses[url] = "5.6.7.0/24\n"
        # fresh: no request, cached copy returned
        self.assertEqual(self.store().fetch("se", 4, max_age=3600), (["1.2.3.0/24"], "cache"))
        # no max_age (the daily updater) always downloads
        self.assertEqual(self.store().fetch("se", 4), (["5.6.7.0/24"], "download"))
        # stale cache is downloaded again
        path = self.store().zone_path("se", 4)
        old = os.path.getmtime(path) - 7200
        os.utime(path, (old, old))
        self.responses[url] = "9.9.9.0/24\n"
        self.assertEqual(self.store().fetch("se", 4, max_age=3600), (["9.9.9.0/24"], "download"))

    def test_empty_or_truncated_download_keeps_the_cache(self):
        url = ipdeny.zone_url("se", 4)
        full = "".join("10.%d.0.0/16\n" % i for i in range(40))
        self.responses[url] = full
        self.store().fetch("se", 4)
        for bad in ("", "\n", "10.0.0.0/16\n"):
            self.responses[url] = bad
            nets, src = self.store().fetch("se", 4)
            self.assertEqual(len(nets), 40, bad)
            self.assertTrue(src.startswith("cache (download failed"), src)
        self.responses[url] = "".join("10.%d.0.0/16\n" % i for i in range(30))  # normal change
        self.assertEqual(self.store().fetch("se", 4)[1], "download")

    def test_empty_cached_zone_counts_as_missing(self):
        path = self.store().zone_path("se", 4)
        os.makedirs(os.path.dirname(path))
        open(path, "w").close()
        self.assertIsNone(self.store().cached("se", 4))

    def test_fetch_without_cache(self):
        nets, src = self.store().fetch("xx", 4)
        self.assertIsNone(nets)
        self.assertTrue(src.startswith("unavailable"))

    def test_index_cache(self):
        self.responses[ipdeny.BASE_URLS[4]] = INDEX
        self.assertEqual(self.store().index(4), {"ad", "se"})
        self.responses.clear()
        self.assertEqual(self.store().index(4), {"ad", "se"})
        self.assertIsNone(self.store().index(6))


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the client gave up on purpose (size limit, deadline)

    def do_GET(self):
        if self.path == "/ok":
            body = b"1.2.3.0/24\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/big":
            self.send_response(200)
            self.end_headers()  # no Content-Length: the limit must hold while reading
            for _ in range(64):
                self.wfile.write(b"x" * 1024)
        elif self.path == "/drip":
            self.send_response(200)
            self.end_headers()
            for _ in range(50):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.1)
        elif self.path == "/drip-headers":  # one byte of the status line at a time
            for c in b"HTTP/1.1 200 OK\r\n" * 10:
                self.wfile.write(bytes([c]))
                self.wfile.flush()
                time.sleep(0.05)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/to-file":
            self.send_response(302)
            self.send_header("Location", "file:///etc/passwd")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()


class DownloadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) \
            if hasattr(http.server, "ThreadingHTTPServer") \
            else http.server.HTTPServer(("127.0.0.1", 0), Handler)
        cls.server.daemon_threads = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        for p in (mock.patch.object(ipdeny, "ALLOWED_SCHEMES", ("http",)),  # local test server
                  mock.patch.object(ipdeny, "REQUEST_GAP", 0),
                  mock.patch.object(ipdeny.urllib.request, "getproxies", lambda: {})):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(ipdeny.close_connection)

    def get(self, path, **kw):
        return ipdeny.http_get_bytes(self.base + path, **kw)

    def test_ok_and_redirect(self):
        self.assertEqual(self.get("/ok"), b"1.2.3.0/24\n")
        self.assertEqual(self.get("/redirect"), b"1.2.3.0/24\n")

    def test_size_limit(self):
        with self.assertRaisesRegex(ipdeny.DownloadError, "larger than"):
            self.get("/big", limit=32 * 1024)
        self.assertEqual(len(self.get("/big", limit=1 << 20)), 64 * 1024)

    def test_deadline(self):
        with mock.patch.object(ipdeny, "DEADLINE", 0.5):
            with self.assertRaisesRegex(ipdeny.DownloadError, "took longer"):
                self.get("/drip")

    def test_deadline_covers_the_headers(self):
        for proxied in (False, True):
            start = time.monotonic()
            with mock.patch.object(ipdeny, "DEADLINE", 0.5):
                with self.assertRaisesRegex(ipdeny.DownloadError, "took longer", msg=proxied):
                    if proxied:  # the urllib path, used with a proxy
                        ipdeny._get_proxied(self.base + "/drip-headers", {}, 5, 1 << 20,
                                            time.monotonic() + 0.5)
                    else:
                        self.get("/drip-headers")
            self.assertLess(time.monotonic() - start, 3, proxied)

    def test_bad_redirects(self):
        with self.assertRaisesRegex(ipdeny.DownloadError, "refusing to download over file"):
            self.get("/to-file")
        with self.assertRaisesRegex(ipdeny.DownloadError, "too many redirects"):
            self.get("/loop")

    def test_only_https(self):
        with mock.patch.object(ipdeny, "ALLOWED_SCHEMES", ("https",)):
            with self.assertRaisesRegex(ipdeny.DownloadError, "over http"):
                self.get("/ok")


if __name__ == "__main__":
    unittest.main()
