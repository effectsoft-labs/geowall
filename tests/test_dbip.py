import gzip
import ipaddress
import os
import tempfile
import unittest
from unittest import mock

from geowall import dbip
from geowall.ipdeny import HTTPStatusError

CSV = ("1.0.0.0,1.0.0.255,AU\n"
       "1.0.1.0,1.0.3.255,CN\n"
       "10.0.0.0,10.255.255.255,ZZ\n"
       "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,SE\n")
NOV = 1795000000  # 2026-11-18 UTC


def gz(text):
    return gzip.compress(text.encode())


class HelpersTest(unittest.TestCase):
    def test_range_to_cidrs_matches_ipaddress(self):
        for a, b in (("1.0.1.0", "1.0.3.255"), ("0.0.0.0", "0.255.255.255"),
                     ("5.5.5.5", "5.5.5.5"), ("10.0.0.3", "10.0.1.17")):
            s, e = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
            want = [(int(n.network_address), n.prefixlen) for n in
                    ipaddress.summarize_address_range(ipaddress.IPv4Address(a), ipaddress.IPv4Address(b))]
            self.assertEqual(list(dbip.range_to_cidrs(s, e, 32)), want)

    def test_month(self):
        self.assertEqual(dbip.month(0, NOV), "2026-11")
        self.assertEqual(dbip.month(-11, NOV), "2025-12")

    def test_split_csv(self):
        z = dbip.split_csv(gz(CSV), min_rows=1)
        self.assertEqual(z[("cn", 4)], ["1.0.1.0/24", "1.0.2.0/23"])
        self.assertEqual(z[("se", 6)], ["2001:db8::/32"])
        self.assertNotIn(("zz", 4), z)
        with self.assertRaises(ValueError):
            dbip.split_csv(gz(CSV))  # far too few rows for a real file

    def test_split_csv_refuses_what_no_real_file_is(self):
        bomb = gz("0.0.0.1,255.255.255.254,US\n" * 200)  # a few hundred bytes packed
        with mock.patch.object(dbip, "MAX_NETWORKS", 1000):
            with self.assertRaisesRegex(ValueError, "more networks than any real DB-IP file.*all: 10"):
                dbip.split_csv(bomb, min_rows=1)
        with mock.patch.object(dbip, "MAX_ROWS", 100):
            with self.assertRaisesRegex(ValueError, "more than 100 rows"):
                dbip.split_csv(bomb, min_rows=1)
        with mock.patch.object(dbip, "MAX_UNPACKED", 1 << 20):
            with self.assertRaisesRegex(ValueError, "unpacks to more than 1 MB"):
                dbip.split_csv(gz("x" * (2 << 20)), min_rows=1)  # one line, no newline
        with mock.patch.object(dbip, "MAX_COUNTRY_NETWORKS", 1000):  # all in one country
            with self.assertRaisesRegex(ValueError, "US IPv4"):
                dbip.split_csv(bomb, min_rows=1)
        with self.assertRaisesRegex(ValueError, "covers every address"):
            dbip.split_csv(gz(CSV + "0.0.0.0,255.255.255.255,CN\n"), min_rows=1)
        self.assertEqual(len(dbip.split_csv(gz(CSV), min_rows=1)), 3)  # the limits leave room

    def test_split_csv_skips_odd_codes_and_special_ipv6(self):
        z = dbip.split_csv(gz(CSV + "5.5.5.0,5.5.5.255,/x\n"
                                    "2001::,2001:0:ffff:ffff:ffff:ffff:ffff:ffff,US\n"   # Teredo
                                    "2002::,2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff,US\n"  # 6to4
                                    "2003::,2003:ff:ffff:ffff:ffff:ffff:ffff:ffff,DE\n"
                                    "8000::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,CH\n"), min_rows=1)
        self.assertFalse(any(code.startswith("/") for code, _ in z))
        self.assertNotIn(("us", 6), z)
        self.assertNotIn(("ch", 6), z)  # not global unicast
        self.assertEqual(z[("de", 6)], ["2003::/24"])


class StoreTest(unittest.TestCase):
    def setUp(self):
        sync = mock.patch.object(dbip.os, "sync", lambda: None)  # slow, and not under test
        sync.start()
        self.addCleanup(sync.stop)
        self.dir = tempfile.TemporaryDirectory()
        self.calls = []
        self.published = {"2026-10": gz(CSV)}

    def tearDown(self):
        self.dir.cleanup()

    def fetch(self, url):
        self.calls.append(url)
        m = url.rsplit("lite-", 1)[1][:7]
        if isinstance(self.published.get(m), Exception):
            raise self.published[m]
        if m not in self.published:
            raise HTTPStatusError(404, "Not Found")
        return self.published[m]

    def store(self):
        s = dbip.DbipStore(self.dir.name, fetch=self.fetch, now=lambda: NOV)
        s.min_rows = 1
        return s

    def test_falls_back_to_last_month_then_upgrades(self):
        s = self.store()
        self.assertEqual(s.fetch("cn", 4), (["1.0.1.0/24", "1.0.2.0/23"], "download"))
        self.assertEqual(s.data_month(), "2026-10")
        self.assertEqual(len(self.calls), 2)  # November 404, then October
        # within max_age nothing is requested
        self.store().index(4, max_age=3600)
        self.assertEqual(len(self.calls), 2)
        # the daily update looks for November again and installs it once published
        self.published["2026-11"] = gz(CSV.replace("CN", "JP"))
        s = self.store()
        self.assertEqual(s.fetch("jp", 4)[1], "download")
        self.assertIsNone(s.cached("cn", 4))
        self.assertEqual(s.data_month(), "2026-11")
        n = len(self.calls)
        self.assertEqual(self.store().fetch("jp", 4)[1], "cache")  # current month: no request
        self.assertEqual(len(self.calls), n)

    def test_failed_download_keeps_data_and_warns_once(self):
        self.store().index(4)
        self.published["2026-11"] = OSError("timed out")
        s = self.store()
        self.assertEqual(s.fetch("cn", 4)[1], "cache")
        self.assertEqual(s.notes(), ["DB-IP download failed: timed out; using data from 2026-10"])

    def test_month_is_stored_with_the_data(self):
        s = self.store()
        s.index(4)
        self.assertTrue(os.path.exists(os.path.join(s.state_dir, "zones", "month.txt")))
        self.assertEqual(sorted(os.listdir(s.state_dir)), [".lock", "checked", "zones"])

    def test_refresh_downloads_the_current_month_again(self):
        self.store().index(4)
        n = len(self.calls)
        s = self.store()
        s.force = True
        self.assertEqual(s.fetch("cn", 4)[1], "download")
        self.assertGreater(len(self.calls), n)

    def test_recovers_from_a_crash_between_renames(self):
        s = self.store()
        s.index(4)
        os.rename(os.path.join(s.state_dir, "zones"), os.path.join(s.state_dir, "zones.old"))
        self.published.clear()  # offline: only the recovered data can answer
        self.assertEqual(self.store().fetch("cn", 4)[0], ["1.0.1.0/24", "1.0.2.0/23"])

    def test_corrupt_download_is_a_note_not_a_crash(self):
        data = bytearray(gz(CSV * 50))
        data[len(data) // 2] ^= 0xFF
        self.published = {"2026-11": bytes(data)}
        s = self.store()
        self.assertIsNone(s.index(4))
        self.assertTrue(s.notes()[0].startswith("DB-IP data not updated"), s.notes())

    def test_no_data_at_all(self):
        self.published.clear()
        s = self.store()
        self.assertIsNone(s.index(4))
        self.assertEqual(s.fetch("cn", 4)[0], None)
        self.assertFalse(os.path.exists(s.zone_path("cn", 4)))


if __name__ == "__main__":
    unittest.main()
