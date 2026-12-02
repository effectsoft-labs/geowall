import os
import tempfile
import unittest

from geowall import check
from geowall.config import Config

ZONES = {"cn": ["1.0.1.0/24", "5.5.5.5/32"], "ro": ["185.65.134.0/24"],
         "se": ["2001:db8::/32"]}


def find(ip, codes):
    return [c for c in codes if check.zone_contains(PATHS[c], ip)]


class CheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        global PATHS
        PATHS = {}
        for code, nets in ZONES.items():
            PATHS[code] = os.path.join(cls.dir.name, code + ".zone")
            with open(PATHS[code], "w") as fh:
                fh.write("\n".join(nets) + "\n")

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def explain(self, ip, whitelisted=(), **kw):
        cfg = Config(**kw)
        cfg.validate()
        return check.explain(check.parse_ip(ip), cfg, find, other_codes=list(ZONES),
                             whitelisted=whitelisted)

    def test_zone_contains(self):
        p = PATHS["cn"]
        self.assertTrue(check.zone_contains(p, check.parse_ip("1.0.1.200")))
        self.assertTrue(check.zone_contains(p, check.parse_ip("5.5.5.5")))
        self.assertFalse(check.zone_contains(p, check.parse_ip("1.0.2.1")))
        self.assertFalse(check.zone_contains("/nonexistent", check.parse_ip("1.0.1.1")))

    def test_block_mode(self):
        blocked, reason, hits = self.explain("1.0.1.9", countries=["cn"])
        self.assertEqual((blocked, hits), (True, ["cn"]))
        self.assertIn("CN China", reason)
        blocked, reason, _ = self.explain("185.65.134.7", countries=["cn"])
        self.assertFalse(blocked)
        self.assertIn("ipdeny lists it as RO Romania", reason)

    def test_allow_mode(self):
        self.assertFalse(self.explain("1.0.1.9", mode="allow", countries=["cn"])[0])
        self.assertTrue(self.explain("8.8.8.8", mode="allow", countries=["cn"])[0])

    def test_rule_order_exemptions(self):
        self.assertIn("local network", self.explain("192.168.1.5", mode="allow", countries=["cn"])[1])
        r = self.explain("1.0.1.9", countries=["cn"], trusted=["1.0.1.0/28"])
        self.assertEqual((r[0], r[1]), (False, "trusted (1.0.1.0/28)"))
        r = self.explain("2001:db8::1", countries=["se"], ipv6=False)
        self.assertEqual((r[0], r[1]), (False, "IPv6 is not filtered (ipv6 = no)"))
        self.assertTrue(self.explain("::ffff:1.0.1.9", countries=["cn"])[0])  # v4-mapped

    def test_whitelisted(self):
        lists = [("ohdear", ["45.32.146.84/32"]), ("easycron", ["1.0.1.0/24", "2607:5300:60:24de::/64"])]
        r = self.explain("1.0.1.9", countries=["cn"], whitelisted=lists)
        self.assertEqual((r[0], r[1]), (False, "whitelisted by easycron (1.0.1.0/24)"))
        r = self.explain("1.0.1.9", countries=["cn"], trusted=["1.0.1.9"], whitelisted=lists)
        self.assertEqual(r[1], "trusted (1.0.1.9/32)")  # same set; the config is named first
        r = self.explain("2607:5300:60:24de::17", mode="allow", countries=["cn"], whitelisted=lists)
        self.assertEqual(r[0], False)

    def test_port_exceptions(self):
        lists = [("web", ["1.0.1.0/24"], ["80", "443/tcp"]), ("ping", ["1.0.0.0/8"], ["ping"])]
        self.assertEqual(check.port_exceptions(check.parse_ip("1.0.1.9"), lists), [
            "except on 80, 443/tcp: whitelisted by web (1.0.1.0/24)",
            "except on ping: whitelisted by ping (1.0.0.0/8)"])
        self.assertEqual(check.port_exceptions(check.parse_ip("2.0.0.1"), lists), [])


if __name__ == "__main__":
    unittest.main()
