import json
import os
import tempfile
import unittest
from unittest import mock

from geowall import config
from geowall import whitelist as wl
from geowall.whitelist import ListError, Whitelist

# The shapes of the two lists that prompted this feature.
EASYCRON = {"ipv4": ["198.27.83.222", "192.99.21.124"],
            "ipv6": ["2607:5300:60:24de::", "2607:5300:60:467c::"]}
OHDEAR = [{"ipv4": "45.32.146.84", "ipv6": "2001:19f0:6801:5f3:5400:1ff:fe38:3572",
           "location": "Paris, France", "provider": "vultr"},
          {"ipv4": "139.59.61.47", "ipv6": "", "location": "Bangalore, India", "provider": "do"}]


class SelectTest(unittest.TestCase):
    def test_easycron_shape(self):
        self.assertEqual(wl.select(EASYCRON, ["ipv4", "ipv6"]),
                         EASYCRON["ipv4"] + EASYCRON["ipv6"])

    def test_ohdear_shape(self):
        self.assertEqual(wl.select(OHDEAR, ["[].ipv4"]), ["45.32.146.84", "139.59.61.47"])

    def test_nested_objects_and_missing_keys(self):
        doc = {"prefixes": [{"ip_prefix": "3.5.140.0/22"}, {"other": 1}],
               "regions": {"eu": {"ips": ["1.2.3.4"]}, "us": {"ips": ["5.6.7.8"]}}}
        self.assertEqual(wl.select(doc, ["prefixes[].ip_prefix"]), ["3.5.140.0/22"])
        self.assertEqual(wl.select(doc, ["regions[].ips"]), ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(wl.select(doc, ["nothing.here", "prefixes.ip_prefix"]), [])

    def test_filters(self):
        aws = {"prefixes": [{"ip_prefix": "3.5.140.0/22", "service": "EC2"},
                            {"ip_prefix": "15.177.0.0/18", "service": "ROUTE53_HEALTHCHECKS"}],
               "ipv6_prefixes": [{"ipv6_prefix": "2600:1f14::/35", "service": "EC2"}]}
        self.assertEqual(wl.select(aws, ["prefixes[service=ROUTE53_HEALTHCHECKS].ip_prefix",
                                         "ipv6_prefixes[service=ROUTE53_HEALTHCHECKS].ipv6_prefix"]),
                         ["15.177.0.0/18"])
        doc = {"items": [{"cidr": "1.1.1.0/24", "direction": ["egress", "ingress"], "n": 1, "on": True},
                         {"cidr": "2.2.2.0/24", "direction": ["ingress"], "n": 2, "on": False},
                         "not an object"],
               "tags": {"a": {"name": "Azure.West Europe", "ips": ["3.3.3.3"]},
                        "b": {"name": "Other", "ips": ["4.4.4.4"]}}}
        self.assertEqual(wl.select(doc, ["items[direction=egress].cidr"]), ["1.1.1.0/24"])
        self.assertEqual(wl.select(doc, ["items[n=2].cidr", "items[on=true].cidr"]),
                         ["2.2.2.0/24", "1.1.1.0/24"])
        self.assertEqual(wl.select(doc, ["tags[ name = Azure.West Europe ].ips"]), ["3.3.3.3"])
        self.assertEqual(wl.select(doc, ["items[nokey=x].cidr", "items[n=1.0].cidr"]), [])

    def test_bad_paths(self):
        for p in ("", "a[", "a]b", "a[0]", "a..b", "a[=x]", "a[k=v", "a[k=v]]",
                  "a[k=" + " " * 50000, "a[" + " " * 50000 + "k" * 50000):  # no backtracking blow-up
            with self.assertRaises(ValueError, msg=p):
                wl._parse_path(p)


class ParseTest(unittest.TestCase):
    def test_easycron_ipv6_prefix(self):
        nets, skipped = wl.extract(Whitelist("easycron", "https://x", select=["ipv4", "ipv6"],
                                             ipv6_prefix=64), json.dumps(EASYCRON).encode())
        self.assertEqual(nets, ["198.27.83.222/32", "192.99.21.124/32",
                                "2607:5300:60:24de::/64", "2607:5300:60:467c::/64"])
        self.assertEqual(skipped, 0)

    def test_empty_fields_are_not_errors_but_junk_is_counted(self):
        nets, skipped = wl.parse_entries(["45.32.146.84", "", None, "Paris", 42, "10.9.0.0/24 "])
        self.assertEqual(nets, ["45.32.146.84/32", "10.9.0.0/24"])
        self.assertEqual(skipped, 2)

    def test_text_format(self):
        text = b"# UptimeRobot\n69.162.124.226\n\n2607:ff68:107::3  # comment\n"
        nets, _ = wl.extract(Whitelist("t", "https://x", format="text"), text)
        self.assertEqual(nets, ["69.162.124.226/32", "2607:ff68:107::3/128"])

    def test_refuses_lists_that_whitelist_too_much(self):
        for values in (["1.2.3.4", "0.0.0.0/0"], ["::/0"], ["1.2.3.4/0"], ["0.0.0.0/1", "128.0.0.0/1"],
                       ["2000::/3"], ["2a00::/27"], [], ["nonsense"], ["10.0.0.0/15"],
                       ["2a01:4f8::/29"], ["2001:db8::/47"],  # a hosting provider's IPv6
                       ["10.%d.%d.1" % (i // 256, i % 256) for i in range(wl.MAX_ENTRIES + 1)]):
            with self.assertRaises(ListError, msg=values[:3]):
                wl.parse_entries(values)
        wl.parse_entries(["10.0.0.0/16", "2001:db8::/48"])
        wl.parse_entries(["10.0.0.0/8"], max_ipv4=1 << 24)  # with max_ipv4 raised
        wl.parse_entries(["2a0a:a440::/29", "2606:50c0::/32"], max_ipv6=1 << 101)  # GitHub, /27

    def test_injection_and_zone_ids_are_not_addresses(self):
        # ipaddress accepts zone ids since Python 3.9 and keeps the text after %
        payload = "fe80::1%lo\nadd geowall-trust4 0.0.0.0-127.255.255.255 -exist"
        nets, skipped = wl.parse_entries(["203.0.113.5", payload, "fe80::1%eth0", " 1.2.3.4 x"])
        self.assertEqual((nets, skipped), (["203.0.113.5/32"], 3))

    def test_ipv4_written_as_ipv6_is_not_an_ipv6_network(self):
        # each of these stands for IPv4 addresses, but would count as little IPv6
        nets, skipped = wl.parse_entries(["::ffff:0:0/96", "64:ff9b::/96", "::/96", "2002::/16",
                                          "2001::1", "2001:db8::1"], max_ipv6=1 << 112)
        self.assertEqual((nets, skipped), (["2001:db8::1/128"], 5))

    def test_huge_numbers_are_not_parsed(self):
        doc = '{"n": %s, "items": [{"v": 1, "ip": "192.0.2.1"}]}' % ("9" * 200000)
        w = Whitelist("x", "https://x", select=["items[v=1].ip"])
        self.assertEqual(wl.extract(w, doc.encode())[0], ["192.0.2.1/32"])

    def test_bad_documents(self):
        w = Whitelist("x", "https://x", select=["ipv4"])
        for data in (b"<html>503</html>", b"\xff\xfe", b'{"ipv6": ["::1"]}'):
            with self.assertRaises(ListError, msg=data):
                wl.extract(w, data)


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.dir.name, name), "w") as fh:
            fh.write(text)

    def test_examples_load(self):
        examples = os.path.join(os.path.dirname(__file__), "..", "examples", "whitelists")
        # CI runs this as root over a checkout another uid owns; ownership has its own test
        with mock.patch.object(config.os, "geteuid", return_value=1000):
            lists = {w.name: w for w in wl.load_dir(examples)}
        self.assertEqual(list(lists), [
            "aws-route53-health", "bingbot", "cloudflare", "easycron", "github-hooks", "googlebot",
            "ohdear", "pingdom", "pingdom-ipv6", "stripe-webhooks", "uptimerobot"])
        self.assertEqual(lists["easycron"].ipv6_prefix, 64)
        self.assertEqual(lists["ohdear"].select, ["[].ipv4", "[].ipv6"])
        self.assertEqual(lists["aws-route53-health"].select, [
            "prefixes[service=ROUTE53_HEALTHCHECKS].ip_prefix",
            "ipv6_prefixes[service=ROUTE53_HEALTHCHECKS].ipv6_prefix"])
        self.assertEqual(lists["cloudflare"].max_ipv4, 2000000)
        self.assertEqual(lists["cloudflare"].max_ipv6, 1 << 101)
        self.assertEqual(lists["github-hooks"].max_ipv6, 1 << 101)
        self.assertTrue(all(w.ports for w in lists.values()))  # none opens every port

    def test_ports(self):
        self.write("p.conf", "[whitelist]\nurl = https://a.example\nformat = text\n"
                             "ports = 443/TCP, 80 ping\n  53/udp, 80\n")
        w = wl.load_dir(self.dir.name)[0]
        self.assertEqual(w.ports, ["443/tcp", "80", "ping", "53/udp"])
        self.assertEqual(w.ports_label(), "443/tcp, 80, ping, 53/udp")
        self.assertEqual(w.port_specs(4), ["tcp:443", "tcp:80", "udp:80", "icmp:8/0", "udp:53"])
        self.assertEqual(w.port_specs(6)[3], "icmpv6:128/0")
        self.assertEqual(w.port_entries(["192.0.2.0/24", "2001:db8::1/128"]), {
            4: ["192.0.2.0/24," + p for p in w.port_specs(4)],
            6: ["2001:db8::1/128," + p for p in w.port_specs(6)]})
        # ports don't change what is downloaded: the cached copy stays valid
        self.assertEqual(w.fingerprint(), Whitelist("p", "https://a.example", format="text").fingerprint())
        # a snapshot written before `ports` existed means every port
        self.assertEqual(wl.loads('[{"name": "a", "url": "https://a.example", "format": "text"}]')[0]
                         .ports_label(), "all ports")
        for bad in ("0", "65536", "80/sctp", "http", "8000-8010", "80:tcp",
                    ", ".join(str(n) for n in range(1, 17))):
            self.write("p.conf", "[whitelist]\nurl = https://a.example\nformat = text\nports = %s\n" % bad)
            with self.assertRaisesRegex(ValueError, "p\\.conf: .*ports", msg=bad):
                wl.load_dir(self.dir.name)

    def test_max_ipv4(self):
        self.write("big.conf", "[whitelist]\nurl = https://a.example\nformat = text\nmax_ipv4 = 16_777_216\n")
        self.assertEqual(wl.load_dir(self.dir.name)[0].max_ipv4, 1 << 24)
        self.write("big.conf", "[whitelist]\nurl = https://a.example\nformat = text\n"
                               "max_ipv4 = /11\nmax_ipv6 = /27\n")
        w = wl.load_dir(self.dir.name)[0]
        self.assertEqual((w.max_ipv4, w.max_ipv6), (1 << 21, 1 << 101))
        for bad in ("max_ipv4 = 1e9", "max_ipv4 = /7", "max_ipv6 = /23", "max_ipv6 = /129",
                    "max_ipv6 = -1", "max_ipv4 = 0"):
            self.write("big.conf", "[whitelist]\nurl = https://a.example\nformat = text\n%s\n" % bad)
            with self.assertRaisesRegex(ValueError, "big\\.conf: .*max_ipv", msg=bad):
                wl.load_dir(self.dir.name)

    def test_only_conf_files_sorted(self):
        self.write("b.conf", "[whitelist]\nurl = https://b.example/ips.json ; comment\nselect = ips\n")
        self.write("a.conf", "[whitelist]\nurl = file:///etc/a.txt\nformat = text\n")
        self.write("c.conf.off", "garbage")
        lists = wl.load_dir(self.dir.name)
        self.assertEqual([(w.name, w.url) for w in lists],
                         [("a", "file:///etc/a.txt"), ("b", "https://b.example/ips.json")])
        self.assertEqual(wl.loads(wl.dumps(lists)), lists)
        self.assertEqual(wl.load_dir(os.path.join(self.dir.name, "missing")), [])

    def test_root_refuses_a_directory_another_user_owns(self):
        # `sudo geowall -c /tmp/x.conf` must not load /tmp/whitelists/ planted by someone else
        self.write("a.conf", "[whitelist]\nurl = https://a.example\nformat = text\n")
        mine = os.stat(self.dir.name).st_uid
        with mock.patch.object(config.os, "geteuid", return_value=0), \
                mock.patch.dict(os.environ, {"SUDO_UID": str(mine + 1)}):
            if mine != 0:
                with self.assertRaisesRegex(ValueError, "refusing to use it as root"):
                    wl.load_dir(self.dir.name)
        with mock.patch.object(config.os, "geteuid", return_value=0), \
                mock.patch.dict(os.environ, {"SUDO_UID": str(mine)}):
            self.assertEqual(len(wl.load_dir(self.dir.name)), 1)

    def test_bad_files_name_the_file(self):
        for name, text in (("x.conf", "[whitelist]\nurl = http://plain.example/ips.json\nselect = a\n"),
                           ("x.conf", "[whitelist]\nurl = https://a.example\n"),   # json needs select
                           ("x.conf", "[whitelist]\nurl = https://a.example\nselect = a\nsellect = b\n"),
                           ("x.conf", "[whitelist]\nselect = a\n"),
                           ("x.conf", "[whitelist]\nurl = https://a.example\nselect = a[\n"),
                           ("x.conf", "[whitelist]\nurl = https://a.example\nselect = a\nipv6_prefix = 0\n"),
                           ("Bad Name.conf", "[whitelist]\nurl = https://a.example\nselect = a\n"),
                           ("x.conf", "url = https://a.example\n")):
            for f in os.listdir(self.dir.name):
                os.unlink(os.path.join(self.dir.name, f))
            self.write(name, text)
            with self.assertRaisesRegex(ValueError, "\\.conf: ", msg=text):
                wl.load_dir(self.dir.name)


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.response = json.dumps(EASYCRON).encode()
        self.calls = 0
        self.now = 1000000.0
        self.wl = Whitelist("easycron", "https://www.easycron.com/ips.json",
                            select=["ipv4", "ipv6"], ipv6_prefix=64)

    def tearDown(self):
        self.dir.cleanup()

    def fetch(self, url):
        self.calls += 1
        if isinstance(self.response, Exception):
            raise self.response
        return self.response

    def store(self):
        return wl.WhitelistStore(self.dir.name, fetch=self.fetch, now=lambda: self.now)

    def test_download_cache_and_fallbacks(self):
        r = self.store().fetch(self.wl)
        self.assertEqual((len(r.nets), r.source, r.warning), (4, "download", None))
        # a fresh cache is reused; offline (boot) only reads the cache
        r = self.store().fetch(self.wl, max_age=3600)
        self.assertEqual((r.source, self.calls), ("cache", 1))
        self.assertEqual(self.store().fetch(self.wl, offline=True).nets, r.nets)
        # failed or suspicious downloads keep the cached copy
        for bad in (OSError("timed out"), b"[]", json.dumps({"ipv4": ["0.0.0.0/0"]}).encode()):
            self.response = bad
            r = self.store().fetch(self.wl)
            self.assertEqual((len(r.nets), r.source), (4, "cache"), bad)
            self.assertIn("using the cached copy", r.warning)

    def test_previewing_an_edit_keeps_the_applied_copy(self):
        self.store().fetch(self.wl)  # applied
        edited = Whitelist("easycron", "https://www.easycron.com/ips.json",
                           select=["ipv4"], ipv6_prefix=64)
        self.response = json.dumps({"ipv4": ["203.0.113.1"]}).encode()
        self.store().fetch(edited)  # `geowall whitelists` after editing the file
        self.assertEqual(len(self.store().fetch(self.wl, offline=True).nets), 4)  # boot
        self.store().prune([self.wl])
        self.assertEqual(len(os.listdir(os.path.join(self.dir.name, "whitelists"))), 1)
        self.assertIsNone(self.store().cached(edited))

    def test_cached_copy_is_checked_against_the_current_limits(self):
        github = Whitelist("gh", "https://api.github.com/meta", select=["hooks"], max_ipv6=1 << 101)
        self.response = json.dumps({"hooks": ["192.30.252.0/22", "2a0a:a440::/29"]}).encode()
        self.store().fetch(github)
        self.assertIsNotNone(self.store().cached(github))
        lowered = Whitelist("gh", "https://api.github.com/meta", select=["hooks"])  # same cache file
        self.assertEqual(self.store().path(lowered), self.store().path(github))
        self.assertIsNone(self.store().cached(lowered))

    def test_cache_of_another_definition_is_not_used(self):
        self.store().fetch(self.wl)
        other = Whitelist("easycron", "https://elsewhere.example/ips.json", select=["ipv4"])
        self.response = OSError("offline")
        r = self.store().fetch(other)
        self.assertIsNone(r.nets)
        self.assertIn("download failed", r.warning)

    def test_file_url(self):
        path = os.path.join(self.dir.name, "ips.txt")
        with open(path, "w") as fh:
            fh.write("198.51.100.7\n")
        w = Whitelist("local", "file://" + path, format="text")
        r = wl.WhitelistStore(self.dir.name).fetch(w)
        self.assertEqual(r.nets, ["198.51.100.7/32"])


if __name__ == "__main__":
    unittest.main()
