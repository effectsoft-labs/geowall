import contextlib
import io
import os
import tempfile
import unittest

from geowall import firewall as fwm
from geowall import ipdeny, stats

IPT_L = """Chain geowall-input (1 references)
    pkts      bytes target     prot opt in     out     source               destination
     900    54000 RETURN     0    --  *      *       0.0.0.0/0            0.0.0.0/0            ctstate RELATED,ESTABLISHED
       2      120 LOG        0    --  *      *       0.0.0.0/0            0.0.0.0/0            match-set geowall4 src ! update-counters LOG flags 0 level 4
      40     2400 DROP       0    --  *      *       0.0.0.0/0            0.0.0.0/0            match-set geowall4 src
"""

IPSET_L = """Name: geowall4
Type: hash:net
Header: family inet hashsize 1024 maxelem 65536 counters bucketsize 12
Number of entries: 3
Members:
1.0.1.0/24 packets 30 bytes 1800
5.5.5.5 packets 10 bytes 600
9.9.0.0/16 packets 0 bytes 0
"""


class ParseTest(unittest.TestCase):
    def test_rule_counters_count_only_drop_and_reject(self):
        self.assertEqual(fwm.parse_rule_counters(IPT_L), [40, 2400])

    def test_set_counters_nonzero_with_host_prefix(self):
        self.assertEqual(fwm.parse_set_counters(IPSET_L, 4),
                         {"1.0.1.0/24": [30, 1800], "5.5.5.5/32": [10, 600]})


class FakeFirewall:
    def __init__(self):
        self.rules = {"host4": [40, 2400], "docker4": [5, 300]}
        self.sets = {4: {"1.0.1.0/24": [30, 1800], "5.5.5.5/32": [10, 600]}}
        self.zeroed = None

    def rule_counters(self):
        return {k: list(v) for k, v in self.rules.items()}

    def set_counters(self, f):
        return {k: list(v) for k, v in self.sets.get(f, {}).items()}

    def zero_counters(self, members):
        self.zeroed = members
        self.rules = {k: [0, 0] for k in self.rules}
        for f in members:
            self.sets[f] = {}


class FoldTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "stats.json")
        self.store = ipdeny.ZoneStore(self.dir.name, fetch=None)
        os.makedirs(os.path.dirname(self.store.zone_path("cn", 4)))
        with open(self.store.zone_path("cn", 4), "w") as fh:
            fh.write("1.0.1.0/24\n")

    def tearDown(self):
        self.dir.cleanup()

    def test_fold_saves_zeroes_and_accumulates(self):
        fw = FakeFirewall()
        stats.fold(fw, self.store, ["cn"], "block", path=self.path)
        self.assertEqual(fw.zeroed, {4: ["1.0.1.0/24", "5.5.5.5/32"]})
        # new traffic after the fold is added on top of the saved totals
        fw.rules["host4"] = [2, 100]
        data = stats.current(fw, self.store, ["cn"], "block", path=self.path)
        self.assertEqual(data["dropped"]["host4"], [42, 2500])
        self.assertEqual(data["countries"], {"cn": [30, 1800], stats.UNKNOWN: [10, 600]})
        s = stats.summarize(data)
        self.assertEqual(s["total"], [47, 2800])
        self.assertEqual(s["docker"], [5, 300])

    def test_members_of_every_set_are_zeroed(self):
        # geowall6 isn't reloaded once IPv6 is switched off: its counts must not be folded twice
        fw = FakeFirewall()
        fw.sets[6] = {"2001:db8::/32": [7, 700]}
        stats.fold(fw, self.store, ["cn"], "block", path=self.path)
        stats.fold(fw, self.store, ["cn"], "block", path=self.path)
        self.assertEqual(stats.load(self.path)["countries"][stats.UNKNOWN], [17, 1300])

    def test_save_comes_before_zeroing(self):
        fw = FakeFirewall()
        open(self.path, "w").close()
        with self.assertRaises(OSError):  # its directory is a file: the save fails
            stats.fold(fw, self.store, ["cn"], "block", path=os.path.join(self.path, "stats.json"))
        self.assertIsNone(fw.zeroed)  # the counts are still in the kernel

    def test_damaged_file_is_kept_aside(self):
        for text in ("{not json", "null", '{"dropped": {"host4": "lots"}}'):
            with open(self.path, "w") as fh:
                fh.write(text)
            with self.assertRaises(ValueError):
                stats.load(self.path)
            self.assertIsNone(stats.current(None, self.store, [], "block", path=self.path))
            with contextlib.redirect_stderr(io.StringIO()):
                stats.fold(FakeFirewall(), self.store, ["cn"], "block", path=self.path)
            with open(self.path + ".bad") as fh:
                self.assertEqual(fh.read(), text)
            self.assertEqual(stats.load(self.path)["dropped"]["host4"], [40, 2400])

    def test_allow_mode_has_no_country_numbers(self):
        fw = FakeFirewall()
        data, members = stats.live(fw, self.store, ["cn"], "allow")
        self.assertEqual((data["countries"], members), ({}, {}))
        self.assertEqual(data["dropped"]["host4"], [40, 2400])

    def test_no_file_and_no_firewall(self):
        self.assertIsNone(stats.current(None, self.store, [], "block", path=self.path))


if __name__ == "__main__":
    unittest.main()
