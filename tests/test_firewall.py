import io
import unittest
from unittest import mock

from geowall import cli, firewall as fwm
from geowall.config import Config

UFW_BEFORE = """# rules.before
*filter
:ufw-before-input - [0:0]
:ufw-before-output - [0:0]
:ufw-before-forward - [0:0]
:ufw-not-local - [0:0]
# End required lines

# allow all on loopback
-A ufw-before-input -i lo -j ACCEPT
COMMIT
"""


class FakeRunner(fwm.Runner):
    """Records commands; probes succeed when their args match a prefix in `present`."""

    def __init__(self, present=(), files=None):
        super().__init__(dry_run=False, out=io.StringIO())
        self.present = [tuple(p) for p in present]
        self.calls = []
        self.files = dict(files or {})

    def run(self, args, input=None, check=True):
        self.calls.append((tuple(args), input))
        return mock.Mock(returncode=0, stdout="", stderr="")

    def output(self, args):
        args = tuple(args)
        for p in self.present:
            if args[:len(p)] == p:
                return "Number of entries: 3\n"
        return None

    def read_file(self, path):
        return self.files.get(path)

    def write_file(self, path, content):
        self.calls.append((("write", path), content))
        self.files[path] = content

    def cmds(self):
        return [c for c, _ in self.calls]


class BuilderTest(unittest.TestCase):
    def test_block_rules(self):
        rules = fwm.rule_lines("geowall-input", 4, Config(mode="block", log=True))
        self.assertEqual(rules[0], "-A geowall-input -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
        self.assertIn("-A geowall-input -m set --match-set geowall-trust4 src -j RETURN", rules)
        self.assertIn('LOG --log-prefix "[GEOWALL] "', rules[-2])
        self.assertEqual(rules[-1], "-A geowall-input -m set --match-set geowall4 src -j DROP")

    def test_allow_rules_v6_forward(self):
        rules = fwm.rule_lines("geowall-fwd", 6, Config(mode="allow", action="REJECT"), forward=True)
        self.assertNotIn("-A geowall-fwd -i lo -j RETURN", rules)
        self.assertIn("-A geowall-fwd -s fe80::/10 -j RETURN", rules)
        self.assertEqual(rules[-2:], ["-A geowall-fwd -m set --match-set geowall6 src -j RETURN",
                                      "-A geowall-fwd -j REJECT"])

    def test_ipv6_neighbour_discovery_passes_on_input_only(self):
        nd = "-A geowall-input -p ipv6-icmp -m icmp6 --icmpv6-type 136 -m hl --hl-eq 255 -j RETURN"
        allow = Config(mode="allow")
        self.assertIn(nd, fwm.rule_lines("geowall-input", 6, allow))
        self.assertFalse(any("icmp6" in r for r in fwm.rule_lines("geowall-input", 4, allow)))
        self.assertFalse(any("icmp6" in r for r in fwm.rule_lines("geowall-fwd", 6, allow, forward=True)))

    def test_unpaired_markers_raise_instead_of_truncating(self):
        installed = fwm.insert_block(UFW_BEFORE, fwm.ufw_block(4, []))
        no_end = "\n".join(ln for ln in installed.splitlines() if not ln.startswith("# END"))
        no_begin = "\n".join(ln for ln in installed.splitlines() if not ln.startswith("# BEGIN"))
        for text in (no_end, no_begin, no_end + "\n" + installed):  # last: nested BEGIN
            with self.assertRaises(fwm.FirewallError):
                fwm.strip_block(text)

    def test_ipset_script_refuses_anything_but_networks(self):
        for bad in ("fe80::1%lo", "1.2.3.0/24\nflush geowall4", "1.2.3.4", "-exist"):
            with self.assertRaises(fwm.FirewallError, msg=bad):
                fwm.ipset_swap_script("geowall-trust6", 6, ["::2/128", bad])

    def test_port_set_rule_comes_after_trusted_and_before_countries(self):
        rules = fwm.rule_lines("geowall-input", 4, Config(mode="block"))
        port_rule = "-A geowall-input -m set --match-set geowall-ports4 src,dst -j RETURN"
        trust_rule = "-A geowall-input -m set --match-set geowall-trust4 src -j RETURN"
        self.assertEqual(rules.index(port_rule), rules.index(trust_rule) + 1)
        self.assertIn("-A geowall-fwd -m set --match-set geowall-ports6 src,dst -j RETURN",
                      fwm.rule_lines("geowall-fwd", 6, Config(mode="allow"), forward=True))

    def test_port_set_script_and_its_gate(self):
        script = fwm.ipset_swap_script("geowall-ports6", 6, ["2001:db8::/32,tcp:443",
                                                             "2001:db8::/32,icmpv6:128/0"], ports=True)
        self.assertEqual(script.splitlines()[:3], [
            "create geowall-ports6-tmp hash:net,port family inet6 maxelem 65536",
            "add geowall-ports6-tmp 2001:db8::/32,tcp:443 -exist",
            "add geowall-ports6-tmp 2001:db8::/32,icmpv6:128/0 -exist"])
        for bad in ("1.2.3.0/24", "1.2.3.0/24,tcp:443\nflush geowall4", "1.2.3.0/24,sctp:1",
                    "1.2.3.0/24,tcp:443 -exist", "1.2.3.0/24,icmp:0/0"):
            with self.assertRaises(fwm.FirewallError, msg=bad):
                fwm.ipset_swap_script("geowall-ports4", 4, [bad], ports=True)
        with self.assertRaises(fwm.FirewallError):  # not a network set entry either
            fwm.ipset_swap_script("geowall-trust4", 4, ["1.2.3.0/24,tcp:443"])

    def test_ipset_script(self):
        script = fwm.ipset_swap_script("geowall4", 4, ["1.2.3.0/24", "5.6.0.0/16"])
        self.assertEqual(script.splitlines(), [
            "create geowall4-tmp hash:net family inet maxelem 65536",
            "add geowall4-tmp 1.2.3.0/24 -exist",
            "add geowall4-tmp 5.6.0.0/16 -exist",
            "swap geowall4-tmp geowall4",
            "destroy geowall4-tmp"])
        self.assertEqual(fwm.maxelem_for(100000), 131072)

    def test_ufw_block_insert_is_idempotent_and_removable(self):
        block = fwm.ufw_block(4, ["-A geowall-input -j RETURN"])
        once = fwm.insert_block(UFW_BEFORE, block)
        lines = once.splitlines()
        self.assertEqual(lines.index(fwm.BEGIN) + len(block), lines.index("# End required lines"))
        self.assertIn("-A ufw-before-input -j geowall-input", lines)
        self.assertEqual(fwm.insert_block(once, block), once)
        self.assertEqual(fwm.strip_block(once), UFW_BEFORE)

    def test_insert_without_marker(self):
        text = "*filter\n:ufw6-before-input - [0:0]\n-A ufw6-before-input -j ACCEPT\nCOMMIT\n"
        out = fwm.insert_block(text, fwm.ufw_block(6, [])).splitlines()
        self.assertEqual(out[2], fwm.BEGIN)
        with self.assertRaises(fwm.FirewallError):
            fwm.insert_block("nothing here\n", [])


class FirewallTest(unittest.TestCase):
    def test_iptables_apply_hooks_input_once(self):
        r = FakeRunner()
        fw = fwm.Firewall(r, "iptables", [4])
        cfg = Config(countries=["cn"])
        fw.load_sets({4: ["1.0.1.0/24"]}, {4: []}, {4: ["203.0.113.0/24,tcp:443"]})
        fw.sync_rules(cfg)
        cmds = r.cmds()
        self.assertIn(("ipset", "create", "geowall4", "hash:net", "family", "inet", "maxelem", "65536",
                       "counters"), cmds)
        self.assertIn(("ipset", "create", "geowall-ports6", "hash:net,port", "family", "inet6",
                       "maxelem", "65536"), cmds)
        self.assertTrue(any(c == ("ipset", "restore") and "add geowall-ports4-tmp 203.0.113.0/24,tcp:443"
                            in (i or "") for c, i in r.calls))
        self.assertIn(("iptables-restore", "-w", "--noflush"), cmds)
        self.assertIn(("iptables", "-w", "-I", "INPUT", "1", "-j", "geowall-input"), cmds)
        # second run with hook present does not insert again
        r2 = FakeRunner(present=[("iptables", "-w", "-C", "INPUT", "-j", "geowall-input"),
                                 ("ipset", "list")])
        fwm.Firewall(r2, "iptables", [4]).sync_rules(cfg)
        self.assertNotIn(("iptables", "-w", "-I", "INPUT", "1", "-j", "geowall-input"), r2.cmds())

    def test_docker_hook_when_chain_exists(self):
        r = FakeRunner(present=[("iptables", "-w", "-S", "DOCKER-USER")])
        fwm.Firewall(r, "iptables", [4]).sync_rules(Config())
        self.assertIn(("iptables", "-w", "-I", "DOCKER-USER", "1", "-m", "conntrack",
                       "--ctstate", "DNAT", "-j", "geowall-fwd"), r.cmds())

    def test_ufw_backend_writes_block_and_reloads(self):
        r = FakeRunner(files={fwm.UFW_RULES[4]: UFW_BEFORE, fwm.UFW_RULES[6]: UFW_BEFORE})
        with mock.patch.object(fwm, "ufw_enabled", return_value=True):
            fwm.Firewall(r, "ufw", [4, 6]).sync_rules(Config())
        self.assertIn(fwm.BEGIN, r.files[fwm.UFW_RULES[4]])
        self.assertIn("-A ufw6-before-input -j geowall-input", r.files[fwm.UFW_RULES[6]])
        self.assertIn(("ufw", "reload"), r.cmds())
        self.assertNotIn(("iptables", "-w", "-I", "INPUT", "1", "-j", "geowall-input"), r.cmds())

    def test_unreadable_ufw_rules(self):
        """before.rules is 0640 root: a non-root dry run previews, a real run says why."""
        def denied(path):
            raise PermissionError(13, "Permission denied", path)

        r = FakeRunner()
        r.read_file = denied
        r.dry_run = True
        with mock.patch.object(fwm, "ufw_enabled", return_value=True):
            fwm.Firewall(r, "ufw", [4]).sync_rules(Config(countries=["cn"]))
        self.assertIn("-A ufw-before-input -j geowall-input", r.out.getvalue())
        self.assertIn(("ufw", "reload"), r.cmds())

        r.dry_run = False
        with self.assertRaisesRegex(fwm.FirewallError, "permission denied"):
            fwm.Firewall(r, "ufw", [4]).sync_rules(Config(countries=["cn"]))

    def test_disabled_removes_ufw_block(self):
        installed = fwm.insert_block(UFW_BEFORE, fwm.ufw_block(4, []))
        r = FakeRunner(files={fwm.UFW_RULES[4]: installed, fwm.UFW_RULES[6]: UFW_BEFORE})
        fwm.Firewall(r, "ufw", [4]).sync_rules(Config(), enabled=False, reload=False)
        self.assertEqual(r.files[fwm.UFW_RULES[4]], UFW_BEFORE)
        self.assertNotIn(("ufw", "reload"), r.cmds())


class LockoutTest(unittest.TestCase):
    entries = {4: ["198.51.100.0/24"], 6: ["2001:db8::/32"]}

    def test_block_mode(self):
        cfg = Config(mode="block")
        self.assertTrue(cli.would_drop("198.51.100.9", cfg, self.entries, {}, [4, 6]))
        self.assertFalse(cli.would_drop("203.0.113.1", cfg, self.entries, {}, [4, 6]))
        self.assertFalse(cli.would_drop("198.51.100.9", cfg, self.entries,
                                        {4: ["198.51.100.9/32"]}, [4, 6]))

    def test_allow_mode(self):
        cfg = Config(mode="allow")
        self.assertFalse(cli.would_drop("198.51.100.9", cfg, self.entries, {}, [4]))
        self.assertTrue(cli.would_drop("203.0.113.1", cfg, self.entries, {}, [4]))
        self.assertFalse(cli.would_drop("192.168.1.5", cfg, self.entries, {}, [4]))
        self.assertFalse(cli.would_drop("2001:db9::1", cfg, self.entries, {}, [4]))  # v6 not filtered
        self.assertTrue(cli.would_drop("::ffff:203.0.113.1", cfg, self.entries, {}, [4]))



class DetectBackendTest(unittest.TestCase):
    def conf(self, text):
        import tempfile
        fh = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
        fh.write(text)
        fh.close()
        self.addCleanup(lambda: __import__("os").unlink(fh.name))
        return fh.name

    def test_ufw_enabled_reads_config(self):
        with mock.patch.object(fwm.shutil, "which", return_value="/usr/sbin/ufw"):
            self.assertTrue(fwm.ufw_enabled(self.conf("# comment\nENABLED=yes\n")))
            self.assertFalse(fwm.ufw_enabled(self.conf("ENABLED=no\n")))
            self.assertFalse(fwm.ufw_enabled("/nonexistent/ufw.conf"))
        with mock.patch.object(fwm.shutil, "which", return_value=None):
            self.assertFalse(fwm.ufw_enabled(self.conf("ENABLED=yes\n")))

    def test_auto_resolves_and_explicit_wins(self):
        with mock.patch.object(fwm, "ufw_enabled", return_value=True):
            self.assertEqual(fwm.detect_backend("auto"), "ufw")
            self.assertEqual(fwm.detect_backend("iptables"), "iptables")
        with mock.patch.object(fwm, "ufw_enabled", return_value=False):
            self.assertEqual(fwm.detect_backend("auto"), "iptables")
            self.assertEqual(fwm.detect_backend("ufw"), "ufw")

if __name__ == "__main__":
    unittest.main()
