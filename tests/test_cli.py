import contextlib
import io
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from geowall import cli, config
from geowall import whitelist as wlmod
from geowall.config import Config
from geowall.firewall import FirewallError

WHO = """\
alice    pts/0        2026-11-25 09:12 (203.0.113.5)
alice    pts/1        2026-11-25 09:30 (2001:db8::7)
root     tty1         2026-11-25 08:00
anna     pts/2        2026-11-25 10:01 (tmux(1234).%0)
anna     pts/3        2026-11-25 10:02 (:0)
bob      pts/4        2026-11-25 10:03 (host.example.net)
"""
SESSIONS = """\
      3 1000 alice seat0 tty2
     17 1000 alice -     pts/0
"""


class ClientTest(unittest.TestCase):
    def test_who_without_ips_option(self):
        hosts = cli.parse_who(WHO)
        self.assertEqual(cli.valid_ips(hosts + ["203.0.113.5"]), ["203.0.113.5", "2001:db8::7"])

    def test_loginctl_sessions(self):
        self.assertEqual(cli.parse_session_ids(SESSIONS), ["3", "17"])
        self.assertEqual(cli.parse_session_ids(""), [])

    def test_zone_ids_and_junk(self):
        self.assertEqual(cli.valid_ips(["fe80::1%eth0", "", "n/a", "198.51.100.1\n"]),
                         ["fe80::1", "198.51.100.1"])

    def clients(self, out):
        def fake(args):
            for k, v in out.items():
                if tuple(args[:len(k)]) == k:
                    return v
            return None  # fails, or isn't installed
        err = io.StringIO()
        with mock.patch.object(cli, "_command_output", fake), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.4 5555 10.0.0.1 22"}):
            return cli.client_ips(), err.getvalue()

    def test_utmp_counts_only_with_a_live_connection(self):
        # any local user can add a line to utmp (tmux's helper does): only
        # addresses the kernel has a connection from count
        ips, err = self.clients({
            ("who",): WHO, ("loginctl", "list-sessions"): SESSIONS,
            ("loginctl", "show-session", "3"): "\n", ("loginctl", "show-session", "17"): "198.51.100.9\n",
            ("ss",): "0 0 10.0.0.2:22 203.0.113.5:51234\n0 0 [::ffff:10.0.0.2]:443 [::ffff:198.51.100.4]:1\n"})
        self.assertEqual(ips, ["192.0.2.4", "198.51.100.9", "203.0.113.5"])  # not 2001:db8::7
        self.assertIn("can't check sessions from host.example.net", err)

    def test_utmp_as_it_is_without_ss_or_logind(self):
        self.assertEqual(self.clients({("who",): WHO})[0], ["192.0.2.4", "203.0.113.5", "2001:db8::7"])

    def test_ss_peers(self):
        self.assertEqual(cli.parse_ss_peers("0 0 10.0.0.2:22 203.0.113.5:51234\n"
                                            "0 36 [2001:db8::2]:22 [2001:db8::9]:40000\n"
                                            "0 0 [::ffff:10.0.0.2]:22 [::ffff:198.51.100.4]:5555\n"
                                            "0 0 [fe80::1%eth0]:22 [fe80::2%eth0]:1\nbad\n"),
                         ["203.0.113.5", "2001:db8::9", "198.51.100.4", "fe80::2"])


class ClosedPipeTest(unittest.TestCase):
    def test_output_to_a_closed_pipe_is_not_an_error(self):
        # `geowall --help | head`: once the reader is gone, write nothing more,
        # quietly, and finish the command (apply must not stop halfway)
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for args in (["--help"], ["list", "--help"], ["--version"]):
            r, w = os.pipe()
            os.close(r)
            proc = subprocess.run(
                [sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r); from geowall import cli; "
                 "sys.exit(cli.main(%r))" % (root, args)], stdout=w, stderr=subprocess.PIPE)
            os.close(w)
            self.assertEqual((proc.returncode, proc.stderr), (0, b""), args)


def fake_firewall(log):
    class FakeFirewall:
        def __init__(self, *args):
            self.families = [4]
            self.backend = "iptables"
            self.warnings = []

        @classmethod
        def for_config(cls, cfg, runner):
            return cls()

        def ensure_sets(self):
            log.append("ensure_sets")

        def load_sets(self, entries, trusted, ported=None):
            log.append("load_sets")
            FakeFirewall.last_entries = entries
            FakeFirewall.last_trusted = trusted
            FakeFirewall.last_ported = ported

        def sync_rules(self, cfg, enabled=True, reload=True):
            log.append(("sync", cfg.mode, enabled))

        def remove(self):
            log.append("remove")

        def set_count(self, name):
            return 5
    return FakeFirewall


class AppliedSnapshotTest(unittest.TestCase):
    """The timer, boot and Docker hook use the applied config, never the saved one."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        d = self.dir.name
        self.conf = os.path.join(d, "geowall.conf")
        self.log = []
        self.applied_runs = []
        patches = {
            "STATE_DIR": d,
            "STATE_FILE": os.path.join(d, "state.json"),
            "APPLIED_FILE": os.path.join(d, "applied.conf"),
            "APPLIED_WHITELISTS": os.path.join(d, "applied-whitelists.json"),
            "APPLIED_SETS": os.path.join(d, "applied-sets.json"),
            "UFW_RULES": {4: os.path.join(d, "before.rules"), 6: os.path.join(d, "before6.rules")},
            "need_root": lambda *a: None,
            "lock": lambda *a: contextlib.nullcontext(),
            "fold_stats": lambda *a: None,
            "Firewall": fake_firewall(self.log),
            "collect": lambda cfg, *a: ({4: ["198.51.100.0/24"]}, []),
            "client_ips": lambda: [],
            "WhitelistStore": lambda: wlmod.WhitelistStore(d),
        }
        self.patcher = mock.patch.multiple(cli, **patches)
        self.patcher.start()
        config.save(Config(mode="block", countries=["cn"]), self.conf)
        self.args = SimpleNamespace(config=self.conf, dry_run=False, offline=False,
                                    force=False, refresh=False)

    def tearDown(self):
        self.patcher.stop()
        self.dir.cleanup()

    def quiet(self, fn, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return fn(*args)

    def test_apply_records_snapshot_and_update_uses_it(self):
        self.assertEqual(self.quiet(cli.cmd_apply, self.args), 0)
        self.assertEqual(cli.load_applied().countries, ["cn"])
        # a later edit is saved but not applied: the timer keeps the applied config
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        self.log.clear()
        self.quiet(cli.cmd_update, self.args)
        self.assertIn(("sync", "block", True), self.log)
        self.assertNotIn(("sync", "allow", True), self.log)

    def test_refused_apply_changes_nothing(self):
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        with mock.patch.object(cli, "client_ips", lambda: ["203.0.113.5"]):
            with self.assertRaisesRegex(cli.GeoWallError, "(?s)203.0.113.5.*Nothing was changed"):
                self.quiet(cli.cmd_apply, self.args)
        self.assertIsNone(cli.load_applied())
        self.assertEqual(self.log, [])
        self.assertEqual(self.quiet(cli.cmd_update, self.args), 0)  # nothing applied: no-op
        self.assertEqual(self.log, [])

    def test_mode_switch_unhooks_before_loading_sets(self):
        self.quiet(cli.cmd_apply, self.args)
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        self.log.clear()
        self.quiet(cli.cmd_apply, self.args)
        self.assertEqual(self.log[:2], [("sync", "allow", False), "load_sets"])
        self.assertEqual(self.log[-1], ("sync", "allow", True))

    def write_list(self, name, text, extra=""):
        wldir = os.path.join(self.dir.name, "whitelists")
        os.makedirs(wldir, exist_ok=True)
        path = os.path.join(self.dir.name, name + ".txt")
        with open(path, "w") as fh:
            fh.write(text)
        with open(os.path.join(wldir, name + ".conf"), "w") as fh:
            fh.write("[whitelist]\nurl = file://%s\nformat = text\n%s" % (path, extra))

    def test_whitelist_with_ports_goes_to_the_port_set(self):
        self.write_list("web", "203.0.113.5\n2001:db8::/48\n", "ports = 443/tcp, ping\n")
        self.write_list("cron", "198.51.100.1\n")
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        with mock.patch.object(cli, "client_ips", lambda: ["203.0.113.5"]):
            # only trusted on some ports: it can't vouch for an SSH session
            with self.assertRaisesRegex(cli.GeoWallError, "203.0.113.5"):
                self.quiet(cli.cmd_apply, self.args)
        self.quiet(cli.cmd_apply, self.args)
        self.assertEqual(cli.Firewall.last_trusted[4], ["198.51.100.1/32"])
        self.assertEqual(cli.Firewall.last_ported, {
            4: ["203.0.113.5/32,tcp:443", "203.0.113.5/32,icmp:8/0"],
            6: ["2001:db8::/48,tcp:443", "2001:db8::/48,icmpv6:128/0"]})
        self.assertEqual(cli.load_applied_whitelists()[1].ports, ["443/tcp", "ping"])
        status = cli.whitelist_status(Config(), self.conf, cli.load_state())
        self.assertRegex(" ".join(" ".join(status).split()), r"web \(2 addresses, [-0-9: ]+, on 443/tcp, ping\)")

    def test_whitelists_go_through_apply(self):
        self.write_list("monitor", "203.0.113.5\n")
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        with mock.patch.object(cli, "client_ips", lambda: ["203.0.113.5"]):
            self.quiet(cli.cmd_apply, self.args)  # whitelisted, so the lockout check passes
        self.assertEqual(cli.Firewall.last_trusted[4], ["203.0.113.5/32"])
        self.assertEqual([w.name for w in cli.load_applied_whitelists()], ["monitor"])
        # a list added later is only used after the next apply
        self.write_list("later", "198.51.100.1\n")
        seen = []
        with mock.patch.object(cli, "run_apply", lambda cfg, how, **kw: seen.append(kw) or 0):
            self.quiet(cli.cmd_update, self.args)
        self.assertEqual([[w.name for w in kw["whitelists"]] for kw in seen], [["monitor"]])
        self.quiet(cli.cmd_restore, self.args)  # boot: what was applied
        self.assertEqual(cli.Firewall.last_trusted[4], ["203.0.113.5/32"])
        self.quiet(cli.cmd_remove, SimpleNamespace(config=self.conf, dry_run=False))
        self.assertEqual(cli.load_applied_whitelists(), [])

    def test_enable_disable(self):
        self.write_list("monitor", "203.0.113.5\n")
        self.write_list("cron", "198.51.100.1\n")
        args = SimpleNamespace(config=self.conf, action="disable", names=["Monitor"])
        self.quiet(cli.cmd_whitelists, args)
        self.assertEqual(config.load(self.conf).disabled_whitelists, ["monitor"])
        self.quiet(cli.cmd_apply, self.args)
        self.assertEqual([w.name for w in cli.load_applied_whitelists()], ["cron"])
        self.assertEqual(cli.Firewall.last_trusted[4], ["198.51.100.1/32"])
        args.action = "enable"
        self.quiet(cli.cmd_whitelists, args)
        self.assertEqual(config.load(self.conf).disabled_whitelists, [])
        args.names = ["nosuch"]
        with self.assertRaisesRegex(cli.GeoWallError, "no whitelist named nosuch.*cron, monitor"):
            self.quiet(cli.cmd_whitelists, args)

    def test_broken_whitelist_file_stops_apply(self):
        wldir = os.path.join(self.dir.name, "whitelists")
        os.makedirs(wldir)
        with open(os.path.join(wldir, "bad.conf"), "w") as fh:
            fh.write("[whitelist]\nurl = http://example.com/ips.json\nselect = ips\n")
        with self.assertRaisesRegex(ValueError, "bad.conf"):
            self.quiet(cli.cmd_apply, self.args)
        self.assertEqual(self.log, [])

    def test_an_interrupted_remove_still_sticks(self):
        self.quiet(cli.cmd_apply, self.args)
        with mock.patch.object(cli.Firewall, "remove", side_effect=KeyboardInterrupt, create=True):
            with self.assertRaises(KeyboardInterrupt):
                self.quiet(cli.cmd_remove, SimpleNamespace(config=self.conf, dry_run=False))
        self.assertIsNone(cli.load_applied())  # the timer and boot won't re-apply

    def test_unknown_old_mode_unhooks_first(self):
        self.quiet(cli.cmd_apply, self.args)
        os.unlink(cli.STATE_FILE)  # or damaged: which mode the live rules are in is unknown
        self.log.clear()
        self.quiet(cli.cmd_apply, self.args)
        self.assertEqual(self.log[:2], [("sync", "block", False), "load_sets"])

    def test_remove_sticks(self):
        self.quiet(cli.cmd_apply, self.args)
        self.quiet(cli.cmd_remove, SimpleNamespace(config=self.conf, dry_run=False))
        self.assertIsNone(cli.load_applied())
        self.log.clear()
        self.quiet(cli.cmd_update, self.args)
        self.assertEqual(self.log, [])
        # hooks (boot, Docker) removes leftovers, e.g. restored by netfilter-persistent
        self.quiet(cli.cmd_hooks, self.args)
        self.assertEqual(self.log, [("sync", "block", False)])

    def test_unfinished_apply_keeps_hooks_off(self):
        self.quiet(cli.cmd_apply, self.args)  # block cn
        config.save(Config(mode="allow", countries=["se"]), self.conf)

        def interrupted(fw_self, cfg, enabled=True, reload=True):
            self.log.append(("sync", cfg.mode, enabled))
            if enabled:
                raise KeyboardInterrupt  # e.g. the SSH session drops
        with mock.patch.object(cli.Firewall, "sync_rules", interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.quiet(cli.cmd_apply, self.args)
        self.log.clear()
        self.assertEqual(self.quiet(cli.cmd_hooks, self.args), 1)
        self.assertEqual(self.log, [("sync", "block", False)])  # off, not block rules on allow sets
        self.quiet(cli.cmd_update, self.args)  # a successful run clears it
        self.log.clear()
        self.quiet(cli.cmd_hooks, self.args)
        self.assertIn(("sync", "block", True), self.log)

    def test_update_refuses_shrunken_data_and_lockouts(self):
        self.quiet(cli.cmd_apply, self.args)
        state = cli.load_state()
        state["networks"] = {"4": 1000}
        cli.save_state(state)
        self.log.clear()
        with self.assertRaisesRegex(cli.GeoWallError, "less than half"):
            self.quiet(cli.cmd_update, self.args)  # collect gives 1 network
        state["networks"] = {"4": 1}
        cli.save_state(state)
        with mock.patch.object(cli, "client_ips", lambda: ["198.51.100.9"]):  # in the cn list
            with self.assertRaisesRegex(cli.GeoWallError, "keeping the current rules"):
                self.quiet(cli.cmd_update, self.args)
        self.assertNotIn("load_sets", self.log)

    def test_empty_ipv6_allow_list_is_not_filtered(self):
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        seen = []
        real = cli.Firewall.for_config

        def for_config(cfg, runner):
            fw = real(cfg, runner)
            fw.families = [4, 6]
            seen.append(fw)
            return fw
        with mock.patch.object(cli.Firewall, "for_config", for_config):
            self.quiet(cli.cmd_apply, self.args)  # collect gives no IPv6
        self.assertEqual(seen[0].families, [4])

    def test_remove_dry_run_says_so(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.cmd_remove(SimpleNamespace(config=self.conf, dry_run=True))
        self.assertIn("dry run: the firewall was not changed", out.getvalue())
        self.assertNotIn("removed", out.getvalue())

    def test_remove_works_with_a_broken_config(self):
        with open(self.conf, "w") as fh:
            fh.write("[geowall]\nmode = sideways\n")
        self.quiet(cli.cmd_remove, SimpleNamespace(config=self.conf, dry_run=False))
        self.assertIn("remove", self.log)

    def test_restore_creates_sets_first_and_fails_safe(self):
        self.quiet(cli.cmd_apply, self.args)
        self.log.clear()
        with mock.patch.object(cli, "restore_sets", side_effect=FirewallError("ipset restore failed")):
            self.assertEqual(self.quiet(cli.cmd_restore, self.args), 1)
        self.assertEqual(self.log, ["ensure_sets", ("sync", "block", False)])

    def test_boot_restores_what_was_applied_not_the_cache(self):
        self.quiet(cli.cmd_apply, self.args)
        # The next update downloads data that would block a logged-in user. It
        # is refused, but it is in the cache now.
        with mock.patch.object(cli, "collect", lambda cfg, *a: ({4: ["203.0.113.0/24"]}, [])), \
                mock.patch.object(cli, "client_ips", lambda: ["203.0.113.9"]):
            with self.assertRaisesRegex(cli.GeoWallError, "keeping the current rules"):
                self.quiet(cli.cmd_update, self.args)
        self.log.clear()
        with mock.patch.object(cli, "collect", side_effect=AssertionError("the cache is not used")):
            self.assertEqual(self.quiet(cli.cmd_restore, self.args), 0)
        self.assertEqual(cli.Firewall.last_entries, {4: ["198.51.100.0/24"]})
        self.assertEqual(self.log, ["ensure_sets", "load_sets", ("sync", "block", True)])
        self.assertNotIn("unsafe", cli.load_state())

    def test_sets_saved_for_another_config_fail_safe(self):
        self.quiet(cli.cmd_apply, self.args)
        config.save(Config(mode="allow", countries=["se"]), cli.APPLIED_FILE, header=cli.APPLIED_HEADER)
        self.log.clear()
        self.assertEqual(self.quiet(cli.cmd_restore, self.args), 1)
        self.assertEqual(self.log, ["ensure_sets", ("sync", "block", False)])
        self.assertIn("unsafe", cli.load_state())

    def test_without_saved_sets_restore_rebuilds_them_from_the_cache(self):
        self.quiet(cli.cmd_apply, self.args)
        os.unlink(cli.APPLIED_SETS)  # applied by an older version
        seen = []
        with mock.patch.object(cli, "run_apply", lambda cfg, how, **kw: seen.append(how) or 0):
            self.quiet(cli.cmd_restore, self.args)
        self.assertEqual(seen, ["restore"])

    def test_unsafe_stays_until_the_snapshots_are_written(self):
        self.quiet(cli.cmd_apply, self.args)
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        err = io.StringIO()
        with mock.patch.object(cli, "save_applied", side_effect=OSError(28, "No space left on device")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["-c", self.conf, "apply"]), 1)
        self.assertIn("geowall: error: [Errno 28] No space left on device", err.getvalue())
        self.assertIn("unsafe", cli.load_state())
        self.log.clear()
        self.assertEqual(self.quiet(cli.cmd_hooks, self.args), 1)  # the old block rules stay off
        self.assertEqual(self.log, [("sync", "block", False)])

    def test_hooks_refuses_sets_of_another_mode(self):
        self.quiet(cli.cmd_apply, self.args)
        cli.save_state(dict(cli.load_state(), mode="allow"))
        self.log.clear()
        self.assertEqual(self.quiet(cli.cmd_hooks, self.args), 1)
        self.assertEqual(self.log, [("sync", "block", False)])
        self.assertIn("unsafe", cli.load_state())  # so status says so

    def test_update_refuses_an_emptied_ipv6_allow_list(self):
        # A new month without IPv6 rows for the countries: that must not quietly
        # turn IPv6 filtering off.
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        with mock.patch.object(cli, "collect", lambda cfg, f, *a: ({4: ["198.51.100.0/24"],
                                                                     6: ["2001:db8::/32"]}, [])):
            cli.Firewall.for_config = classmethod(lambda cls, cfg, r: self._fw46(cls))
            self.quiet(cli.cmd_apply, self.args)
        with mock.patch.object(cli, "collect", lambda cfg, f, *a: ({4: ["198.51.100.0/24"], 6: []}, [])):
            with self.assertRaisesRegex(cli.GeoWallError, "IPv6 data has 0 networks"):
                self.quiet(cli.cmd_update, self.args)

    @staticmethod
    def _fw46(cls):
        fw = cls()
        fw.families = [4, 6]
        return fw

    def test_boot_restore_records_what_it_loaded(self):
        self.quiet(cli.cmd_apply, self.args)  # block cn
        config.save(Config(mode="allow", countries=["se"]), self.conf)
        # an apply to allow mode, cut short after saving its snapshots
        with mock.patch.object(cli, "save_state", side_effect=[None, KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                self.quiet(cli.cmd_apply, self.args)
        self.assertEqual(cli.load_state()["mode"], "block")
        self.quiet(cli.cmd_restore, self.args)  # boot: loads the allow-mode snapshot
        self.assertEqual(cli.load_state()["mode"], "allow")
        self.log.clear()
        self.assertEqual(self.quiet(cli.cmd_hooks, self.args), 0)  # so the re-hooks work
        self.assertEqual(self.log[-1], ("sync", "allow", True))

    def test_restore_with_a_damaged_snapshot_fails_safe(self):
        self.quiet(cli.cmd_apply, self.args)
        with open(cli.APPLIED_FILE, "a") as fh:
            fh.write("bogus = 1\n")
        self.log.clear()
        self.assertEqual(self.quiet(cli.cmd_restore, self.args), 1)
        self.assertEqual(self.log, ["ensure_sets", ("sync", "block", False)])

    def test_restore_on_a_fresh_install_creates_nothing(self):
        self.assertEqual(self.quiet(cli.cmd_restore, self.args), 0)
        self.assertNotIn("ensure_sets", self.log)


class CheckVerdictTest(unittest.TestCase):
    def test_missing_data_gives_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "geowall.conf")
            config.save(Config(mode="block", countries=["cn"]), conf)
            store = mock.Mock()
            store.index.return_value = None
            store.notes.return_value = ["DB-IP download failed: offline"]
            files = mock.Mock(own=store)
            files.own.name = "DB-IP"
            files.missing.return_value = ["cn"]
            files.find.return_value = []
            files.cached_codes.return_value = []
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(cli.checkmod, "ZoneFiles", return_value=files), \
                    mock.patch.object(cli, "reader_store", return_value=(store, False)), \
                    mock.patch.object(cli, "fetch_zones"), \
                    mock.patch.object(cli.os, "geteuid", return_value=1000), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.cmd_check(SimpleNamespace(config=conf, ips=["1.0.1.9"], all=False))
        self.assertEqual(rc, 1)
        self.assertIn("unknown  no DB-IP data for CN", out.getvalue())
        self.assertIn("download failed", err.getvalue())


class CollectTest(unittest.TestCase):
    def test_country_dropped_from_the_index_keeps_its_cache(self):
        store = mock.Mock()
        store.name = "ipdeny"
        store.index.return_value = {"se"}
        store.cached.side_effect = lambda code, f: ["5.6.7.0/24"] if code == "no" else None
        store.fetch.return_value = (["1.2.3.0/24"], "download")
        store.notes.return_value = []
        with contextlib.redirect_stdout(io.StringIO()):
            entries, warnings = cli.collect(Config(countries=["se", "no"]), store, [4], False)
        self.assertEqual(sorted(entries[4]), ["1.2.3.0/24", "5.6.7.0/24"])
        self.assertIn("no longer in ipdeny's index", " ".join(warnings))


if __name__ == "__main__":
    unittest.main()
