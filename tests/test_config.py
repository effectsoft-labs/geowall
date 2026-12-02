import os
import re
import stat
import tempfile
import unittest
from unittest import mock

from geowall import config


class ConfigTest(unittest.TestCase):
    def test_missing_file_gives_defaults(self):
        cfg = config.load("/nonexistent/geowall.conf")
        self.assertEqual(cfg.mode, "block")
        self.assertEqual(cfg.countries, [])

    def test_round_trip(self):
        cfg = config.Config(mode="allow", backend="iptables", ipv6=False, action="reject",
                            log=True, docker="no", trusted=["203.0.113.7", "2001:db8::/32"],
                            countries=["SE", "no", "se"] + ["c%s" % chr(97 + i) for i in range(26)])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "geowall.conf")
            config.save(cfg, path)
            loaded = config.load(path)
        self.assertEqual(loaded.mode, "allow")
        self.assertEqual(loaded.backend, "iptables")
        self.assertFalse(loaded.ipv6)
        self.assertTrue(loaded.log)
        self.assertEqual(loaded.action, "REJECT")
        self.assertEqual(loaded.docker, "no")
        self.assertEqual(loaded.trusted, ["203.0.113.7/32", "2001:db8::/32"])
        self.assertEqual(len(loaded.countries), 28)
        self.assertEqual(loaded.countries[-2:], ["no", "se"])

    def test_validation(self):
        for kwargs in ({"mode": "maybe"}, {"backend": "nft"}, {"countries": ["swe"]},
                       {"trusted": ["not-an-ip"]}, {"action": "ACCEPT"}):
            with self.assertRaises(ValueError):
                config.Config(**kwargs).validate()

    def test_bad_file_reports_path(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("[geowall]\nmode = sideways\n")
        try:
            with self.assertRaisesRegex(ValueError, fh.name):
                config.load(fh.name)
        finally:
            os.unlink(fh.name)


class FileSafetyTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "geowall.conf")
        with open(self.path, "w") as fh:
            fh.write("[geowall]\n")

    def tearDown(self):
        self.dir.cleanup()

    def test_lock_files_are_private(self):
        lock = os.path.join(self.dir.name, "x.lock")
        with open(lock, "w"):
            os.chmod(lock, 0o644)  # left by an older version
        with config.open_lock(lock):
            self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)
        os.unlink(lock)
        with config.open_lock(lock):
            self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)

    def test_only_small_regular_files(self):
        for path in ("/dev/zero", self.dir.name):
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                config.load(path)
        with open(self.path, "w") as fh:
            fh.write("[geowall]\n" + "; padding\n" * 200000)
        with self.assertRaisesRegex(ValueError, "larger than"):
            config.load(self.path)

    def test_root_refuses_files_others_wrote(self):
        mine = os.stat(self.path).st_uid
        with mock.patch.object(config.os, "geteuid", return_value=0):
            with mock.patch.dict(os.environ, {"SUDO_UID": str(mine)}):
                config.load(self.path)  # the admin's own file, through sudo
                os.chmod(self.path, 0o666)
                with self.assertRaisesRegex(ValueError, "refusing to use it as root"):
                    config.load(self.path)
                os.chmod(self.path, 0o644)
            if mine != 0:
                with mock.patch.dict(os.environ, {"SUDO_UID": str(mine + 1)}):
                    with self.assertRaisesRegex(ValueError, "belongs to another user"):
                        config.load(self.path)


class NetworkTest(unittest.TestCase):
    def test_parse_network(self):
        self.assertEqual(str(config.parse_network(" 10.1.2.3/8 ")), "10.0.0.0/8")
        self.assertEqual(str(config.parse_network("2001:DB8::1")), "2001:db8::1/128")
        for bad in ("fe80::1%eth0", "fe80::1%lo\nadd x", "1.2.3.4 5", "host.example", "",
                    "1.2.3.4/33", "0.0.0.0/0", "::/0", "1.2.3.4/0"):
            with self.assertRaises(ValueError, msg=bad):
                config.parse_network(bad)
        with self.assertRaises(ValueError):
            config.parse_network("1.2.3.4", family=6)

    def test_write_atomic_ignores_umask(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            old = os.umask(0o077)
            try:
                config.write_atomic(path, "{}")
            finally:
                os.umask(old)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
            self.assertEqual(os.listdir(d), ["state.json"])  # no temp file left


class FileFormatTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "geowall.conf")

    def tearDown(self):
        self.dir.cleanup()

    def load(self, text):
        with open(self.path, "w") as fh:
            fh.write(text)
        return config.load(self.path)

    def test_readme_example_loads_as_written(self):
        readme = os.path.join(os.path.dirname(__file__), "..", "README.md")
        with open(readme, encoding="utf-8") as fh:
            block = re.search(r"```ini\n(\[geowall\].*?)```", fh.read(), re.S).group(1)
        cfg = self.load(block)
        self.assertEqual((cfg.mode, cfg.source, cfg.ipv6, cfg.countries),
                         ("block", "dbip", True, ["cn", "ru"]))
        self.assertEqual(cfg.trusted, ["203.0.113.7/32", "2001:db8::/32"])

    def test_disabled_whitelists(self):
        cfg = self.load("[geowall]\ndisabled_whitelists = EasyCron, ohdear, easycron\n")
        self.assertEqual(cfg.disabled_whitelists, ["easycron", "ohdear"])
        config.save(cfg, self.path)
        self.assertEqual(config.load(self.path).disabled_whitelists, ["easycron", "ohdear"])
        config.save(config.Config(), self.path)  # not written when empty
        with open(self.path) as fh:
            self.assertNotIn("\ndisabled_whitelists =", fh.read())
        with self.assertRaises(ValueError):
            self.load("[geowall]\ndisabled_whitelists = ../etc\n")

    def test_inline_hash_comment(self):
        self.assertEqual(self.load("[geowall]\ncountries = cn, ru  # for now\n").countries,
                         ["cn", "ru"])

    def test_broken_files_are_clean_errors(self):
        for text in ("mode = block\n",                                # no section header
                     "[geowall]\nmode = block\nmode = allow\n",      # duplicate key
                     "[geowall]\ncontries = cn\n",                    # typo: would filter nothing
                     "[GeoWall]\nmode = block\n",                     # section name is case sensitive
                     "[geowall]\ntrusted = 0.0.0.0/0\n"):             # trusts everything
            with self.assertRaisesRegex(ValueError, re.escape(self.path), msg=text):
                self.load(text)

    def test_unreadable_file(self):
        os.mkdir(self.path)  # a directory: read fails with an OSError
        with self.assertRaisesRegex(ValueError, re.escape(self.path)):
            config.load(self.path)


if __name__ == "__main__":
    unittest.main()
