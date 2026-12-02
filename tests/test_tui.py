import locale
import unittest
from types import SimpleNamespace
from unittest import mock

from geowall import tui


class ConfirmTest(unittest.TestCase):
    def test_only_y_and_n_decide(self):
        # plain Enter at "Unsaved changes. Save before quitting?" must not discard them
        for answer, want in (("y", True), ("Yes", True), ("n", False), ("", None),
                             (None, None), ("x", None)):
            app = SimpleNamespace(prompt=lambda question, a=answer: a)
            self.assertEqual(tui.App.confirm(app, "Quit?"), want, answer)


class WhitelistToggleTest(unittest.TestCase):
    def test_toggle(self):
        from geowall.config import Config
        app = SimpleNamespace(cfg=Config(disabled_whitelists=["ohdear"]), dirty=False)
        tui.App.toggle_whitelist(app, "easycron")
        tui.App.toggle_whitelist(app, "ohdear")
        self.assertEqual((app.cfg.disabled_whitelists, app.dirty), (["easycron"], True))

    def test_help_fits_80_columns(self):
        self.assertTrue(all(len(line) <= 78 for line in tui.HELP))


class TerminalTest(unittest.TestCase):
    def test_needs_a_terminal(self):
        with mock.patch.object(tui.sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(ValueError, "needs a terminal"):
                tui.setup_terminal()

    def test_missing_locale_falls_back(self):
        calls = []

        def setlocale(cat, name):
            calls.append(name)
            if name == "":
                raise locale.Error("unsupported locale setting")

        with mock.patch.object(tui.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(tui.sys.stdout, "isatty", return_value=True), \
                mock.patch.object(tui.sys.stdout, "fileno", return_value=1), \
                mock.patch.object(tui.locale, "setlocale", setlocale), \
                mock.patch.object(tui.curses, "setupterm"):
            tui.setup_terminal()
        self.assertEqual(calls, ["", "C.UTF-8"])

    def test_unknown_terminal_is_a_clean_error(self):
        with mock.patch.object(tui.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(tui.sys.stdout, "isatty", return_value=True), \
                mock.patch.object(tui.sys.stdout, "fileno", return_value=1), \
                mock.patch.object(tui.locale, "setlocale"), \
                mock.patch.dict(tui.os.environ, {"TERM": "xterm-ghostty"}), \
                mock.patch.object(tui.curses, "setupterm", side_effect=tui.curses.error("no")):
            with self.assertRaisesRegex(ValueError, "xterm-ghostty.*TERM=xterm-256color"):
                tui.setup_terminal()


if __name__ == "__main__":
    unittest.main()
