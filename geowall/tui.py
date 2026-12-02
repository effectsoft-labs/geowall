"""curses user interface for choosing countries."""

from __future__ import annotations

import curses
import locale
import os
import sys
import textwrap
from typing import List, Optional, Tuple

from . import config as cfgmod
from . import whitelist as wlmod
from .config import BACKENDS, SOURCES, Config
from .countries import COUNTRIES
from .firewall import detect_backend
from .ipdeny import MAX_AGE
from .sources import open_store, reader_store
from .tree import CHECKED, PARTIAL, UNCHECKED, Node, SelectionTree

MARK = {UNCHECKED: "[ ]", PARTIAL: "[-]", CHECKED: "[x]"}
HELP = (  # two lines, each fits in 80 columns
    "Space select  Enter/<-/-> open/close  / search  e expand all  c clear  q quit",
    "m mode  d data  6 IPv6  b backend  t trusted  w whitelists  s save  a apply",
)
FOOTER = 4  # scroll indicator, message, two help lines

SOURCE_NAMES = {"dbip": "DB-IP", "ipdeny": "ipdeny"}

KEY_ENTER = (10, 13, curses.KEY_ENTER)
KEY_BACKSPACE = (8, 127, curses.KEY_BACKSPACE)
KEY_ESC = 27


class App:
    def __init__(self, scr, cfg: Config, cfg_path: str, tree: SelectionTree):
        self.scr = scr
        self.cfg = cfg
        self.path = cfg_path
        self.tree = tree
        self.cursor = 0
        self.top = 0
        self.query = ""
        self.dirty = False
        self.saved = False  # saved during this session (not necessarily applied)
        self.msg = "" if os.geteuid() == 0 else "Not root: you can browse, but saving needs sudo."
        self.colors = {}
        self.auto_backend = detect_backend("auto")  # what 'auto' resolves to on this host

    def backend_label(self) -> str:
        if self.cfg.backend == "auto":
            return "auto (%s)" % self.auto_backend
        return self.cfg.backend

    # ---- drawing ----------------------------------------------------------

    def init_colors(self) -> None:
        if not curses.has_colors():
            return
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        for i, (name, fg) in enumerate((("block", curses.COLOR_RED), ("allow", curses.COLOR_GREEN),
                                        ("group", curses.COLOR_CYAN), ("sel", curses.COLOR_YELLOW)), 1):
            curses.init_pair(i, fg, bg)
            self.colors[name] = curses.color_pair(i)

    def put(self, y: int, x: int, text: str, attr: int = 0) -> None:
        h, w = self.scr.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return
        try:
            self.scr.addnstr(y, x, text, max(0, w - x - 1), attr)
        except curses.error:
            pass

    def rows(self) -> List[Tuple[int, Node]]:
        return self.tree.rows(self.query)

    def draw(self) -> None:
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        mode_attr = self.colors.get(self.cfg.mode, 0) | curses.A_BOLD
        self.put(0, 0, " " * (w - 1), curses.A_REVERSE)
        self.put(0, 0, " GeoWall ", curses.A_REVERSE | curses.A_BOLD)
        settings = "Data: %s   IPv6: %s   Backend: %s " % (
            SOURCE_NAMES[self.cfg.source], "on" if self.cfg.ipv6 else "off", self.backend_label())
        self.put(0, max(10, w - 1 - len(settings)), settings, curses.A_REVERSE)
        if self.cfg.mode == "block":
            mode_text = "BLOCK selected countries"
        else:
            mode_text = "ALLOW ONLY selected countries"
        self.put(1, 1, "Mode: ")
        self.put(1, 7, mode_text, mode_attr)
        info = "   %d selected%s" % (len(self.tree.selected), "   [modified]" if self.dirty else "")
        self.put(1, 7 + len(mode_text), info)
        if self.query:
            self.put(2, 1, "Search: %s   (Esc clears)" % self.query, curses.A_BOLD)

        rows = self.rows()
        body_top, body_h = 3, max(1, h - 3 - FOOTER)
        self.cursor = max(0, min(self.cursor, len(rows) - 1))
        if self.cursor < self.top:
            self.top = self.cursor
        elif self.cursor >= self.top + body_h:
            self.top = self.cursor - body_h + 1
        for i, (depth, node) in enumerate(rows[self.top:self.top + body_h]):
            idx = self.top + i
            state = self.tree.state(node)
            if node.is_group:
                sel, total = self.tree.counts(node)
                arrow = "v" if (node.expanded or self.query) else ">"
                text = "%s %s %s  (%d/%d)" % (arrow, MARK[state], node.label, sel, total)
                attr = self.colors.get("group", 0) | curses.A_BOLD
            else:
                text = "    %s %s  %s" % (MARK[state], node.code.upper(), node.label)
                attr = self.colors.get("sel", 0) if state == CHECKED else 0
            if idx == self.cursor:
                attr |= curses.A_REVERSE
            self.put(body_top + i, 1, text, attr)
        if not rows:
            self.put(body_top, 3, "No matches.")
        if len(rows) > body_h:
            more = "-- %d%% --" % (100 * (self.top + body_h) // len(rows))
            self.put(h - 4, max(1, w - len(more) - 2), more, curses.A_DIM)
        self.put(h - 3, 1, self.msg, curses.A_BOLD)
        self.put(h - 2, 1, HELP[0], curses.A_DIM)
        self.put(h - 1, 1, HELP[1], curses.A_DIM)
        self.scr.refresh()

    # ---- input helpers ----------------------------------------------------

    def prompt(self, label: str, initial: str = "") -> Optional[str]:
        """Single-line editor on the message row. None if cancelled."""
        text = initial
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        try:
            while True:
                h, w = self.scr.getmaxyx()  # re-read: the terminal may have been resized
                row = max(0, h - 3)  # the message row
                self.put(row, 0, " " * (w - 1))
                visible = (label + text)[-max(1, w - 2):]
                self.put(row, 1, visible, curses.A_BOLD)
                try:
                    self.scr.move(row, max(0, min(w - 2, 1 + len(visible))))
                    self.scr.refresh()
                    ch = self.scr.get_wch()
                except curses.error:
                    continue  # e.g. an undecodable key in a non-UTF-8 locale
                if ch == curses.KEY_RESIZE:
                    self.draw()
                    continue
                if isinstance(ch, str):
                    code = ord(ch) if len(ch) == 1 else -1
                else:
                    code = ch
                if code in KEY_ENTER:
                    return text
                if code == KEY_ESC:
                    return None
                if code in KEY_BACKSPACE:
                    text = text[:-1]
                elif isinstance(ch, str) and ch.isprintable():
                    text += ch
        finally:
            try:
                curses.curs_set(0)
            except curses.error:
                pass

    def confirm(self, question: str) -> Optional[bool]:
        """True for y, False for n, None (cancel) for Esc or anything else."""
        ans = self.prompt(question + " [y/n] ")
        ans = (ans or "").strip().lower()
        if ans.startswith("y"):
            return True
        if ans.startswith("n"):
            return False
        return None

    # ---- actions ----------------------------------------------------------

    def save(self) -> bool:
        self.cfg.countries = self.tree.selected_codes()
        try:
            cfgmod.save(self.cfg, self.path)
        except PermissionError:
            self.msg = "Permission denied writing %s - run with sudo." % self.path
            return False
        except (OSError, ValueError) as e:
            self.msg = "Save failed: %s" % e
            return False
        self.dirty = False
        self.saved = True
        self.msg = "Saved. Not active yet: press a to apply."
        return True

    def edit_trusted(self) -> None:
        cur = ", ".join(self.cfg.trusted)
        ans = self.prompt("Trusted IPs/CIDRs (comma separated): ", cur)
        if ans is None:
            return
        old = self.cfg.trusted
        self.cfg.trusted = [x for x in ans.replace(" ", ",").split(",") if x]
        try:
            self.cfg.validate()
        except ValueError as e:
            self.cfg.trusted = old
            self.msg = str(e)
            return
        self.dirty = True
        self.msg = "Trusted: %s" % (", ".join(self.cfg.trusted) or "(none)")

    def toggle_whitelist(self, name: str) -> None:
        off = set(self.cfg.disabled_whitelists)
        off.symmetric_difference_update({name})
        self.cfg.disabled_whitelists = sorted(off)
        self.dirty = True

    def whitelist_menu(self) -> None:
        """A screen listing the whitelists; Space switches one on or off."""
        directory = wlmod.whitelist_dir(self.path)
        try:
            lists, error = wlmod.load_dir(directory), None
        except ValueError as e:
            lists, error = [], str(e)
        cur = top = 0
        while True:
            self.scr.erase()
            h, w = self.scr.getmaxyx()
            self.put(0, 0, " " * (w - 1), curses.A_REVERSE)
            self.put(0, 0, " GeoWall - whitelists ", curses.A_REVERSE | curses.A_BOLD)
            self.put(1, 1, "Addresses on a whitelist that is on get through on the ports shown.")
            if error:
                for i, line in enumerate(textwrap.wrap(error, max(10, w - 3))[:max(1, h - 6)]):
                    self.put(3 + i, 1, line, self.colors.get("block", 0))
            elif not lists:
                self.put(3, 1, "No whitelists in %s." % directory)
                self.put(4, 1, "See the README, section Whitelists, to add one.")
            body = max(1, h - 6)
            name_w = min(24, max([12] + [len(wl.name) for wl in lists]))
            ports_w = min(20, max([9] + [len(wl.ports_label()) for wl in lists]))
            cur = max(0, min(cur, len(lists) - 1))
            top = min(max(top, cur - body + 1), cur)  # keep the cursor on screen
            for i, wl in enumerate(lists[top:top + body]):
                on = wl.name not in self.cfg.disabled_whitelists
                attr = (self.colors.get("sel", 0) if on else 0) | \
                    (curses.A_REVERSE if top + i == cur else 0)
                self.put(3 + i, 1, "%s %-*s  %-*s  %s" % (
                    MARK[CHECKED if on else UNCHECKED], name_w, wl.name,
                    ports_w, wl.ports_label(), wl.url), attr)
            if len(lists) > body:
                more = "-- %d%% --" % (100 * min(len(lists), top + body) // len(lists))
                self.put(h - 3, max(1, w - len(more) - 2), more, curses.A_DIM)
            self.put(h - 2, 1, "Changes take effect when you apply (a in the main view).", curses.A_DIM)
            self.put(h - 1, 1, "Space on/off   Esc or w back", curses.A_DIM)
            self.scr.refresh()
            ch = self.scr.getch()
            if ch in (KEY_ESC, ord("w"), ord("q")):
                break
            if ch in (curses.KEY_UP, ord("k")):
                cur -= 1
            elif ch in (curses.KEY_DOWN, ord("j")):
                cur += 1
            elif ch == curses.KEY_PPAGE:
                cur -= body
            elif ch == curses.KEY_NPAGE:
                cur += body
            elif (ch == ord(" ") or ch in KEY_ENTER) and lists:
                self.toggle_whitelist(lists[cur].name)
        if lists:
            on = sum(1 for wl in lists if wl.name not in self.cfg.disabled_whitelists)
            self.msg = "Whitelists: %d of %d on." % (on, len(lists))

    def toggle_mode(self) -> None:
        self.cfg.mode = "allow" if self.cfg.mode == "block" else "block"
        self.dirty = True
        if self.cfg.mode == "allow":
            self.msg = ("Allow mode: everything NOT selected is dropped. "
                        "Add your admin IP with t.")
        else:
            self.msg = "Block mode: selected countries are dropped."

    def run(self) -> Optional[str]:
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        self.scr.keypad(True)
        self.init_colors()
        while True:
            self.draw()
            rows = self.rows()
            node = rows[self.cursor][1] if rows else None
            h, _ = self.scr.getmaxyx()
            page = max(1, h - 3 - FOOTER)
            ch = self.scr.getch()
            self.msg = "" if ch != curses.KEY_RESIZE else self.msg

            if ch in (curses.KEY_UP, ord("k")):
                self.cursor -= 1
            elif ch in (curses.KEY_DOWN, ord("j")):
                self.cursor += 1
            elif ch == curses.KEY_PPAGE:
                self.cursor -= page
            elif ch == curses.KEY_NPAGE:
                self.cursor += page
            elif ch in (curses.KEY_HOME, ord("g")):
                self.cursor = 0
            elif ch in (curses.KEY_END, ord("G")):
                self.cursor = len(rows) - 1
            elif ch in (curses.KEY_RIGHT, ord("l")) and node is not None:
                if node.is_group:
                    node.expanded = True
            elif ch in (curses.KEY_LEFT, ord("h")) and node is not None:
                group = node if node.is_group else self.tree.parent(node)
                if group is not None:
                    group.expanded = False
                    self.cursor = next(i for i, (_, n) in enumerate(self.rows()) if n is group)
            elif ch in KEY_ENTER and node is not None:
                if not node.is_group:
                    self.tree.toggle(node)
                    self.dirty = True
                elif not self.query:  # while searching, every group is shown open
                    node.expanded = not node.expanded
            elif ch == ord(" ") and node is not None:
                self.tree.toggle(node)
                self.dirty = True
                if not node.is_group:
                    self.cursor += 1
            elif ch == ord("/"):
                q = self.prompt("Search: ", self.query)
                if q is not None:
                    self.query = q.strip()
                    self.cursor = 0
            elif ch == KEY_ESC:
                self.query = ""
            elif ch == ord("e"):
                any_closed = any(not g.expanded for g in self.tree.groups)
                self.tree.set_expanded(any_closed)
            elif ch == ord("m"):
                self.toggle_mode()
            elif ch == ord("d"):
                self.cfg.source = SOURCES[(SOURCES.index(self.cfg.source) + 1) % len(SOURCES)]
                self.dirty = True
                self.msg = ("Data: DB-IP Lite - where addresses are actually used (recommended)"
                            if self.cfg.source == "dbip" else
                            "Data: ipdeny - where blocks are registered; VPN/cloud often wrong")
            elif ch == ord("6"):
                self.cfg.ipv6 = not self.cfg.ipv6
                self.dirty = True
            elif ch == ord("b"):
                self.cfg.backend = BACKENDS[(BACKENDS.index(self.cfg.backend) + 1) % len(BACKENDS)]
                self.dirty = True
                self.msg = "Backend: %s" % self.backend_label()
                if self.cfg.backend == "ufw" and self.auto_backend != "ufw":
                    self.msg += " - note: ufw is not enabled, rules apply once it is"
            elif ch == ord("t"):
                self.edit_trusted()
            elif ch == ord("w"):
                self.whitelist_menu()
            elif ch == ord("c"):
                if self.confirm("Clear the whole selection?"):
                    self.tree.clear()
                    self.dirty = True
            elif ch == ord("s"):
                self.save()
            elif ch == ord("a"):
                if self.save():
                    return "apply"
            elif ch in (ord("q"), ord("Q")):
                if self.dirty:
                    ans = self.confirm("Unsaved changes. Save before quitting?")
                    if ans is None or (ans and not self.save()):
                        continue
                return "saved" if self.saved else None


def load_tree(cfg: Config) -> SelectionTree:
    store, offline = reader_store(cfg.source)
    codes = set()
    for f in (4, 6):
        codes |= store.index(f, offline=offline, max_age=MAX_AGE) or set()
    if not codes:
        codes = set(COUNTRIES)
    tree = SelectionTree(codes, cfg.countries)
    for g in tree.groups:
        g.expanded = tree.state(g) == PARTIAL
    return tree


def setup_terminal() -> None:
    """Check the terminal before anything is downloaded; ValueError if unusable."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError("the configuration UI needs a terminal")
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:  # e.g. LANG=sv_SE.UTF-8 sent over SSH, not installed here
        try:
            locale.setlocale(locale.LC_ALL, "C.UTF-8")
        except locale.Error:
            pass
    os.environ.setdefault("ESCDELAY", "25")
    term = os.environ.get("TERM", "")
    try:
        curses.setupterm(term or None, sys.stdout.fileno())
    except curses.error:
        raise ValueError("terminal type %r is not supported here; try "
                         "`TERM=xterm-256color sudo geowall`" % term)


def run(cfg_path: str) -> Optional[str]:
    """'apply', 'saved' (saved but not applied) or None."""
    cfg = cfgmod.load(cfg_path)
    setup_terminal()
    print("Loading the country list (%s) ..." % open_store(cfg.source).name, flush=True)
    tree = load_tree(cfg)
    try:
        return curses.wrapper(lambda scr: App(scr, cfg, cfg_path, tree).run())
    except curses.error as e:
        raise ValueError("the terminal UI failed: %s" % e)
