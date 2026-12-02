"""Command line entry point."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from . import __version__
from . import check as checkmod
from . import config as cfgmod
from . import stats
from . import whitelist as wlmod
from .config import Config
from .countries import CONTINENTS, EXCLUDED, lookup
from .firewall import (FAMILIES, LOCAL_NETS, UFW_RULES, Firewall, FirewallError, Runner,
                       country_set)
from .ipdeny import MAX_AGE, STATE_DIR, close_connection, safe_text
from .sources import LABELS, Store, open_store, reader_store
from .whitelist import Whitelist, WhitelistStore, whitelist_dir

LOCK_PATH = "/run/geowall.lock"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
APPLIED_FILE = os.path.join(STATE_DIR, "applied.conf")
APPLIED_WHITELISTS = os.path.join(STATE_DIR, "applied-whitelists.json")
APPLIED_SETS = os.path.join(STATE_DIR, "applied-sets.json")
# Per family. Real data for every country is about 0.8 million (DB-IP, IPv6).
MAX_NETWORKS = 3000000


class GeoWallError(Exception):
    pass


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def need_root(dry_run: bool = False) -> None:
    if not dry_run and os.geteuid() != 0:
        raise GeoWallError("this command must be run as root (try sudo)")


@contextlib.contextmanager
def lock(enabled: bool = True) -> Iterator[None]:
    if not enabled:
        yield
        return
    with cfgmod.open_lock(LOCK_PATH) as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print("geowall: waiting for another geowall run to finish...", file=sys.stderr)
            fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def brief(codes: Sequence[str], limit: int = 6) -> str:
    """'AD, AL, ... (+41 more)' for long country lists."""
    if not codes:
        return "(none)"
    shown = ", ".join(c.upper() for c in codes[:limit])
    return shown if len(codes) <= limit else "%s ... (+%d more)" % (shown, len(codes) - limit)


def split_trusted(items: Sequence[str]) -> Dict[int, List[str]]:
    out: Dict[int, List[str]] = {4: [], 6: []}
    for item in items:
        net = ipaddress.ip_network(item, strict=False)
        out[net.version].append(str(net))
    return out


DOWNLOAD_WORKERS = 4  # ipdeny allows at most 5 concurrent connections per IP


def fetch_zones(store: Store, jobs: Sequence[Tuple[str, int]], offline: bool = False,
                max_age: Optional[float] = None) -> List[Tuple[Optional[List[str]], str]]:
    """(networks or None, source) for each (code, family), downloading in parallel."""
    def get(job: Tuple[str, int]) -> Tuple[Optional[List[str]], str]:
        code, f = job
        if offline:
            got = store.cached(code, f)
            return got, "cache" if got is not None else "no cached zone"
        return store.fetch(code, f, max_age=max_age)

    if offline or len(jobs) < 2:
        return [get(j) for j in jobs]
    close_connection()  # the index download's; the workers open their own
    with ThreadPoolExecutor(DOWNLOAD_WORKERS) as pool:
        return list(pool.map(get, jobs))


def collect(cfg: Config, store: Store, families: Sequence[int], offline: bool,
            max_age: Optional[float] = None) -> Tuple[Dict[int, List[str]], List[str]]:
    """Gather the union of networks for the selected countries per family.

    offline: cache only. max_age: reuse cached zones younger than this
    (None = always download, falling back to the cache on failure).
    """
    warnings: List[str] = []
    jobs: List[Tuple[str, int]] = []
    extra: Dict[int, List[str]] = {}  # cached zones of countries the index no longer lists
    for code in cfg.countries:
        if code in EXCLUDED:
            warnings.append("%s: %s" % (code.upper(), EXCLUDED[code]))
    for f in families:
        index = store.index(f, offline=offline, max_age=max_age)
        for code in cfg.countries:
            if code in EXCLUDED:
                continue
            if index is not None and code not in index:
                old = store.cached(code, f)
                if old is not None:  # dropped from the index: keep what we have
                    warnings.append("%s IPv%d: no longer in %s's index; using the cached copy"
                                    % (code.upper(), f, store.name))
                    extra.setdefault(f, []).extend(old)
                elif f == 4:
                    warnings.append("%s: %s has no IPv4 data" % (code.upper(), store.name))
                continue
            jobs.append((code, f))

    results = fetch_zones(store, jobs, offline, max_age)

    entries: Dict[int, List[str]] = {}
    for f in families:
        nets = set(extra.get(f, []))
        downloaded = cached = 0
        for (code, jf), (got, source) in zip(jobs, results):
            if jf != f:
                continue
            if got is None:
                warnings.append("%s IPv%d: %s" % (code.upper(), f, source))
                continue
            if source == "download":
                downloaded += 1
            else:
                cached += 1
                if source != "cache":  # download failed, older cached copy used
                    warnings.append("%s IPv%d: using %s" % (code.upper(), f, source))
            nets.update(got)
        if len(nets) > MAX_NETWORKS:
            raise GeoWallError("IPv%d: {:,} networks is more than any real data has; refusing "
                               "it".format(len(nets)) % f)
        entries[f] = sorted(nets)
        where = []
        if downloaded:
            where.append("%d downloaded" % downloaded)
        if cached:
            where.append("%d from cache" % cached)
        n = len([c for c in cfg.countries if c not in EXCLUDED])
        print("IPv{}: {:,} networks from {} {}{}".format(
            f, len(nets), n, "country" if n == 1 else "countries",
            " (%s)" % ", ".join(where) if where else ""))
    warnings.extend(store.notes())
    return entries, warnings


def _command_output(args: Sequence[str]) -> Optional[str]:
    """stdout of a read-only helper command; None if it fails or is missing."""
    try:
        proc = subprocess.run(list(args), capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def parse_who(text: str) -> List[str]:
    """Remote hosts from plain `who` output: the '(host)' at the end of a line.
    (`who --ips` would be simpler, but newer coreutils dropped that option.)"""
    hosts = []
    for line in text.splitlines():
        m = re.search(r"\(([^()]*)\)\s*$", line)
        if m:
            hosts.append(m.group(1))
    return hosts


def parse_session_ids(text: str) -> List[str]:
    """Session IDs from `loginctl list-sessions --no-legend` (first column)."""
    return [line.split()[0] for line in text.splitlines() if line.split()]


def valid_ips(hosts: Sequence[str]) -> List[str]:
    """The entries that are IP addresses (not hostnames or X displays), deduplicated."""
    out: List[str] = []
    for h in hosts:
        h = h.strip().split("%", 1)[0]  # drop an IPv6 zone id like fe80::1%eth0
        try:
            addr = ipaddress.ip_address(h)
        except ValueError:
            continue
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if str(addr) not in out:
            out.append(str(addr))
    return out


_HOSTNAME_RE = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def parse_ss_peers(text: str) -> List[str]:
    """Peer addresses from `ss -Htn state established`:
    'Recv-Q Send-Q 10.0.0.2:22 [2001:db8::1]:51234'."""
    peers = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            peers.append(parts[3].rsplit(":", 1)[0].strip("[]"))
    return valid_ips(peers)


def client_ips() -> List[str]:
    """Remote addresses of logged-in users: this process's SSH session (sudo
    removes it from the environment), systemd-logind's sessions and utmp
    (`who`), all of which only list users who have logged in, so bots
    knocking on sshd don't count. Any local user can add a line to utmp
    (tmux's helper does), so its addresses count only while the kernel has
    a connection from them; otherwise anyone could make apply and the daily
    update refuse."""
    hosts = []
    for var in ("SSH_CONNECTION", "SSH_CLIENT"):
        val = os.environ.get(var, "").split()
        if val:
            hosts.append(val[0])
    for sid in parse_session_ids(_command_output(["loginctl", "list-sessions", "--no-legend"])
                                 or ""):
        hosts.append(_command_output(["loginctl", "show-session", sid, "-p", "RemoteHost",
                                      "--value"]) or "")
    utmp = parse_who(_command_output(["who"]) or "")
    peers = _command_output(["ss", "-Htn", "state", "established"])
    if peers is None:  # no ss: trust utmp as it is
        hosts += utmp
    else:  # only what the kernel has a connection from
        live = set(parse_ss_peers(peers))
        hosts += [ip for ip in valid_ips(utmp) if ip in live]
    names = sorted({h.strip() for h in hosts + utmp if _HOSTNAME_RE.fullmatch(h.strip())})
    if names:
        print("warning: can't check sessions from %s: not IP addresses (sshd's UseDNS?)"
              % ", ".join(names), file=sys.stderr)
    return valid_ips(hosts)


def _in_any(addr, nets: Sequence[str]) -> bool:
    for n in nets:
        net = ipaddress.ip_network(n)
        if net.version == addr.version and addr in net:
            return True
    return False


def would_drop(ip: str, cfg: Config, entries: Dict[int, List[str]],
               trusted: Dict[int, List[str]], families: Sequence[int]) -> bool:
    addr = ipaddress.ip_address(ip)
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    f = addr.version
    if f not in families:
        return False
    if _in_any(addr, LOCAL_NETS[f]) or _in_any(addr, trusted.get(f, [])):
        return False
    listed = _in_any(addr, entries.get(f, []))
    return listed if cfg.mode == "block" else not listed


def load_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    cfgmod.write_atomic(STATE_FILE, json.dumps(state, indent=2, sort_keys=True) + "\n")


# The applied snapshot: the config of the last successful `apply`. The timer,
# boot restore and the Docker hook re-apply this, never the saved config, so
# every change goes through apply and its lockout check. `remove` deletes it.
APPLIED_HEADER = """\
# The configuration GeoWall last applied (written by `geowall apply`).
# The daily update, boot restore and Docker hook use this file, so changes
# to /etc/geowall/geowall.conf take effect only with `sudo geowall apply`.
# Do not edit.
"""


def load_applied() -> Optional[Config]:
    """The applied config, or None if nothing is applied (never, or removed)."""
    if not os.path.exists(APPLIED_FILE):
        return None
    return cfgmod.load(APPLIED_FILE)


def load_applied_whitelists() -> List[Whitelist]:
    """The whitelist definitions of the last apply (their contents still
    refresh daily); ValueError if the snapshot is damaged."""
    try:
        with open(APPLIED_WHITELISTS, encoding="utf-8") as fh:
            return wlmod.loads(fh.read())
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as e:
        raise ValueError("%s is unreadable: %s" % (APPLIED_WHITELISTS, e))


def save_applied(cfg: Config, whitelists: Sequence[Whitelist] = ()) -> None:
    cfgmod.write_atomic(APPLIED_WHITELISTS, wlmod.dumps(whitelists))
    cfgmod.save(cfg, APPLIED_FILE, header=APPLIED_HEADER)  # last: it marks the apply as done


def save_applied_sets(cfg: Config, families: Sequence[int], enabled: bool,
                      entries: Dict[int, List[str]], trusted: Dict[int, List[str]],
                      ported: Dict[int, List[str]]) -> None:
    """What was just loaded, exactly: the boot restore loads this, not the
    caches, which may hold data an update downloaded and then refused."""
    sets = {str(f): {"countries": entries.get(f, []), "trusted": trusted.get(f, []),
                     "ports": ported.get(f, [])} for f in families}
    cfgmod.write_atomic(APPLIED_SETS, json.dumps({
        "config": cfgmod.dumps(cfg, header=""), "families": list(families),
        "enabled": enabled, "sets": sets}) + "\n")


def load_applied_sets(cfg: Config) -> Optional[dict]:
    """The sets of the last apply or update; None if there are none (an
    install from before they were saved). ValueError if damaged, or if they
    belong to another config than the applied one."""
    try:
        with open(APPLIED_SETS, encoding="utf-8") as fh:
            snap = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise ValueError("%s is unreadable: %s" % (APPLIED_SETS, e))
    try:
        ok = snap["config"] == cfgmod.dumps(cfg, header="") and isinstance(snap["enabled"], bool) \
            and all(f in (4, 6) and isinstance(snap["sets"][str(f)][kind], list)
                    for f in snap["families"] for kind in ("countries", "trusted", "ports"))
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise ValueError("%s is damaged, or doesn't belong to %s" % (APPLIED_SETS, APPLIED_FILE))
    return snap


def clear_applied() -> None:
    for path in (APPLIED_FILE, APPLIED_WHITELISTS, APPLIED_SETS):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def collect_whitelists(lists: Sequence[Whitelist], offline: bool, max_age: Optional[float]
                       ) -> Tuple[List[str], Dict[int, List[str]], List[str], Dict[str, dict]]:
    """(networks trusted on every port, port-set entries, warnings, per-list
    state) for the whitelists."""
    store = WhitelistStore()
    nets: List[str] = []
    ported: Dict[int, List[str]] = {4: [], 6: []}
    warnings: List[str] = []
    state: Dict[str, dict] = {}
    parts = []
    for wl in lists:
        r = store.fetch(wl, offline=offline, max_age=max_age)
        if r.warning:
            warnings.append("whitelist %s: %s" % (wl.name, r.warning))
        if r.nets is None:
            parts.append("%s unavailable" % wl.name)
            continue
        if wl.ports:
            for f, items in wl.port_entries(r.nets).items():
                ported[f].extend(items)
        else:
            nets.extend(r.nets)
        parts.append("%s %d%s" % (wl.name, len(r.nets), " (cache)" if r.source == "cache" else ""))
        state[wl.name] = {"addresses": len(r.nets), "source": r.source,
                          "time": time.strftime("%Y-%m-%d %H:%M")}
    if parts:
        print("whitelists: " + ", ".join(parts))
    return nets, ported, warnings, state


def _stats_scope(cfg: Config) -> Tuple[List[str], str, str]:
    """Countries, mode and source the live counters belong to: the last run's."""
    state = load_state()
    codes = sorted(set(state.get("countries", [])) | set(cfg.countries))
    return codes, state.get("mode", cfg.mode), state.get("source", cfg.source)


def fold_stats(fw: Firewall, cfg: Config) -> None:
    """Save live counters before they are reset; never fails the caller."""
    try:
        codes, mode, source = _stats_scope(cfg)
        stats.fold(fw, open_store(source), codes, mode)
    except Exception as e:  # noqa: BLE001 - statistics must never block filtering
        print("warning: could not save statistics: %s" % e, file=sys.stderr)


def disable_hooks() -> bool:
    """Fail-safe: take GeoWall out of the packet path (ufw blocks, INPUT and
    DOCKER-USER hooks) but keep the sets, which other rules may reference.
    Never reloads ufw: at boot it hasn't started yet. True if it worked."""
    try:
        cfg = Config()
        Firewall.for_config(cfg, Runner()).sync_rules(cfg, enabled=False, reload=False)
        return True
    except Exception as e:  # noqa: BLE001 - last line of defence
        print("geowall: error: could not remove the GeoWall hooks: %s" % e, file=sys.stderr)
        return False


def _was_used() -> bool:
    """True if GeoWall was ever applied here, so its sets may be referenced
    (ufw's before.rules, or rules saved by netfilter-persistent)."""
    if os.path.exists(APPLIED_FILE) or os.path.exists(STATE_FILE):
        return True
    for path in UFW_RULES.values():
        try:
            with open(path, encoding="utf-8") as fh:
                if "GEOWALL" in fh.read():
                    return True
        except (OSError, UnicodeDecodeError):
            pass
    return False


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def run_apply(cfg: Config, how: str, dry_run: bool = False, force: bool = False,
              offline: bool = False, refresh: bool = False,
              whitelists: Sequence[Whitelist] = (), locked: bool = False) -> int:
    """Load the sets and rules for cfg.

    how: 'apply' (interactive: safety checks, reuses zones cached within
    MAX_AGE unless refresh, records cfg as the applied config), 'update'
    (timer: always checks for new data, refuses data that would cut off a
    logged-in client or shrank by half) or 'restore' (boot: cache only,
    never reloads ufw). update and restore get the applied config, and
    hold the lock already (locked=True).
    """
    with lock(not dry_run and not locked):
        runner = Runner(dry_run=dry_run)
        fw = Firewall.for_config(cfg, runner)
        store = open_store(cfg.source)  # dry runs cache downloads too; the firewall is untouched
        store.force = refresh
        offline = offline or how == "restore"
        max_age = MAX_AGE if how == "apply" and not refresh else None
        print("mode: %s, source: %s, backend: %s\ncountries: %s"
              % (cfg.mode, store.name, fw.backend, brief(cfg.countries)))
        if dry_run and os.geteuid() != 0:
            print("note: not root, so the current firewall state can't be read and everything "
                  "is shown as new (Docker hooks are not shown). Use sudo for an exact preview; "
                  "--dry-run still changes nothing.")
        if not dry_run:
            fold_stats(fw, cfg)  # while the zone files still match the loaded sets
        entries, warnings = collect(cfg, store, fw.families, offline, max_age)
        # Whitelists are small: always fetched again, except at boot (offline).
        wl_nets, ported, wl_warnings, wl_state = collect_whitelists(whitelists, offline, None)
        warnings += wl_warnings
        # The lockout check counts only these: it can't tell which port a client uses.
        trusted = split_trusted(list(cfg.trusted) + wl_nets)

        state = load_state()
        if how == "update":  # before an empty allow-list can switch a family off
            check_update(state, entries, fw.families)

        enabled = True
        if cfg.mode == "allow" and not entries.get(4):
            if how == "restore":
                warnings.append("the IPv4 allow-list is empty (no cache); filtering stays off "
                                "until the next successful update")
                enabled = False
            elif not force:
                raise GeoWallError(
                    "allow mode with an empty IPv4 country list would block everything; "
                    "refusing (select countries, check connectivity, or use --force)")
        if cfg.mode == "allow" and 6 in fw.families and not entries.get(6):
            warnings.append("the IPv6 allow-list is empty; IPv6 is not filtered")
            fw.families.remove(6)
        for w in warnings:
            print("warning: " + w, file=sys.stderr)

        if how in ("apply", "update") and not force:
            clients = client_ips()
            blocked = [ip for ip in clients if would_drop(ip, cfg, entries, trusted, fw.families)]
            if blocked and how == "update":
                raise GeoWallError(
                    "the new data would block these logged-in client addresses: %s; keeping "
                    "the current rules. Add them to 'trusted', then `sudo geowall apply`."
                    % ", ".join(blocked))
            if blocked:
                raise GeoWallError(
                    "these logged-in client addresses would be blocked: %s\n"
                    "Nothing was changed, and the saved config is not active. Add them to "
                    "'trusted' (press t in the TUI), or re-run with --force." % ", ".join(blocked))
            if how == "apply" and cfg.mode == "allow" and not clients:
                print("warning: found no SSH session to check; is your own address allowed?",
                      file=sys.stderr)

        reload = how != "restore"
        if not dry_run:
            # Until this run finishes, the sets and the rules may not match:
            # `hooks` (Docker, boot) must not hook them up in the meantime.
            save_state(dict(state, unsafe="an apply or update did not finish"))
        if not dry_run and state.get("mode") != cfg.mode:
            # Old rules with the new sets would invert the filter: unhook first
            # (also when the old mode is unknown, e.g. a damaged state.json).
            fw.sync_rules(cfg, enabled=False, reload=reload)
        if not dry_run:
            fold_stats(fw, cfg)  # anything counted since the first fold
        fw.load_sets(entries, trusted, ported)
        fw.sync_rules(cfg, enabled=enabled, reload=reload)
        for w in fw.warnings:
            print("warning: " + w, file=sys.stderr)

        if not dry_run:
            # The snapshots first: `unsafe` stays set until they are written.
            if how in ("apply", "update"):
                save_applied_sets(cfg, fw.families, enabled, entries, trusted, ported)
            if how == "apply":
                save_applied(cfg, whitelists)
            save_state({
                "last_run": time.strftime("%Y-%m-%d %H:%M:%S %z"),
                "how": how,
                "backend": fw.backend,
                "mode": cfg.mode,
                "source": cfg.source,
                "countries": cfg.countries,
                "whitelists": wl_state,
                "networks": {str(f): len(entries.get(f, [])) for f in fw.families},
                "warnings": warnings + fw.warnings,
            })
            WhitelistStore().prune(whitelists)
    print("done." if not dry_run else "dry run: the firewall was not changed.")
    return 0


def check_update(state: dict, entries: Dict[int, List[str]], families: Sequence[int]) -> None:
    """The timer applies new data unattended: refuse data that shrank to less
    than half of what is loaded (a broken or tampered download), and keep
    the current rules. `apply` accepts it after a human has looked."""
    before = state.get("networks", {})
    for f in families:
        old, new = before.get(str(f), 0), len(entries.get(f, []))
        if old and (new == 0 or (old >= 100 and new < old // 2)):
            raise GeoWallError(
                "the new IPv%d data has %d networks, less than half of the %d in use; keeping "
                "the current rules. If this is expected, run `sudo geowall apply`." % (f, new, old))


NOT_ACTIVE = "GeoWall is not active (never applied, or removed); `sudo geowall apply` enables it"


def apply_cmd(config_path: str) -> str:
    """The command that applies this config, for hints."""
    if os.path.abspath(config_path) == cfgmod.DEFAULT_PATH:
        return "sudo geowall apply"
    return "sudo geowall -c %s apply" % shlex.quote(config_path)


def apply_saved(config_path: str, **kwargs) -> int:
    """Apply the saved config and the whitelists next to it."""
    if not os.path.exists(config_path):
        raise GeoWallError("not configured yet; run `sudo geowall` to choose countries")
    cfg = cfgmod.load(config_path)
    lists = wlmod.enabled(wlmod.load_dir(whitelist_dir(config_path)), cfg.disabled_whitelists)
    return run_apply(cfg, "apply", whitelists=lists, **kwargs)


def cmd_apply(args) -> int:
    need_root(args.dry_run)
    return apply_saved(args.config, dry_run=args.dry_run, force=args.force,
                       offline=args.offline, refresh=args.refresh)


def cmd_update(args) -> int:
    """Daily timer: refresh the data for the applied config (not the saved one)."""
    need_root(args.dry_run)
    with lock(not args.dry_run):  # read the snapshot only once no apply or remove is running
        cfg = load_applied()
        if cfg is None:
            print("geowall: " + NOT_ACTIVE)
            return 0
        return run_apply(cfg, "update", dry_run=args.dry_run, offline=args.offline,
                         whitelists=load_applied_whitelists(), locked=True)


def mark_unsafe(reason: str) -> None:
    """Keep `hooks` from re-enabling filtering until a run succeeds."""
    try:
        save_state(dict(load_state(), unsafe=safe_text(reason)))
    except OSError as e:
        print("geowall: error: could not save the state: %s" % e, file=sys.stderr)


def cmd_restore(args) -> int:
    """Boot: reload the applied config from the cache, before ufw starts.

    ufw refuses to load a before.rules that references a missing set, which
    leaves the host with a DROP policy and none of ufw's own rules, so the
    sets are created first, before anything that can fail. On any failure the
    hooks are removed: no filtering is better than a broken or inverted one.
    """
    need_root()
    if _was_used():
        try:
            Firewall(Runner(), "iptables", FAMILIES).ensure_sets()
        except FirewallError as e:
            print("geowall: error: %s" % e, file=sys.stderr)
    with lock():
        try:
            cfg = load_applied()
            if cfg is None:
                disable_hooks()  # leftovers, e.g. a ufw block after a failed remove
                return 0
            snap = load_applied_sets(cfg)
            if snap is not None:
                return restore_sets(cfg, snap)
            # applied by a version that didn't save the sets: rebuild them from the cache
            return run_apply(cfg, "restore", whitelists=load_applied_whitelists(), locked=True)
        except Exception as e:  # noqa: BLE001 - fail safe at boot, whatever went wrong
            print("geowall: error: %s" % e, file=sys.stderr)
            disable_hooks()
            mark_unsafe("the boot restore failed: %s" % e)
            print("geowall: filtering is off until the next successful apply or daily update",
                  file=sys.stderr)
            return 1


def restore_sets(cfg: Config, snap: dict) -> int:
    """Boot: load exactly the sets of the last apply or update."""
    fw = Firewall.for_config(cfg, Runner())
    fw.families = [f for f in fw.families if f in snap["families"]]
    sets = {kind: {f: snap["sets"][str(f)][kind] for f in fw.families}
            for kind in ("countries", "trusted", "ports")}
    enabled = snap["enabled"] and bool(fw.families)
    if enabled and cfg.mode == "allow" and 4 in fw.families and not sets["countries"][4]:
        print("warning: the saved IPv4 allow-list is empty; filtering stays off",
              file=sys.stderr)
        enabled = False
    print("mode: %s, restoring the sets of the last apply or update: %s" % (cfg.mode, ", ".join(
        "IPv{} {:,} networks".format(f, len(sets["countries"][f])) for f in fw.families)))
    state = load_state()
    save_state(dict(state, unsafe="the boot restore did not finish"))
    fw.load_sets(sets["countries"], sets["trusted"], sets["ports"])
    fw.sync_rules(cfg, enabled=enabled, reload=False)
    for w in fw.warnings:
        print("warning: " + w, file=sys.stderr)
    state.pop("unsafe", None)
    save_state(dict(state, mode=cfg.mode, source=cfg.source, countries=cfg.countries,
                    restored=time.strftime("%Y-%m-%d %H:%M:%S %z")))
    print("done.")
    return 0


def cmd_hooks(args) -> int:
    """Re-create chains/hooks without re-downloading or reloading the sets:
    after Docker starts, and after netfilter-persistent has loaded its rules.

    Never hooks up sets that may not match the rules (an unfinished apply, a
    failed boot restore), and removes leftover hooks when nothing is applied
    (netfilter-persistent may have restored them after a `remove`)."""
    need_root()
    with lock():
        state = load_state()
        try:
            cfg = load_applied()
        except ValueError as e:
            print("geowall: error: %s" % e, file=sys.stderr)
            cfg = None
        if cfg is not None and not state.get("unsafe") and state.get("mode") != cfg.mode:
            state["unsafe"] = "the loaded sets may not be for %s mode, the applied config's" % (
                cfg.mode)
            mark_unsafe(state["unsafe"])
        if cfg is None or state.get("unsafe"):
            if state.get("unsafe") and cfg is not None:
                print("geowall: not re-hooking: %s. Run `sudo geowall apply`."
                      % state["unsafe"], file=sys.stderr)
            if _was_used():
                disable_hooks()
            return 0 if cfg is None else 1
        fw = Firewall.for_config(cfg, Runner())
        fw.ensure_sets()
        fold_stats(fw, cfg)  # reloading the chains resets their counters
        if cfg.mode == "allow":  # an empty allow-list would drop everything
            fw.families = [f for f in fw.families if fw.set_count(country_set(f))]
        # Reload ufw if its block changed (e.g. after an upgrade): otherwise
        # the file would match from now on and no apply would ever load it.
        fw.sync_rules(cfg, enabled=bool(fw.families))
        for w in fw.warnings:
            print("warning: " + w, file=sys.stderr)
    return 0


def applied_note(cfg: Config, config_path: str) -> str:
    """How the saved config relates to what is active."""
    try:
        applied = load_applied()
    except ValueError as e:
        return "unreadable (%s)" % e
    if applied is None:
        return "no; `%s` enables it" % apply_cmd(config_path)
    unsafe = load_state().get("unsafe")
    if unsafe:
        return "unsure: %s; run `%s`" % (unsafe, apply_cmd(config_path))
    if cfgmod.dumps(applied) != cfgmod.dumps(cfg):
        return "yes, but the config has changes that are not applied yet (%s)" \
            % apply_cmd(config_path)
    return "yes"


def cmd_status(args) -> int:
    cfg = cfgmod.load(args.config)
    print("config:   %s%s" % (args.config, "" if os.path.exists(args.config) else " (missing)"))
    print("active:   %s" % applied_note(cfg, args.config))
    print("mode:     %s (action %s, ipv6 %s, docker %s, log %s)" % (
        cfg.mode, cfg.action, "yes" if cfg.ipv6 else "no", cfg.docker, "yes" if cfg.log else "no"))
    month = getattr(open_store(cfg.source, STATE_DIR), "data_month", lambda: None)()
    print("source:   %s%s" % (LABELS[cfg.source], ", data from %s" % month if month else ""))
    print(textwrap.fill(", ".join(c.upper() for c in cfg.countries) or "(none)", width=78,
                        initial_indent="countries: ", subsequent_indent=" " * 11))
    if cfg.trusted:
        print("trusted:  %s" % ", ".join(cfg.trusted))
    state = load_state()
    for line in whitelist_status(cfg, args.config, state):
        print(line)
    if state:
        print("last run: %s (%s)" % (state.get("last_run", "?"), state.get("how", "?")))
        for w in state.get("warnings", []):
            print("  warning: %s" % w)
    else:
        print("last run: never")
    root = os.geteuid() == 0
    fw = Firewall.for_config(cfg, Runner()) if root else None
    codes, mode, source = _stats_scope(cfg)
    data = stats.current(fw, open_store(source), codes, mode)
    if data:
        tot = stats.summarize(data)["total"]
        print("blocked:  {:,} packets ({}) since {}   (details: geowall stats)".format(
            tot[0], human_bytes(tot[1]), data["since"][:10]))
    if fw is None:
        print("(run as root to see live firewall state)")
        return 0
    for line in fw.status_lines():
        print(line)
    return 0


def whitelist_status(cfg: Config, config_path: str, state: dict) -> List[str]:
    """'whitelists:' lines for status: what is applied, and unapplied edits."""
    try:
        applied = load_applied_whitelists()
    except ValueError as e:
        return ["whitelists: %s" % e]
    try:
        files: Optional[List[Whitelist]] = wlmod.load_dir(whitelist_dir(config_path))
    except ValueError as e:
        files = None
        problem = "  error: %s" % e
    if not applied and not files:
        return [] if files is not None else ["whitelists: (none applied)", problem]
    info = state.get("whitelists", {})
    parts = []
    for wl in applied:
        st = info.get(wl.name)
        parts.append("%s (%s)" % (wl.name, "%d address%s, %s%s" % (
            st["addresses"], "" if st["addresses"] == 1 else "es", st["time"],
            ", on %s" % wl.ports_label() if wl.ports else "")
            if st else "unavailable"))
    applied_names = {wl.name for wl in applied}
    parts += ["%s (off)" % wl.name for wl in files or ()
              if wl.name in cfg.disabled_whitelists and wl.name not in applied_names]
    lines = [textwrap.fill(", ".join(parts) or "(none applied)", width=78,
                           initial_indent="whitelists: ", subsequent_indent=" " * 12)]
    if files is None:
        lines.append(problem)
    elif os.path.exists(APPLIED_FILE) and \
            {w.name: w for w in wlmod.enabled(files, cfg.disabled_whitelists)} != \
            {w.name: w for w in applied}:
        lines.append("  note: whitelists changed since the last apply (%s)"
                     % apply_cmd(config_path))
    return lines


def _quiet_applied() -> Config:
    """The applied config, else defaults: for jobs that must not fail on a
    broken config file, like saving the statistics at shutdown."""
    try:
        return load_applied() or Config()
    except ValueError:
        return Config()


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return "%d %s" % (n, unit) if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024.0
    return "%.1f TB" % n


def _age(since: str) -> str:
    try:
        then = time.mktime(time.strptime(since[:19], "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return ""
    hours = (time.time() - then) / 3600
    if hours < 1:
        return " (less than an hour)"
    n, unit = (round(hours), "hour") if hours < 48 else (round(hours / 24), "day")
    return " (%d %s%s)" % (n, unit, "" if n == 1 else "s")


def cmd_stats(args) -> int:
    if args.save or args.reset:
        need_root()
        if not os.path.exists(STATE_FILE):
            return 0  # never applied: nothing to save
        cfg = _quiet_applied()
        with lock():
            fw = Firewall.for_config(cfg, Runner())
            if args.save:
                fold_stats(fw, cfg)
                return 0
            codes, mode, source = _stats_scope(cfg)
            _, members = stats.live(fw, open_store(source), codes, mode)
            fw.zero_counters(members)
            stats.save(stats.empty())
        print("Statistics reset.")
        return 0

    cfg = _quiet_applied()
    root = os.geteuid() == 0
    fw = Firewall.for_config(cfg, Runner()) if root else None
    codes, mode, source = _stats_scope(cfg)
    data = stats.current(fw, open_store(source), codes, mode)
    if data is None:
        print("No statistics yet; counting starts with the first `sudo geowall apply`.")
        return 0
    s = stats.summarize(data)
    print("Blocked since %s%s%s" % (data["since"][:16], _age(data["since"]),
                                    "" if root else "  (saved totals; run as root for live numbers)"))
    rows = [("host", s["host"])]
    if any(k.startswith("docker") for k in data["dropped"]):
        rows.append(("docker", s["docker"]))
    rows.append(("total", s["total"]))
    for label, (p, b) in rows:
        print("  {:<7} {:>12,} packets {:>10}".format(label, p, human_bytes(b)))
    if s.get("v6", [0])[0]:
        print("          IPv4 {:,}, IPv6 {:,}".format(s.get("v4", [0])[0], s["v6"][0]))

    countries = sorted(data["countries"].items(), key=lambda kv: -kv[1][0])
    if countries:
        total = sum(p for p, _ in data["countries"].values()) or 1
        shown = countries if args.top <= 0 else countries[:args.top]
        print("\nBy country:")
        for code, (p, b) in shown:
            name = "(no longer listed)" if code == stats.UNKNOWN else lookup(code)[0]
            print("  {:<3} {:<24} {:>12,} {:>6.1f}% {:>10}".format(
                code.upper(), name[:24], p, 100.0 * p / total, human_bytes(b)))
        if len(countries) > len(shown):
            print("  ... %d more (use -n 0 to show all)" % (len(countries) - len(shown)))
    elif mode == "allow":
        print("\nPer-country numbers are only collected in block mode.")
    print("\nPackets, not connections: one blocked connection attempt is usually 1-3 packets.")
    return 0


def cmd_check(args) -> int:
    cfg = cfgmod.load(args.config)
    try:
        ips = [checkmod.parse_ip(a) for a in args.ips]
    except ValueError as e:
        raise GeoWallError(str(e))
    files = checkmod.ZoneFiles(cfg.source)
    src = files.own.name
    selected = [c for c in cfg.countries if c not in EXCLUDED]
    reader, offline = reader_store(cfg.source)
    if not offline:
        files.own = reader  # the same cache: one store, one download attempt, one set of notes
    missing: Dict[int, List[str]] = {}  # selected lists we have no data for
    for f in sorted(checkmod.by_family(ips)):
        index = reader.index(f, offline=offline, max_age=MAX_AGE) or set()  # DB-IP: all countries
        listed = [c for c in selected if not index or c in index]  # others have no networks
        need = files.missing(listed, f) if (f == 4 or cfg.ipv6) else []
        if args.all:
            need = sorted(set(need) | set(files.missing(sorted(index - set(EXCLUDED)), f)))
        if need:
            print("Downloading %d IPv%d country lists from %s (cached for next time)%s"
                  % (len(need), f, src, ", this can take a minute or two ..." if len(need) > 40 else " ..."),
                  flush=True)
            jobs = [(c, f) for c in need]
            for (code, _), (got, how) in zip(jobs, fetch_zones(files.own, jobs)):
                if got is None and code in listed:
                    print("warning: %s IPv%d: %s" % (code.upper(), f, how), file=sys.stderr)
        if f == 4 or cfg.ipv6:
            missing[f] = files.missing(listed, f)
    for note in reader.notes() + (files.own.notes() if files.own is not reader else []):
        print("warning: " + note, file=sys.stderr)
    whitelisted = whitelist_contents(cfg, args.config)
    every_port = [(name, nets) for name, nets, ports in whitelisted if not ports]
    by_port = [w for w in whitelisted if w[2]]

    print("mode: %s, source: %s, %d %s selected\n" % (cfg.mode, src, len(selected),
                                          "country" if len(selected) == 1 else "countries"))
    live = Firewall.for_config(cfg, Runner()) if os.geteuid() == 0 else None
    width = max(len(str(ip)) for ip in ips)
    rc = 0
    for ip in ips:
        blocked, reason, hits = checkmod.explain(ip, cfg, files.find, files.cached_codes(ip.version),
                                                 source_name=src, whitelisted=every_port)
        verdict = "BLOCKED" if blocked else "allowed"
        if reason.startswith("not in any selected") and missing.get(ip.version):
            # It may be in a list we couldn't get: don't guess.
            verdict, rc = "unknown", 1
            reason = "no %s data for %s (download failed; see warnings)" % (
                src, ", ".join(c.upper() for c in missing[ip.version]))
        elif reason == "not in any selected country's list":
            if args.all or cfg.source == "dbip":  # DB-IP data always covers every country
                reason += "; %s doesn't list it under any country" % src
            else:
                reason += " (add --all to find which country %s lists it as)" % src
        print("  %-*s  %s  %s" % (width, ip, verdict, reason))
        if blocked:
            for exception in checkmod.port_exceptions(ip, by_port):
                print("  %-*s  %s" % (width, "", exception))
        if live is not None and reason.startswith(("listed", "not in")):
            name = country_set(ip.version)
            note = None
            if not live.set_exists(name):
                note = "GeoWall is not active on this machine (no rules loaded)"
            elif live.r.probe(["ipset", "test", name, str(ip)]) != bool(hits):
                note = "the live firewall differs from the config; run `sudo geowall apply`"
            if note:
                print("  %-*s  note: %s" % (width, "", note))
    return rc


def whitelist_contents(cfg: Config, config_path: str) -> List[Tuple[str, List[str], List[str]]]:
    """(name, networks, ports) of the enabled whitelists next to the config:
    from root's cache when readable, else downloaded into the caller's own cache."""
    out = []
    own = WhitelistStore()
    system = WhitelistStore(STATE_DIR)
    for wl in wlmod.enabled(wlmod.load_dir(whitelist_dir(config_path)), cfg.disabled_whitelists):
        nets = system.cached(wl) if system.state_dir != own.state_dir else None
        if nets is None:
            r = own.fetch(wl, max_age=MAX_AGE)
            if r.warning:
                print("warning: whitelist %s: %s" % (wl.name, r.warning), file=sys.stderr)
            nets = r.nets
        if nets is not None:
            out.append((wl.name, nets, wl.ports))
    return out


def set_whitelists(args) -> int:
    """`geowall whitelists enable|disable NAME...`: edit the saved config."""
    names = sorted({n.strip().lower() for n in args.names})
    if not names:
        raise GeoWallError("name the whitelists to %s (see `geowall whitelists`)" % args.action)
    known = [wl.name for wl in wlmod.load_dir(whitelist_dir(args.config))]
    unknown = [n for n in names if n not in known]
    if unknown:
        raise GeoWallError("no whitelist named %s in %s (there are: %s)" % (
            ", ".join(unknown), whitelist_dir(args.config), ", ".join(known) or "none"))
    cfg = cfgmod.load(args.config)
    off = set(cfg.disabled_whitelists)
    off = off | set(names) if args.action == "disable" else off - set(names)
    if off == set(cfg.disabled_whitelists):
        print("Nothing to change: %s already %sd." % (", ".join(names), args.action))
        return 0
    cfg.disabled_whitelists = sorted(off)
    try:
        cfgmod.save(cfg, args.config)
    except PermissionError:
        raise GeoWallError("permission denied writing %s (run with sudo)" % args.config)
    print("%s %sd in %s. `%s` makes the change take effect."
          % (", ".join(names), args.action, args.config, apply_cmd(args.config)))
    return 0


def cmd_whitelists(args) -> int:
    """Show each whitelist and what it contains, to get `select` right.
    Downloads into the cache; never touches the firewall."""
    if args.action:
        return set_whitelists(args)
    directory = whitelist_dir(args.config)
    lists = wlmod.load_dir(directory)
    try:
        applied = {wl.name: wl for wl in load_applied_whitelists()}
    except ValueError:
        applied = {}
    if not lists and not applied:
        print("No whitelists in %s (see the README, section Whitelists)." % directory)
        return 0
    cfg = cfgmod.load(args.config)
    store = WhitelistStore()
    rc = 0
    for wl in lists:
        on = wl.name not in cfg.disabled_whitelists
        print("[%s] %s  %s" % ("x" if on else " ", wl.name, wl.url))
        if wl.format == "json":
            print("    select: %s" % ", ".join(wl.select))
        print("    ports:  %s" % wl.ports_label())
        r = store.fetch(wl, max_age=MAX_AGE)
        if r.nets is None:
            print("    ERROR: %s" % r.warning)
            rc = 1
        else:
            v4 = sum(1 for n in r.nets if ":" not in n)
            print("    %d IPv4 and %d IPv6 entries (%s)" % (
                v4, len(r.nets) - v4, "downloaded" if r.source == "download" else "cached"))
            print(textwrap.fill(", ".join(r.nets[:8]) + (", ..." if len(r.nets) > 8 else ""),
                                width=78, initial_indent="    ", subsequent_indent="    "))
            if r.warning:
                print("    warning: %s" % r.warning)
        if not on:
            print("    off%s; `sudo geowall whitelists enable %s` turns it on" % (
                ", but still active until `sudo geowall apply`" if wl.name in applied else "",
                wl.name))
        elif wl.name not in applied:
            print("    not active yet: `%s` adds it" % apply_cmd(args.config))
        elif applied[wl.name] != wl:
            print("    changed since the last apply: `%s` uses the new version"
                  % apply_cmd(args.config))
        print()
    for name in sorted(set(applied) - {wl.name for wl in lists}):
        print("%s  file removed, but still active until `%s`\n" % (name, apply_cmd(args.config)))
    return rc


def cmd_list(args) -> int:
    cfg = cfgmod.load(args.config)
    store, offline = reader_store(cfg.source)
    codes = store.index(4, offline=offline, max_age=MAX_AGE) or set()
    from .countries import COUNTRIES
    if not codes:
        codes = set(COUNTRIES)
    selected = set(cfg.countries)
    groups: Dict[str, List[Tuple[str, str]]] = {}
    for code in (codes | selected) - set(EXCLUDED):
        if args.selected and code not in selected:
            continue
        name, cont = lookup(code)
        groups.setdefault(cont, []).append((name, code))
    for cont in CONTINENTS:
        if cont not in groups:
            continue
        print(cont)
        for name, code in sorted(groups[cont]):
            print("  [%s] %s  %s" % ("x" if code in selected else " ", code.upper(), name))
    return 0


def cmd_remove(args) -> int:
    """Remove everything and stay removed (the timer and boot no longer
    re-apply) until the next `apply`. Works with a broken config file."""
    need_root(args.dry_run)
    cfg = _quiet_applied()
    with lock(not args.dry_run):
        runner = Runner(dry_run=args.dry_run)
        fw = Firewall.for_config(cfg, runner)
        if not args.dry_run:
            fold_stats(fw, cfg)
            # First, so a remove that is cut short still sticks: with nothing
            # applied, the timer does nothing and boot and re-hooks clean up.
            clear_applied()
        fw.remove()
        for w in fw.warnings:
            print("warning: " + w, file=sys.stderr)
        if args.dry_run:
            print("dry run: the firewall was not changed.")
            return 0
    print("GeoWall rules removed; they stay off until `%s`. The config is kept."
          % apply_cmd(args.config))
    saved = [p for p in SAVED_RULES if _mentions_geowall(p)]
    if saved:
        print("warning: %s still %s to GeoWall, and would fail to load at boot once GeoWall "
              "is uninstalled. Save the current rules again: `sudo netfilter-persistent save`"
              % (" and ".join(saved), "refers" if len(saved) == 1 else "refer"), file=sys.stderr)
    return 0


SAVED_RULES = ("/etc/iptables/rules.v4", "/etc/iptables/rules.v6")  # netfilter-persistent


def _mentions_geowall(path: str) -> bool:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return "geowall" in fh.read()
    except OSError:
        return False


def cmd_config(args) -> int:
    from . import tui
    result = tui.run(args.config)
    if result == "apply":
        need_root()
        return apply_saved(args.config)
    if result == "saved":
        print("Saved %s. The changes take effect with `%s` "
              "(or press a in the tree view)." % (args.config, apply_cmd(args.config)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="geowall",
        description="Country based allow/block lists for ufw and iptables.")
    p.add_argument("-c", "--config", default=cfgmod.DEFAULT_PATH,
                   help="config file (default: %(default)s)")
    p.add_argument("--version", action="version", version="geowall " + __version__)
    sub = p.add_subparsers(dest="cmd", metavar="command")
    sub.add_parser("config", help="interactive country selection (default)")
    for name, helptext in (("apply", "download zones and apply the rules"),
                           ("update", "refresh the data for the applied config (used by the timer)")):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("--dry-run", action="store_true", help="show what would change")
        sp.add_argument("--offline", action="store_true", help="use cached zones only")
        if name == "apply":
            sp.add_argument("--refresh", action="store_true",
                            help="check for new data now (ipdeny: download every list again)")
            sp.add_argument("--force", action="store_true",
                            help="skip the lockout and empty allow-list checks")
    sub.add_parser("restore", help="reload the applied config from the cache at boot (no network)")
    sub.add_parser("hooks", help="re-create chains and hooks (used at boot and when Docker starts)")
    sub.add_parser("status", help="show configuration and firewall state")
    sp = sub.add_parser("list", help="list countries by continent")
    sp.add_argument("--selected", action="store_true", help="only selected countries")
    sp = sub.add_parser("check", help="explain whether IP addresses would be blocked")
    sp.add_argument("ips", nargs="+", metavar="IP")
    sp.add_argument("--all", action="store_true",
                    help="download every country's list to show where an address is listed")
    sp = sub.add_parser("whitelists", help="show the whitelists, or switch them on and off",
                        description="Without arguments: show each whitelist and what it "
                                    "contains. enable/disable NAME...: switch whitelists on or "
                                    "off in the config; `sudo geowall apply` makes it take effect.")
    sp.add_argument("action", nargs="?", choices=("enable", "disable"))
    sp.add_argument("names", nargs="*", metavar="NAME")
    sp = sub.add_parser("stats", help="show how much has been blocked")
    sp.add_argument("-n", "--top", type=int, default=10, metavar="N",
                    help="countries to show (default 10, 0 = all)")
    sp.add_argument("--reset", action="store_true", help="start counting from zero")
    sp.add_argument("--save", action="store_true",
                    help="save the live counters to the stats file (used at shutdown)")
    sp = sub.add_parser("remove", help="remove all GeoWall rules and sets until the next apply")
    sp.add_argument("--dry-run", action="store_true", help="show what would change")
    return p


class _QuietWhenClosed:
    """stdout that goes quiet when its reader has gone (`geowall list | head`)
    instead of raising, so no command stops halfway, firewall changes
    included. (The default SIGPIPE action would kill even a download whose
    TLS layer writes to a socket the server has closed.)"""

    def __init__(self, stream) -> None:
        self._stream = stream

    def _gone(self) -> None:
        try:  # point the descriptor at /dev/null: the exit-time flush succeeds too
            fd = os.open(os.devnull, os.O_WRONLY)
            os.dup2(fd, self._stream.fileno())
            os.close(fd)
        except (OSError, ValueError):
            pass

    def write(self, text: str) -> int:
        try:
            return self._stream.write(text)
        except BrokenPipeError:
            self._gone()
            return len(text)

    def flush(self) -> None:
        try:
            self._stream.flush()
        except BrokenPipeError:
            self._gone()

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def main(argv: Optional[Sequence[str]] = None) -> int:
    if not isinstance(sys.stdout, _QuietWhenClosed):
        sys.stdout = _QuietWhenClosed(sys.stdout)
    args = build_parser().parse_args(argv)
    cmd = args.cmd or "config"
    try:
        return {
            "apply": cmd_apply,
            "update": cmd_update,
            "restore": cmd_restore,
            "config": cmd_config,
            "hooks": cmd_hooks,
            "status": cmd_status,
            "stats": cmd_stats,
            "check": cmd_check,
            "list": cmd_list,
            "whitelists": cmd_whitelists,
            "remove": cmd_remove,
        }[cmd](args)
    except (GeoWallError, FirewallError, ValueError, OSError) as e:
        print("geowall: error: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
