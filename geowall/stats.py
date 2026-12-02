"""Blocked-traffic statistics.

The kernel counts what GeoWall drops: totals on the DROP/REJECT rules, and
per network on the country sets (ipset 'counters'), which maps to countries.
Those live counters reset whenever rules or sets are reloaded and at reboot,
so `fold` adds them to stats.json and zeroes them first. What is shown is
always saved totals + live counters.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .config import write_atomic
from .firewall import FAMILIES, Firewall
from .ipdeny import STATE_DIR
from .sources import Store

STATS_FILE = os.path.join(STATE_DIR, "stats.json")
UNKNOWN = "??"  # a network that is no longer in any cached zone

Counts = Dict[str, List[int]]  # key -> [packets, bytes]


def empty() -> dict:
    return {"since": time.strftime("%Y-%m-%d %H:%M:%S %z"), "dropped": {}, "countries": {}}


def _valid_counts(d: object) -> bool:
    return isinstance(d, dict) and all(
        isinstance(v, list) and len(v) == 2 and all(isinstance(n, int) for n in v)
        for v in d.values())


def load(path: str = STATS_FILE) -> Optional[dict]:
    """Saved totals; None if there are none. ValueError if the file is damaged."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise ValueError("%s is unreadable: %s" % (path, e))
    if not (isinstance(data, dict) and _valid_counts(data.get("dropped", {}))
            and _valid_counts(data.get("countries", {}))):
        raise ValueError("%s is damaged" % path)
    base = empty()
    base.update(data)
    return base


def _load_for_update(path: str) -> dict:
    """Saved totals to add to. A damaged file is kept aside, not overwritten."""
    try:
        return load(path) or empty()
    except ValueError as e:
        bad = path + ".bad"
        os.replace(path, bad)
        print("warning: %s; kept it as %s and started counting again" % (e, bad),
              file=sys.stderr)
        return empty()


def save(data: dict, path: str = STATS_FILE) -> None:
    write_atomic(path, json.dumps(data, indent=1, sort_keys=True) + "\n")


def add(into: Counts, more: Counts) -> None:
    for k, (p, b) in more.items():
        cur = into.setdefault(k, [0, 0])
        cur[0] += p
        cur[1] += b


def network_owners(store: Store, codes: Iterable[str], family: int) -> Dict[str, str]:
    """{network: country code} from the cached zone files."""
    owners = {}
    for code in codes:
        try:
            with open(store.zone_path(code, family), encoding="ascii") as fh:
                for line in fh:
                    net = line.strip()
                    if net:
                        owners[net] = code
        except OSError:
            continue
    return owners


def live(fw: Firewall, store: Store, codes: Iterable[str],
         mode: str) -> Tuple[dict, Dict[int, List[str]]]:
    """Live counters as a stats dict, plus the set members that had hits.

    Per-country numbers only exist in block mode: in allow mode the dropped
    traffic is, by definition, not in any country set.
    """
    data = {"dropped": fw.rule_counters(), "countries": {}}
    members: Dict[int, List[str]] = {}
    if mode == "block":
        codes = list(codes)
        for f in FAMILIES:
            hits = fw.set_counters(f)
            if not hits:
                continue
            members[f] = list(hits)
            owners = network_owners(store, codes, f)
            per_country: Counts = {}
            for net, pb in hits.items():
                add(per_country, {owners.get(net, UNKNOWN): pb})
            add(data["countries"], per_country)
    return data, members


def _nonzero(data: dict) -> bool:
    return any(p for p, _ in list(data["dropped"].values()) + list(data["countries"].values()))


def fold(fw: Firewall, store: Store, codes: Sequence[str], mode: str,
         path: str = STATS_FILE) -> None:
    """Move the live counters into the stats file (before anything resets
    them). Saved first: if saving fails, the counts stay in the kernel. Every
    member that had hits is zeroed, also in sets that aren't reloaded next
    (geowall6 after IPv6 is switched off), so nothing is counted twice."""
    snap, members = live(fw, store, codes, mode)
    total = _load_for_update(path)
    if _nonzero(snap):
        add(total["dropped"], snap["dropped"])
        add(total["countries"], snap["countries"])
        save(total, path)
        fw.zero_counters(members)
    else:
        save(total, path)


def current(fw: Optional[Firewall], store: Store, codes: Sequence[str], mode: str,
            path: str = STATS_FILE) -> Optional[dict]:
    """Saved totals plus live counters (live only when fw is given)."""
    try:
        total = load(path)
    except ValueError:
        total = None  # reported, and kept aside, by the next fold
    if fw is None:
        return total
    total = total or empty()
    snap, _ = live(fw, store, codes, mode)
    add(total["dropped"], snap["dropped"])
    add(total["countries"], snap["countries"])
    return total


def summarize(data: dict) -> Dict[str, List[int]]:
    """{'host': [p, b], 'docker': [p, b], 'total': [p, b]} plus per family."""
    out: Counts = {"host": [0, 0], "docker": [0, 0], "total": [0, 0]}
    for key, pb in data["dropped"].items():
        kind = "docker" if key.startswith("docker") else "host"
        add(out, {kind: pb, "total": pb, "v" + key[-1]: pb})
    return out
