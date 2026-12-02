"""Country data sources: pick the store for `source = dbip | ipdeny`."""

from __future__ import annotations

from typing import Optional, Tuple, Union

from .dbip import DbipStore
from .ipdeny import STATE_DIR, ZoneStore

Store = Union[ZoneStore, DbipStore]

LABELS = {
    "dbip": "DB-IP Lite (where addresses are used)",
    "ipdeny": "ipdeny.com (where address blocks are registered)",
}


def open_store(source: str, state_dir: Optional[str] = None) -> Store:
    if source == "ipdeny":
        return ZoneStore(state_dir)
    return DbipStore(state_dir)


def reader_store(source: str) -> Tuple[Store, bool]:
    """(store, offline) for looking things up (list, check, the tree view).
    A non-root user reads root's cache when there is one, instead of
    downloading a copy of the data into ~/.cache."""
    own = open_store(source)
    system = open_store(source, STATE_DIR)
    if own.state_dir != system.state_dir and system.index(4, offline=True):
        return system, True
    return own, False
