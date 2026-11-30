"""Stored SSH identity lookup for explicit targets."""

from __future__ import annotations

# Built-in imports
from argparse import Namespace
from typing import TYPE_CHECKING

# Local application/library specific imports
from winlabkit.cli.targets import _resolve_identity
from winlabkit.core.store import ProfileStore

if TYPE_CHECKING:
    from pathlib import Path


def test_identity_is_found_by_address_for_ip_targets(tmp_path: Path) -> None:
    store = tmp_path / "lab.db"
    key = tmp_path / "lab1_ed25519"
    key.write_text("key", encoding="ascii")
    with ProfileStore(store) as profiles:
        profiles.record_inventory({"computerName": "LAB1"}, kind="remote", address="192.0.2.7")
        profiles.record_identity("LAB1", str(key))
    args = Namespace(store=store, host="192.0.2.7", vm=None)
    assert _resolve_identity(args) == str(key)


def test_identity_is_found_by_host_name(tmp_path: Path) -> None:
    store = tmp_path / "lab.db"
    key = tmp_path / "lab2_ed25519"
    key.write_text("key", encoding="ascii")
    with ProfileStore(store) as profiles:
        profiles.record_identity("LAB2", str(key))
    assert _resolve_identity(Namespace(store=store, host="lab2", vm=None)) == str(key)


def test_unreadable_database_falls_back_to_key_files(tmp_path: Path) -> None:
    store = tmp_path / "not-a-database"
    store.mkdir()
    assert _resolve_identity(Namespace(store=store, host="192.0.2.8", vm=None)) is None
