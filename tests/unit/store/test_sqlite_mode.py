"""S5.1: a store the library creates is ``0600`` (and so are its WAL sidecars); a file someone
else created is never chmod-ed, only reported (``SG707``)."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from schemaguru.guru import Guru
from schemaguru.store.open import open_store
from schemaguru.store.sqlite import SQLiteStore
from tests.unit.store.contract import tbl, tref

posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")


def mode(p: Path | str) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


def codes(s: SQLiteStore) -> list[str]:
    return [d.code for d in s.diagnostics]


def made_0644(p: Path) -> None:
    """A store with data in it, created by someone else with a world-readable mode."""
    s = SQLiteStore(p)
    s.upsert_tables([tbl("orders")])
    s.close()
    os.chmod(p, 0o644)


@posix
def test_fresh_store_file_is_0600(tmp_path: Path) -> None:
    SQLiteStore(tmp_path / "s.db").close()
    assert mode(tmp_path / "s.db") == 0o600


@posix
def test_wal_sidecars_are_0600_while_open(tmp_path: Path) -> None:
    p = tmp_path / "s.db"
    s = SQLiteStore(p)
    try:
        s.upsert_tables([tbl("orders")])
        for side in ("s.db-wal", "s.db-shm"):
            assert mode(tmp_path / side) == 0o600, side
    finally:
        s.close()


@posix
@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
def test_fresh_store_is_0600_under_any_umask(tmp_path: Path, umask: int) -> None:
    old = os.umask(umask)
    try:
        SQLiteStore(tmp_path / "s.db").close()
    finally:
        os.umask(old)
    assert mode(tmp_path / "s.db") == 0o600


@posix
def test_nested_new_store_is_0600(tmp_path: Path) -> None:
    p = tmp_path / "a" / "b" / "s.db"
    SQLiteStore(p).close()
    assert mode(p) == 0o600


@posix
def test_guru_and_open_store_create_0600(tmp_path: Path) -> None:
    Guru(store=tmp_path / "g.db").close()
    open_store(str(tmp_path / "o.db")).close()
    assert mode(tmp_path / "g.db") == 0o600 and mode(tmp_path / "o.db") == 0o600


@posix
@pytest.mark.parametrize("readonly", [False, True])
def test_existing_0644_store_is_left_and_reported_sg707(tmp_path: Path, readonly: bool) -> None:
    p = tmp_path / "s.db"
    made_0644(p)
    s = SQLiteStore(p, readonly=readonly)
    try:
        assert codes(s) == ["SG707"]
        assert s.table(tref("orders")) is not None  # never truncated
    finally:
        s.close()
    assert mode(p) == 0o644  # reported, never chmod-ed


@posix
def test_existing_0600_store_has_no_sg707(tmp_path: Path) -> None:
    p = tmp_path / "s.db"
    made_0644(p)
    os.chmod(p, 0o600)
    s = SQLiteStore(p)
    try:
        assert codes(s) == []
    finally:
        s.close()


def test_fresh_store_has_no_sg707(tmp_path: Path) -> None:
    s = SQLiteStore(tmp_path / "s.db")
    try:
        assert codes(s) == []
    finally:
        s.close()


def test_memory_store_unaffected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    s = SQLiteStore(":memory:")
    try:
        assert codes(s) == [] and os.listdir(tmp_path) == []
    finally:
        s.close()


def test_reopen_keeps_data(tmp_path: Path) -> None:
    p = tmp_path / "s.db"
    s = SQLiteStore(p)
    s.upsert_tables([tbl("orders")])
    s.close()
    s = SQLiteStore(p)
    try:
        assert s.table(tref("orders")) is not None and codes(s) == []
    finally:
        s.close()


def test_tilde_path_lands_under_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, cwd = tmp_path / "home", tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows expanduser
    monkeypatch.chdir(cwd)
    s = SQLiteStore("~/kb/s.db")
    s.upsert_tables([tbl("orders")])
    s.close()
    assert (home / "kb" / "s.db").is_file()
    assert not (cwd / "~").exists()
    r = SQLiteStore("~/kb/s.db", readonly=True)
    try:
        assert r.table(tref("orders")) is not None
    finally:
        r.close()


@posix
def test_dangling_symlink_store_target_is_created_0600(tmp_path: Path) -> None:
    target, link = tmp_path / "real" / "s.db", tmp_path / "s.db"
    target.parent.mkdir()
    link.symlink_to(target)
    s = SQLiteStore(link)
    try:
        assert codes(s) == []
    finally:
        s.close()
    assert mode(target) == 0o600 and link.is_symlink()


@posix
def test_symlink_to_existing_0644_store_is_left_and_reported_sg707(tmp_path: Path) -> None:
    target, link = tmp_path / "real.db", tmp_path / "s.db"
    made_0644(target)
    link.symlink_to(target)
    s = SQLiteStore(link)
    try:
        assert codes(s) == ["SG707"] and s.table(tref("orders")) is not None
    finally:
        s.close()
    assert mode(target) == 0o644


@posix
def test_existing_empty_0644_file_is_reported_sg707_and_left(tmp_path: Path) -> None:
    p = tmp_path / "s.db"
    p.touch()
    os.chmod(p, 0o644)
    s = SQLiteStore(p)
    try:
        assert codes(s) == ["SG707"]
    finally:
        s.close()
    assert mode(p) == 0o644
