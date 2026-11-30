from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from schemaguru.diagnostics import DiagnosticBag
from schemaguru.guru import Guru
from schemaguru.model.facts import Provenance, Status
from schemaguru.model.joins import JoinRef
from schemaguru.model.refs import ObjectRef
from schemaguru.model.structure import Column, Table
from schemaguru.overlays import apply_dbt, import_dbt
from schemaguru.overlays import dbt as dbt_module
from schemaguru.store.sqlite import SQLiteStore

from .conftest import FIXTURES, bounded, posix_only, stale_fstat

MANIFEST = FIXTURES / "dbt" / "manifest.json"


def test_dbt_relationships_become_declared_joins(store: SQLiteStore) -> None:
    facts = import_dbt(MANIFEST, store)
    assert all(f.provenance is Provenance.DECLARED and f.status is Status.UNVERIFIED for f in facts)
    joins = [f for f in facts if f.kind.name == "JOIN"]
    assert len(joins) == 1 and isinstance(joins[0].subject, JoinRef)
    assert joins[0].subject.canonical() == "shop.orders.customer_id -> shop.customers.customer_id"
    assert joins[0].source == "dbt:manifest:test.shop.rel"


def test_dbt_descriptions_and_expectations(store: SQLiteStore) -> None:
    facts = import_dbt(MANIFEST, store)
    desc = {f.subject.canonical(): f.value["text"] for f in facts if f.kind.name == "DESCRIPTION"}  # type: ignore[union-attr]
    assert desc == {"shop.orders": "One row per order.", "shop.orders.status": "Order state."}
    vals = next(f for f in facts if f.kind.name == "VALUES")
    assert vals.subject == ObjectRef(None, "shop", "orders", "status")
    assert vals.value["values"] == ["paid", "refunded"]
    pk = next(f for f in facts if f.kind.name == "PRIMARY_KEY")
    assert pk.value["columns"] == ["order_id"]
    assert not [f for f in facts if f.kind.name == "NULL_RATE"]  # not_null is not imported


def test_dbt_relationship_cardinality_is_unknown(store: SQLiteStore) -> None:
    join = next(f for f in import_dbt(MANIFEST, store) if f.kind.name == "JOIN")
    assert join.value["cardinality"] is None


def _manifest(tmp_path: Path, tests: dict[str, Any]) -> Path:
    base = json.loads(MANIFEST.read_text(encoding="utf-8"))
    base["nodes"] = {k: v for k, v in base["nodes"].items() if not k.startswith("test.")}
    for name, (tname, col) in tests.items():
        base["nodes"][f"test.shop.{name}"] = {
            "resource_type": "test", "attached_node": "model.shop.orders",
            "test_metadata": {"name": tname, "kwargs": {"column_name": col}},
        }  # fmt: skip
    p = tmp_path / "m.json"
    p.write_text(json.dumps(base), encoding="utf-8")
    return p


def _pks(store: SQLiteStore, path: Path) -> list[Any]:
    return [f.value["columns"] for f in import_dbt(path, store) if f.kind.name == "PRIMARY_KEY"]


def test_dbt_unique_is_pk_only_with_not_null_and_single(store: SQLiteStore, tmp_path: Path) -> None:
    both = _manifest(tmp_path, {"u": ("unique", "order_id"), "n": ("not_null", "order_id")})
    assert _pks(store, both) == [["order_id"]]
    assert _pks(store, _manifest(tmp_path, {"u": ("unique", "order_id")})) == []
    assert _pks(store, _manifest(tmp_path, {"n": ("not_null", "order_id")})) == []
    two = _manifest(
        tmp_path,
        {"u1": ("unique", "order_id"), "u2": ("unique", "customer_id"),
         "n": ("not_null", "order_id")},
    )  # fmt: skip
    assert _pks(store, two) == []


@pytest.mark.parametrize(
    "manifest",
    [
        {"nodes": []},
        {"nodes": {"t": {"resource_type": "test", "attached_node": "m", "test_metadata": {
            "name": "unique", "kwargs": []}}}},
        {"nodes": {"t": {"resource_type": "test", "attached_node": "model.shop.orders",
                         "depends_on": [], "test_metadata": {
            "name": "relationships", "kwargs": {"column_name": "customer_id", "to": 5}}}}},
        {"nodes": {"m": {"resource_type": "model", "name": "orders", "schema": "shop",
                         "columns": []}}},
        {"nodes": {"m": {"resource_type": "model", "name": 5, "schema": ["x"]}}, "sources": 3},
        {"nodes": {"t": {"resource_type": "test", "test_metadata": []}}},
        [],
    ],
)  # fmt: skip
def test_dbt_malformed_manifest_never_raises(
    store: SQLiteStore, tmp_path: Path, manifest: Any
) -> None:
    p = tmp_path / "m.json"
    p.write_text(json.dumps(manifest), encoding="utf-8")
    import_dbt(p, store, diagnostics=DiagnosticBag())


def test_dbt_unreadable_manifest(store: SQLiteStore, tmp_path: Path) -> None:
    bag = DiagnosticBag()
    bad = tmp_path / "m.json"
    bad.write_text("{nope", encoding="utf-8")
    assert import_dbt(bad, store, diagnostics=bag) == []
    assert import_dbt(tmp_path / "none.json", store, diagnostics=bag) == []
    assert [d.code for d in bag] == ["SG209", "SG209"]


def test_unique_count_includes_unresolvable(store: SQLiteStore, tmp_path: Path) -> None:
    m = _manifest(
        tmp_path,
        {"u1": ("unique", "order_id"), "u2": ("unique", "no_such_column"),
         "n": ("not_null", "order_id")},
    )  # fmt: skip
    assert _pks(store, m) == []  # a second unique test exists, even if it cannot be mapped


def test_module_docstring() -> None:
    import schemaguru.overlays.dbt as mod

    doc = mod.__doc__ or ""
    assert "DECLARED" in doc and "UNVERIFIED" in doc and "manifest" in doc


# ----- S4.2: manifest size cap and hostile nesting (security wave 2) --------------------------


def _fact_ids(store: SQLiteStore) -> list[str]:
    return sorted(f.id for f in store.iter_facts())


def test_manifest_over_the_cap_is_refused_unread(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    size = MANIFEST.stat().st_size
    monkeypatch.setattr(dbt_module, "MAX_MANIFEST_BYTES", size - 1)

    def no_read(*a: Any, **k: Any) -> str:
        raise AssertionError("an oversized manifest must not be read")

    monkeypatch.setattr(Path, "read_text", no_read)
    before = _fact_ids(store)
    bag = DiagnosticBag()
    assert import_dbt(MANIFEST, store, diagnostics=bag) == []
    assert apply_dbt(MANIFEST, store, diagnostics=bag) == []
    assert [d.code for d in bag] == ["SG209", "SG209"]
    assert f"{size} bytes" in next(iter(bag)).message and f"{size - 1}" in next(iter(bag)).message
    assert _fact_ids(store) == before


def test_manifest_at_the_cap_still_loads(
    store: SQLiteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dbt_module, "MAX_MANIFEST_BYTES", MANIFEST.stat().st_size)
    bag = DiagnosticBag()
    facts = import_dbt(MANIFEST, store, diagnostics=bag)
    assert "SG209" not in [d.code for d in bag]
    assert [f.kind.name for f in facts if f.kind.name == "JOIN"] == ["JOIN"]


def test_manifest_cap_is_half_a_gibibyte() -> None:
    assert dbt_module.MAX_MANIFEST_BYTES == 512 * 1024 * 1024


def test_deeply_nested_manifest_never_raises(store: SQLiteStore, tmp_path: Path) -> None:
    p = tmp_path / "deep.json"
    p.write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")
    before = _fact_ids(store)
    bag = DiagnosticBag()
    assert import_dbt(p, store, diagnostics=bag) == []
    assert apply_dbt(p, store, diagnostics=bag) == []
    diags = Guru(store=store).import_dbt(p)
    assert [d.code for d in bag] == ["SG209", "SG209"]
    assert [d.code for d in diags] == ["SG209"]
    assert _fact_ids(store) == before


# ----- S4.5: a non-regular manifest is refused, never read (security wave 2) -----------------


@posix_only
@pytest.mark.parametrize("via_symlink", [False, True], ids=["fifo", "symlink-to-fifo"])
def test_fifo_manifest_is_refused_not_read(
    store: SQLiteStore, tmp_path: Path, via_symlink: bool
) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    path = fifo
    if via_symlink:
        path = tmp_path / "manifest.json"
        path.symlink_to(fifo)
    before = _fact_ids(store)
    bag = DiagnosticBag()
    t = time.perf_counter()
    assert bounded(lambda: import_dbt(path, store, diagnostics=bag), fifo) == []
    assert bounded(lambda: apply_dbt(path, store, diagnostics=bag), fifo) == []
    assert time.perf_counter() - t < 2
    assert [d.code for d in bag] == ["SG209", "SG209"]
    assert "not a regular file" in next(iter(bag)).message
    assert _fact_ids(store) == before


@posix_only
def test_symlink_to_regular_manifest_still_loads(store: SQLiteStore, tmp_path: Path) -> None:
    link = tmp_path / "manifest.json"
    link.symlink_to(MANIFEST)
    bag = DiagnosticBag()
    facts = import_dbt(link, store, diagnostics=bag)
    assert "SG209" not in [d.code for d in bag]
    assert [f.kind.name for f in facts if f.kind.name == "JOIN"] == ["JOIN"]


def test_manifest_grown_after_stat_is_still_capped(
    store: SQLiteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``fstat`` reports 0 bytes (the file grew after it): the read itself stops at cap + 1."""
    monkeypatch.setattr(dbt_module, "MAX_MANIFEST_BYTES", MANIFEST.stat().st_size - 1)
    monkeypatch.setattr(os, "fstat", stale_fstat(MANIFEST))
    bag = DiagnosticBag()
    assert import_dbt(MANIFEST, store, diagnostics=bag) == []
    assert [d.code for d in bag] == ["SG209"] and "over the" in next(iter(bag)).message


@posix_only
def test_fifo_swapped_in_after_the_check_is_refused_not_read(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any path-level check says "regular file" (the swap happens after it): the type is checked
    on the open descriptor, so the FIFO is still refused (SG209) and never blocks."""
    fifo = tmp_path / "manifest.json"
    os.mkfifo(fifo)
    real_stat = Path.stat

    def swapped(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        return real_stat(MANIFEST if self == fifo else self, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", swapped)
    bag = DiagnosticBag()
    assert bounded(lambda: import_dbt(fifo, store, diagnostics=bag), fifo) == []
    assert [d.code for d in bag] == ["SG209"] and "not a regular file" in next(iter(bag)).message


# ----- S4.1: a column lookup reads the store once per table (security wave 2) --------------


def test_many_unknown_column_descriptions_are_linear(tmp_path: Path) -> None:
    """One model on a 300-column stored table, 20 000 descriptions of unknown columns: < 2 s
    (17.5 s when every entry re-read ``store.columns``)."""
    s = SQLiteStore(tmp_path / "wide.db")
    try:
        ref = ObjectRef(None, "shop", "orders")
        s.upsert_tables([Table(ref, "table")])
        names = [f"c{k}" for k in range(1, 301)] + ["status"]
        s.upsert_columns(
            ref,
            [
                Column(ObjectRef(None, "shop", "orders", n), k, "STRING", "STRING", True)
                for k, n in enumerate(names, 1)
            ],
        )
        cols: dict[str, Any] = {f"z{k}": {"description": "d"} for k in range(20_000)}
        cols["STATUS"] = {"description": "Order state."}  # control: still found (case-folded)
        node = {"resource_type": "model", "schema": "shop", "name": "orders", "columns": cols}
        p = tmp_path / "manifest.json"
        p.write_text(json.dumps({"nodes": {"model.p.orders": node}}), encoding="utf-8")
        t = time.perf_counter()
        facts = import_dbt(p, s)
        elapsed = time.perf_counter() - t
        assert [f.subject.canonical() for f in facts] == ["shop.orders.status"]
        assert elapsed < 2, f"{elapsed:.1f} s"
    finally:
        s.close()
