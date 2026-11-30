from __future__ import annotations

import os
import time
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from schemaguru.diagnostics import DiagnosticBag
from schemaguru.model.chains import FilterStep
from schemaguru.model.facts import Provenance
from schemaguru.model.joins import JoinRef
from schemaguru.model.refs import ObjectRef
from schemaguru.model.structure import Column, Table
from schemaguru.overlays import load_overlays
from schemaguru.overlays import loader as loader_module
from schemaguru.overlays.schema import check_filter_syntax
from schemaguru.store.sqlite import SQLiteStore

from .conftest import FIXTURES, bounded, posix_only, stale_fstat

TODAY = date(2026, 11, 24)


def load(store: SQLiteStore, tmp_path: Path, text: str, name: str = "o.yaml"):  # type: ignore[no-untyped-def]
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return load_overlays([p], store, today=TODAY)


def codes(bag: DiagnosticBag) -> list[str]:
    return [d.code for d in bag]


def test_full_example_from_spec_loads(store: SQLiteStore) -> None:
    facts, chains, waypoints, waivers, bag = load_overlays(
        [FIXTURES / "overlays" / "spec_example.yaml"], store, today=TODAY
    )
    assert list(bag) == []
    kinds = sorted(f.kind.name for f in facts)
    assert kinds == sorted(
        ["DESCRIPTION", "USE_CASES", "ENTITY_TYPE", "SOFT_DELETE", "PITFALL", "DESCRIPTION",
         "VALUES", "TYPE_NOTE", "JOIN", "GLOSSARY", "NEVER_QUERY"]
    )  # fmt: skip
    assert all(f.provenance is Provenance.HUMAN for f in facts)
    assert all(f.source is not None and f.source.startswith("overlay:") for f in facts)
    values = next(f for f in facts if f.kind.name == "VALUES")
    assert values.value["values"] == ["paid", "refunded", "cancelled"]
    assert values.value["split"] == ":"
    assert values.subject == ObjectRef(None, "shop", "orders", "status")
    join = next(f for f in facts if f.kind.name == "JOIN")
    assert isinstance(join.subject, JoinRef)
    assert join.subject.canonical() == "shop.orders.customer_id -> shop.customers.customer_id"
    assert join.value["cardinality"] == "N:1"
    assert len(chains) == 1 and chains[0].name == "order to payment provider"
    step = chains[0].steps[0]
    assert isinstance(step, JoinRef)
    assert step.canonical() == "shop.orders.order_id -> shop.payments.order_id"
    assert len(waypoints) == 1
    wp = waypoints[0]
    assert wp.scope == "pair" and wp.tables == (
        ObjectRef(None, "shop", "events"),
        ObjectRef(None, "shop", "orders"),
    )
    assert wp.require == ("edge(shop.events.session_id->shop.sessions.session_id)",)
    assert wp.forbid == () and wp.source.startswith("overlay:")
    assert len(waivers) == 1
    assert waivers[0].fact_pattern == "VALUES shop.orders.status"
    assert waivers[0].expires == date(2027, 1, 31)


def test_line_numbers_in_diagnostics(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\n"  # 1
        "tables:\n"  # 2
        "  shop.orders:\n"  # 3
        "    descriptoin: typo\n"  # 4
        "    columns:\n"  # 5
        "      nope:\n"  # 6
        "        description: x\n"  # 7
        "  shop.missing:\n"  # 8
        "    description: y\n"  # 9
    )
    facts, _, _, _, bag = load(store, tmp_path, text)
    by_code = {d.code: d for d in bag}
    assert by_code["SG202"].location == f"{tmp_path / 'o.yaml'}:4"
    assert by_code["SG202"].hint == "did you mean 'description'?"
    assert any(d.code == "SG203" and d.location.endswith(":6") for d in bag)  # type: ignore[union-attr]
    assert any(d.code == "SG203" and d.location.endswith(":8") for d in bag)  # type: ignore[union-attr]
    assert facts == []


def test_version_required(store: SQLiteStore, tmp_path: Path) -> None:
    for text in ("tables: {}\n", "version: 2\n", "version: true\n", "version:\n"):
        *_, bag = load(store, tmp_path, text)
        assert codes(bag) == ["SG201"], text


def test_overlay_key_ambiguous_case(tmp_path: Path, store: SQLiteStore) -> None:
    # exact spelling wins; a case-insensitive match that is not unique is SG204 naming candidates
    store.upsert_tables([Table(ObjectRef(None, "shop", n), "table") for n in ("Orders", "ORDERS")])
    facts, *_, bag = load(
        store, tmp_path, "version: 1\ntables:\n  shop.oRders:\n    description: d\n"
    )
    assert facts == []
    d = next(iter(bag))
    assert d.code == "SG204"
    assert "shop.ORDERS" in d.message and "shop.Orders" in d.message and "shop.orders" in d.message
    # exact still resolves
    facts, *_, bag = load(
        store, tmp_path, "version: 1\ntables:\n  shop.Orders:\n    description: d\n"
    )
    assert len(facts) == 1 and facts[0].subject == ObjectRef(None, "shop", "Orders")


def test_unique_case_insensitive_resolves(store: SQLiteStore, tmp_path: Path) -> None:
    facts, *_, bag = load(
        store, tmp_path, "version: 1\ntables:\n  SHOP.Customers:\n    description: d\n"
    )
    assert list(bag) == [] and facts[0].subject == ObjectRef(None, "shop", "customers")


def test_empty_key_is_absent(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\nwarehouse:\ntables:\n  shop.orders:\n    description:\n"
        "    use_cases:\n    pitfalls:\n    columns:\n    joins:\n"
        "chains:\nwaypoints:\nglossary:\nnever_query:\nwaivers:\n"
    )
    facts, chains, wps, waivers, bag = load(store, tmp_path, text)
    assert (facts, chains, wps, waivers) == ([], [], [], []) and list(bag) == []


def test_invalid_filter_sg205(store: SQLiteStore, tmp_path: Path) -> None:
    text = 'version: 1\ntables:\n  shop.orders:\n    soft_delete: "(deleted IS NULL"\n'
    facts, *_, bag = load(store, tmp_path, text)
    assert facts == [] and codes(bag) == ["SG205"]
    assert check_filter_syntax("a = 'x''y' AND (b)") is None
    assert check_filter_syntax("a; DROP") is not None
    assert check_filter_syntax("a = 'x") is not None
    assert check_filter_syntax("  ") is not None
    assert check_filter_syntax("a)") is not None


def test_chain_filter_and_note_steps(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\nchains:\n  - name: c\n    because: b\n    steps:\n"
        "      - shop.orders.customer_id -> shop.customers.customer_id\n"
        "      - {filter: \"status = 'paid'\", table: shop.orders}\n"
        "      - {note: keep only paid}\n"
    )
    _, chains, _, _, bag = load(store, tmp_path, text)
    assert list(bag) == [] and len(chains[0].steps) == 3
    assert isinstance(chains[0].steps[1], FilterStep)


def test_waivers(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\nwaivers:\n"
        "  - {fact: VALUES shop.orders.a, reason: r}\n"
        "  - {fact: VALUES shop.orders.b, reason: r, expires: 2026-01-01}\n"
        "  - {fact: VALUES shop.orders.status, reason: r, expires: 2026-11-24}\n"
        "  - {fact: VALUES shop.orders.d, reason: r, expires: soon}\n"
    )
    *_, waivers, bag = load(store, tmp_path, text)
    assert [w.fact_pattern for w in waivers] == ["VALUES shop.orders.status"]
    assert codes(bag) == ["SG206", "SG207", "SG206"]
    *_, bag = load(
        store,
        tmp_path,
        "version: 1\nwaivers:\n  - {fact: nospace, reason: r, expires: 2030-01-01}\n",
    )
    assert codes(bag) == ["SG208"]


def test_waypoint_node_and_forbid(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\nwaypoints:\n  - node: shop.events\n    forbid: [shop.orders]\n"
        "    because: never direct\n"
    )
    _, _, wps, _, bag = load(store, tmp_path, text)
    assert list(bag) == [] and wps[0].scope == "node" and wps[0].forbid == ("shop.orders",)


def test_waypoint_node_without_forbid_list(store: SQLiteStore, tmp_path: Path) -> None:
    text = "version: 1\nwaypoints:\n  - node: shop.events\n    because: not a bridge\n"
    _, _, wps, _, bag = load(store, tmp_path, text)
    assert list(bag) == [] and wps[0].scope == "node" and wps[0].forbid == ()
    text = "version: 1\nwaypoints:\n  - pair: [shop.events, shop.orders]\n    because: b\n"
    _, _, wps, _, bag = load(store, tmp_path, text, "p.yaml")
    assert wps == [] and codes(bag) == ["SG208"]


def test_bad_inputs_never_raise(store: SQLiteStore, tmp_path: Path) -> None:
    cases = [
        "", "- a\n- b\n", "{{{", "version: 1\ntables: [a]\n",
        "version: 1\ntables:\n  shop.orders: 5\n", "version: 1\nchains: x\n", "&a [*a]",
        "version: 1\ntables:\n  '\"bad':\n    description: d\n",
        "version: 1\ntables:\n  shop.orders:\n    joins:\n      - {to: nope, from: x}\n",
    ]  # fmt: skip
    for i, text in enumerate(cases):
        load(store, tmp_path, text, f"c{i}.yaml")
    *_, bag = load_overlays([tmp_path / "missing.yaml"], store)
    assert codes(bag) == ["SG208"]


def test_directory_load(store: SQLiteStore, tmp_path: Path) -> None:
    d = tmp_path / "schemaguru"
    (d / "drafts").mkdir(parents=True)
    (d / "a.yaml").write_text(
        "version: 1\ntables:\n  shop.orders:\n    description: a\n", encoding="utf-8"
    )
    (d / "drafts" / "x.yaml").write_text(
        "version: 1\ntables:\n  shop.orders:\n    description: x\n", encoding="utf-8"
    )
    facts, *_ = load_overlays([d], store, today=TODAY)
    assert [f.value["text"] for f in facts] == ["a"]


def test_unquoted_numbers_keep_source_text(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\ntables:\n  shop.orders:\n    columns:\n      status:\n"
        "        values: [01, 007, 1.10, 0x1F, yes, '05', 2027-01-01]\n"
    )
    facts, *_, bag = load(store, tmp_path, text)
    assert list(bag) == []
    assert facts[0].value["values"] == ["01", "007", "1.10", "0x1F", "yes", "05", "2027-01-01"]


def test_waiver_kind_and_subject_validated(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\nwaivers:\n"
        "  - {fact: 'VALUSE shop.orders.status', reason: r, expires: 2030-01-01}\n"
        "  - {fact: 'VALUES shop.nothing.*', reason: r, expires: 2030-01-01}\n"
        "  - {fact: 'VALUES shop.orders.*', reason: r, expires: 2030-01-01}\n"
    )
    *_, waivers, bag = load(store, tmp_path, text)
    got = [(d.code, d.severity.name) for d in bag]
    assert got == [("SG208", "ERROR"), ("SG203", "WARNING")]
    assert [w.fact_pattern for w in waivers] == ["VALUES shop.nothing.*", "VALUES shop.orders.*"]


def test_duplicate_keys_diagnosed(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\ntables:\n  shop.orders:\n    description: first\n    description: second\n"
        "    entity_type: order\n"
    )
    facts, *_, bag = load(store, tmp_path, text)
    (d,) = list(bag)
    assert d.code == "SG208" and "duplicate" in d.message
    assert "line 4" in d.message and "line 5" in d.message
    assert [f.kind.name for f in facts] == ["ENTITY_TYPE"]  # the duplicated entry is not applied
    dup_table = (
        "version: 1\ntables:\n  shop.orders:\n    entity_type: a\n"
        "  shop.orders:\n    entity_type: b\n"
    )
    facts, *_, bag = load(store, tmp_path, dup_table)
    assert codes(bag) == ["SG208"] and facts == []


def test_glossary_maps_to_tables_only(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\nglossary:\n  - term: t\n    definition: d\n"
        "    maps_to: [shop.orders.status, shop.customers]\n"
    )
    facts, *_, bag = load(store, tmp_path, text)
    (d,) = list(bag)
    assert d.code == "SG203" and "is a column, expected a table" in d.message
    (g,) = facts
    assert [m["table"] for m in g.value["maps_to"]] == ["customers"]


# ----- S4.1: YAML alias amplification (security wave 2) -------------------------------------


def _bomb_use_cases(kb: int, n: int) -> str:
    return (
        "version: 1\ntables:\n  shop.orders:\n"
        "    use_cases: [&a '" + "q" * (kb * 1024) + "', " + ", ".join(["*a"] * n) + "]\n"
    )


def test_alias_bomb_in_use_cases_is_refused_fast(store: SQLiteStore, tmp_path: Path) -> None:
    """10 KB x 10 000 aliases: a 50 KB file the walk would read as 100 MB of questions."""
    t = time.perf_counter()
    facts, *_, bag = load(store, tmp_path, _bomb_use_cases(10, 10_000))
    assert time.perf_counter() - t < 2
    assert codes(bag) == ["SG216"]
    assert facts == []
    assert bag.failed_files == {str(tmp_path / "o.yaml")}


def test_alias_bomb_anchored_elsewhere_is_refused(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\nx: &a '" + "q" * 10_240 + "'\n"
        "tables:\n  shop.orders:\n    use_cases: [" + ", ".join(["*a"] * 10_000) + "]\n"
    )
    facts, *_, bag = load(store, tmp_path, text)
    assert "SG216" in codes(bag) and facts == []


def test_nested_alias_bomb_is_refused_fast(store: SQLiteStore, tmp_path: Path) -> None:
    """Billion laughs: 9 levels of 10 aliases = 10^9 leaves; the check stays linear."""
    lines = ["version: 1", "x0: &l0 [lol, lol, lol, lol, lol, lol, lol, lol, lol, lol]"]
    lines += [f"x{i}: &l{i} [" + ", ".join([f"*l{i - 1}"] * 10) + "]" for i in range(1, 9)]
    lines += ["tables:", "  shop.orders:", "    use_cases: *l8"]
    t = time.perf_counter()
    facts, *_, bag = load(store, tmp_path, "\n".join(lines) + "\n")
    assert time.perf_counter() - t < 2
    assert "SG216" in codes(bag) and facts == []


def test_columns_alias_reused_across_stored_tables_is_refused(tmp_path: Path) -> None:
    """``columns: *big`` over 200 stored tables: a million diagnostics from a 175 KB file."""
    s = SQLiteStore(tmp_path / "many.db")
    try:
        for i in range(200):
            ref = ObjectRef(None, "shop", f"orders_{i}")
            s.upsert_tables([Table(ref, "table")])
            col = ObjectRef(None, "shop", f"orders_{i}", "status")
            s.upsert_columns(ref, [Column(col, 1, "STRING", "STRING", True, None, None)])
        body = "version: 1\ntables:\n  shop.orders_0:\n    columns: &big\n"
        body += "".join(f"      nope_{j}: {{description: x}}\n" for j in range(5000))
        body += "".join(f"  shop.orders_{i}: {{columns: *big}}\n" for i in range(1, 200))
        t = time.perf_counter()
        facts, *_, bag = load(s, tmp_path, body)
        assert time.perf_counter() - t < 2
        assert codes(bag) == ["SG216"] and facts == []
    finally:
        s.close()


def test_alias_caps_are_the_call_constants() -> None:
    assert loader_module._MAX_ALIAS_TEXT == 8 * 1024 * 1024
    assert loader_module._MAX_ALIAS_NODES == 1 << 18


def test_alias_text_cap_refuses_past_it(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ten aliases of a 100-character question add 1 000 characters beyond the written file."""
    text = _bomb_use_cases(0, 10).replace("&a ''", "&a '" + "q" * 100 + "'")
    monkeypatch.setattr(loader_module, "_MAX_ALIAS_TEXT", 999)
    facts, *_, bag = load(store, tmp_path, text)
    assert codes(bag) == ["SG216"] and facts == []
    assert "1000 characters, over the 999-character cap" in next(iter(bag)).message
    monkeypatch.setattr(loader_module, "_MAX_ALIAS_TEXT", 1000)
    facts, *_, bag = load(store, tmp_path, text, "o2.yaml")
    assert list(bag) == [] and len(facts[0].value["questions"]) == 11


def test_alias_node_cap_refuses_past_it(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ten aliases of an empty question add ten nodes and no text."""
    text = _bomb_use_cases(0, 10).replace("&a ''", "&a x")
    monkeypatch.setattr(loader_module, "_MAX_ALIAS_TEXT", 10)
    monkeypatch.setattr(loader_module, "_MAX_ALIAS_NODES", 9)
    facts, *_, bag = load(store, tmp_path, text)
    assert codes(bag) == ["SG216"] and facts == []
    assert "10 nodes, over the 9-node cap" in next(iter(bag)).message
    monkeypatch.setattr(loader_module, "_MAX_ALIAS_NODES", 10)
    facts, *_, bag = load(store, tmp_path, text, "o2.yaml")
    assert list(bag) == [] and len(facts[0].value["questions"]) == 11


def test_ordinary_alias_reuse_still_loads(store: SQLiteStore, tmp_path: Path) -> None:
    text = (
        "version: 1\ntables:\n"
        "  shop.orders:\n    description: &d One row per thing.\n"
        "    columns: &cols\n      status: {description: state}\n"
        "  shop.customers:\n    description: *d\n"
        "  shop.payments:\n    description: *d\n"
    )
    facts, *_, bag = load(store, tmp_path, text)
    assert list(bag) == []
    assert sorted(f.subject.canonical() for f in facts) == [
        "shop.customers", "shop.orders", "shop.orders.status", "shop.payments",
    ]  # fmt: skip


def test_alias_bomb_costs_its_file_only(store: SQLiteStore, tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(_bomb_use_cases(10, 10_000), encoding="utf-8")
    (tmp_path / "b.yaml").write_text(
        "version: 1\ntables:\n  shop.orders:\n    description: fine\n", encoding="utf-8"
    )
    facts, *_, bag = load_overlays([tmp_path], store, today=TODAY)
    assert codes(bag) == ["SG216"] and bag.failed_files == {str(tmp_path / "a.yaml")}
    assert [f.value["text"] for f in facts] == ["fine"]


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\ntables:\n  shop.orders:\n    use_cases: &u [a, *u]\n",
        "version: 1\ntables:\n  shop.orders: &t\n    columns: {status: *t}\n",
        "[" * 100_000 + "]" * 100_000,
        "version: 1\ntables:\n  shop.orders:\n    use_cases: " + "[" * 100_000 + "]" * 100_000,
    ],
    ids=["recursive-list", "recursive-map", "deep-root", "deep-use-cases"],
)
def test_recursive_alias_and_deep_nesting_never_raise(
    store: SQLiteStore, tmp_path: Path, text: str
) -> None:
    facts, *_, bag = load(store, tmp_path, text)
    assert facts == []
    assert codes(bag) and set(codes(bag)) <= {"SG208", "SG216"}


# ----- S4.1 review round: column lookups memoised, two alias caps (security wave 2) ----------


def _wide_store(tmp_path: Path, n_tables: int, cols: list[str]) -> SQLiteStore:
    s = SQLiteStore(tmp_path / "wide.db")
    for i in range(n_tables):
        ref = ObjectRef(None, "shop", f"t{i}")
        s.upsert_tables([Table(ref, "table")])
        s.upsert_columns(
            ref,
            [
                Column(ObjectRef(None, "shop", f"t{i}", c), k, "STRING", "STRING", True, None, None)
                for k, c in enumerate(cols, 1)
            ],
        )
    return s


def test_shared_column_block_under_the_caps_walks_fast(tmp_path: Path) -> None:
    """2 600 unknown columns aliased over 50 stored 300-column tables: 130 000 lookups that each
    re-read the store took 144 s; memoised per table they are one read per table."""
    s = _wide_store(tmp_path, 50, [f"c{k}" for k in range(300)])
    try:
        block = ", ".join(f"zz{k:04d}: {{}}" for k in range(2600))
        body = f"version: 1\ntables:\n  shop.t0: {{columns: &b {{{block}}}}}\n"
        body += "".join(f"  shop.t{i}: {{columns: *b}}\n" for i in range(1, 50))
        t = time.perf_counter()
        facts, *_, bag = load(s, tmp_path, body)
        elapsed = time.perf_counter() - t
        assert facts == [] and set(codes(bag)) == {"SG203"} and len(codes(bag)) == 130_000
        assert elapsed < 2, f"{elapsed:.1f} s"
    finally:
        s.close()


def test_store_columns_read_once_per_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = _wide_store(tmp_path, 3, ["status", "Amount"])
    calls: list[str] = []
    real = s.columns

    def spy(t: ObjectRef) -> list[Column]:
        calls.append(t.canonical())
        return list(real(t))

    monkeypatch.setattr(s, "columns", spy)
    try:
        body = "version: 1\ntables:\n"
        body += "".join(
            f"  shop.t{i}: {{columns: {{status: {{description: a}}, amount: {{description: b}}, "
            "nope: {description: c}}}\n"
            for i in range(3)
        )
        facts, *_, bag = load(s, tmp_path, body)
        assert sorted(calls) == ["shop.t0", "shop.t1", "shop.t2"]
        assert sorted(f.subject.canonical() for f in facts) == [
            f"shop.t{i}.{c}" for i in range(3) for c in ("Amount", "status")
        ]  # a case-insensitive match still resolves to the stored name
        assert codes(bag) == ["SG203"] * 3
    finally:
        s.close()


def test_large_file_without_aliases_is_bounded(tmp_path: Path) -> None:
    """25 000 column entries (0.43 MiB) on one stored table, no aliases: < 2 s (0.75 s measured;
    it took ~24 s when every entry re-read the store). The walk is linear: a full 8 MiB file
    (440 000 entries) loads in ~14 s, ~90 % of it PyYAML's pure-Python compose."""
    s = _wide_store(tmp_path, 1, [f"c{k}" for k in range(300)])
    try:
        body = "version: 1\ntables:\n  shop.t0:\n    columns:\n"
        body += "".join(f"      z{k:06d}: {{}}\n" for k in range(25_000))
        t = time.perf_counter()
        facts, *_, bag = load(s, tmp_path, body)
        elapsed = time.perf_counter() - t
        assert facts == [] and len(codes(bag)) == 25_000
        assert elapsed < 2, f"{elapsed:.1f} s"
    finally:
        s.close()


def _shared_columns(n_tables: int, n_cols: int, desc: int, note: bool) -> str:
    cols = "".join(
        f"      col_{k}:\n        description: '{'d' * desc}'\n"
        + (f"        type_note: '{'n' * 40}'\n" if note else "")
        for k in range(n_cols)
    )
    body = f"version: 1\ntables:\n  shop.t0:\n    columns: &cols\n{cols}"
    return body + "".join(f"  shop.t{i}: {{columns: *cols}}\n" for i in range(1, n_tables))


@pytest.mark.parametrize(
    ("n_tables", "n_cols", "desc", "note"),
    [(50, 15, 80, False), (500, 20, 100, True)],
    ids=["50x15x80", "500x20x100+type_note"],
)
def test_realistic_shared_column_block_loads(
    tmp_path: Path, n_tables: int, n_cols: int, desc: int, note: bool
) -> None:
    s = _wide_store(tmp_path, n_tables, [f"col_{k}" for k in range(n_cols)])
    try:
        t = time.perf_counter()
        facts, *_, bag = load(s, tmp_path, _shared_columns(n_tables, n_cols, desc, note))
        assert time.perf_counter() - t < 2
        assert list(bag) == []
        assert len(facts) == n_tables * n_cols * (2 if note else 1)
    finally:
        s.close()


# ----- S4.5: a non-regular overlay file is refused, never read (security wave 2) ------------


@posix_only
def test_fifo_overlay_is_refused_not_read(store: SQLiteStore, tmp_path: Path) -> None:
    p = tmp_path / "o.yaml"
    os.mkfifo(p)
    facts, *_, bag = bounded(lambda: load_overlays([p], store, today=TODAY), p)  # type: ignore[misc]
    assert codes(bag) == ["SG208"] and "not a regular file" in next(iter(bag)).message
    assert facts == [] and bag.failed_files == {str(p)}


@posix_only
def test_symlink_to_fifo_in_overlay_dir_is_refused(store: SQLiteStore, tmp_path: Path) -> None:
    d = tmp_path / "overlays"
    d.mkdir()
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    (d / "a.yaml").symlink_to(fifo)
    (d / "b.yaml").write_text("version: 1\ntables:\n  shop.orders:\n    description: fine\n")
    facts, *_, bag = bounded(lambda: load_overlays([d], store, today=TODAY), fifo)  # type: ignore[misc]
    assert codes(bag) == ["SG208"] and bag.failed_files == {str(d / "a.yaml")}
    assert [f.value["text"] for f in facts] == ["fine"]


@posix_only
def test_symlink_to_regular_overlay_still_loads(store: SQLiteStore, tmp_path: Path) -> None:
    d = tmp_path / "overlays"
    d.mkdir()
    real = tmp_path / "real.yaml"
    real.write_text("version: 1\ntables:\n  shop.orders:\n    description: fine\n")
    (d / "a.yaml").symlink_to(real)
    facts, *_, bag = load_overlays([d], store, today=TODAY)
    assert list(bag) == [] and [f.value["text"] for f in facts] == ["fine"]


_FINE = "version: 1\ntables:\n  shop.orders:\n    description: fine\n"


def test_overlay_over_the_byte_cap_is_refused(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(loader_module, "_MAX_BYTES", len(_FINE) - 1)
    facts, *_, bag = load(store, tmp_path, _FINE)
    assert codes(bag) == ["SG208"] and facts == []
    monkeypatch.setattr(loader_module, "_MAX_BYTES", len(_FINE))
    facts, *_, bag = load(store, tmp_path, _FINE, "o2.yaml")
    assert list(bag) == [] and len(facts) == 1


def test_overlay_grown_after_stat_is_still_capped(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``fstat`` reports 0 bytes (the file grew after it): the read itself stops at cap + 1."""
    p = tmp_path / "o.yaml"
    p.write_text(_FINE, encoding="utf-8")
    monkeypatch.setattr(os, "fstat", stale_fstat(p))
    monkeypatch.setattr(loader_module, "_MAX_BYTES", len(_FINE) - 1)
    facts, *_, bag = load_overlays([p], store, today=TODAY)
    assert codes(bag) == ["SG208"] and facts == []


def test_recursive_alias_is_named_as_such(store: SQLiteStore, tmp_path: Path) -> None:
    text = "version: 1\ntables:\n  shop.orders:\n    use_cases: &u [" + "a" * 100 + ", *u]\n"
    facts, *_, bag = load(store, tmp_path, text)
    assert codes(bag) == ["SG216"] and facts == []
    assert "a recursive alias" in next(iter(bag)).message


@posix_only
def test_fifo_swapped_in_after_the_check_is_refused_not_read(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any path-level check says "regular file" (the swap happens after it): the type is checked
    on the open descriptor, so the FIFO is still refused (SG208) and never blocks."""
    p = tmp_path / "o.yaml"
    os.mkfifo(p)
    regular = tmp_path / "regular.yaml"
    regular.write_text(_FINE, encoding="utf-8")
    real_stat = Path.stat

    def swapped(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        return real_stat(regular if self == p else self, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", swapped)
    facts, *_, bag = bounded(lambda: load_overlays([p], store, today=TODAY), p)  # type: ignore[misc]
    assert codes(bag) == ["SG208"] and "not a regular file" in next(iter(bag)).message
    assert facts == [] and bag.failed_files == {str(p)}


# ----- S4.1: waivers cost one set lookup or one compiled glob each (security wave 2) --------


def test_one_waiver_aliased_37000_times_is_linear(tmp_path: Path) -> None:
    """The reviewer's repro: 50 tables x 300 columns, one exact waiver aliased 37 000 times.
    It took 92 s when every waiver scanned every stored subject with ``fnmatchcase``."""
    s = _wide_store(tmp_path, 50, [f"c{k}" for k in range(1, 301)])
    try:
        body = "version: 1\nwaivers:\n"
        body += "  - &w {fact: 'VALUES shop.zz.zz', reason: r, expires: 2027-01-31}\n"
        body += "  - *w\n" * 37_000
        t = time.perf_counter()
        _, _, _, waivers, bag = load(s, tmp_path, body)
        elapsed = time.perf_counter() - t
        assert len(waivers) == 37_001 and codes(bag) == ["SG203"] * 37_001
        assert elapsed < 2, f"{elapsed:.1f} s"
    finally:
        s.close()


def test_20000_distinct_exact_waivers_are_linear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """20 000 written-out exact waivers on 50 x 300 columns. The walk is timed, not the whole
    load: PyYAML's pure-Python compose of these 1.3 MB alone takes ~1.7 s. The walk took 33 s
    when every waiver scanned every stored subject; it is a set lookup each now."""
    s = _wide_store(tmp_path, 50, [f"c{k}" for k in range(300)])
    walked: list[float] = []
    real_run = loader_module._FileLoader.run

    def timed_run(self: Any, root: Any) -> None:
        t = time.perf_counter()
        real_run(self, root)
        walked.append(time.perf_counter() - t)

    monkeypatch.setattr(loader_module._FileLoader, "run", timed_run)
    try:
        body = "version: 1\nwaivers:\n" + "".join(
            f"  - {{fact: VALUES shop.t{i}.c{k}, reason: r, expires: 2027-01-31}}\n"
            for i in range(50)
            for k in range(400)
        )
        _, _, _, waivers, bag = load(s, tmp_path, body)
        assert len(waivers) == 20_000 and codes(bag) == ["SG203"] * 5_000  # c300..c399
        assert len(walked) == 1 and walked[0] < 2, f"{walked[0]:.1f} s"
    finally:
        s.close()


def test_exact_and_glob_waivers_match_as_fnmatchcase(store: SQLiteStore, tmp_path: Path) -> None:
    """Negative controls: exact subjects match exactly (case-sensitive), globs as ``fnmatchcase``;
    a repeated glob reuses its first answer."""
    text = "version: 1\nwaivers:\n" + "".join(
        f"  - {{fact: '{f}', reason: r, expires: 2030-01-01}}\n"
        for f in (
            "VALUES shop.orders.status",  # exact, stored
            "VALUES shop.ORDERS.status",  # exact, wrong case: never matches
            "VALUES shop.orders.stat",  # exact prefix: never matches
            "VALUES shop.orders.stat?s",  # ? glob
            "VALUES shop.[op]ayments",  # [] glob
            "VALUES shop.orders.*",  # * glob
            "VALUES shop.Orders.*",  # glob, wrong case
            "VALUES shop.orders.*",  # the same glob again
        )
    )
    *_, waivers, bag = load(store, tmp_path, text)
    assert len(waivers) == 8 and codes(bag) == ["SG203"] * 3
    unmatched = [d.message.split("'")[1] for d in bag]
    assert unmatched == [
        "VALUES shop.ORDERS.status",
        "VALUES shop.orders.stat",
        "VALUES shop.Orders.*",
    ]


def test_glob_waivers_past_the_cap_are_skipped(
    store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One bad item costs one item: the third distinct glob is refused (SG208); the earlier
    globs, a repeat of one of them and exact waivers still load."""
    monkeypatch.setattr(loader_module, "_MAX_GLOB_WAIVERS", 2, raising=False)
    text = "version: 1\nwaivers:\n" + "".join(
        f"  - {{fact: '{f}', reason: r, expires: 2030-01-01}}\n"
        for f in (
            "VALUES shop.orders.*",
            "VALUES shop.customers.*",
            "VALUES shop.payments.*",  # third distinct glob: over the cap
            "VALUES shop.orders.*",  # a repeat is not a new pattern
            "VALUES shop.orders.status",  # exact: never counted
        )
    )
    *_, waivers, bag = load(store, tmp_path, text)
    assert codes(bag) == ["SG208"]
    assert "too many distinct glob waivers" in next(iter(bag)).message
    assert [w.fact_pattern for w in waivers] == [
        "VALUES shop.orders.*",
        "VALUES shop.customers.*",
        "VALUES shop.orders.*",
        "VALUES shop.orders.status",
    ]


def test_glob_waiver_cap_is_a_thousand() -> None:
    assert loader_module._MAX_GLOB_WAIVERS == 1000
