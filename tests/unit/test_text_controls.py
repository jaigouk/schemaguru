"""``_util.text`` control handling: bidi overrides and isolates are controls (security wave 2,
S4.6), so warehouse text or a ref cannot visually reorder what an agent or a human reads."""

from __future__ import annotations

import pytest

from schemaguru._util.text import escape_controls, has_controls, one_line
from schemaguru.agent.mcp import RESOURCE_PREFIX, resource_ref

# U+202A-U+202E (LRE, RLE, PDF, LRO, RLO) and U+2066-U+2069 (LRI, RLI, FSI, PDI)
BIDI = [chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))]


@pytest.mark.parametrize("ch", BIDI, ids=[f"U+{ord(c):04X}" for c in BIDI])
def test_bidi_controls_are_controls(ch: str) -> None:
    text = f"paid{ch}refunded"
    assert has_controls(text)
    assert one_line(text) == "paid refunded"
    assert escape_controls(text) == f"paid\\u{ord(ch):04x}refunded"


@pytest.mark.parametrize("enc", ["%E2%80%AE", "%E2%80%AA", "%E2%81%A6", "%E2%81%A9"])
def test_resource_ref_refuses_bidi(enc: str) -> None:
    assert resource_ref(f"{RESOURCE_PREFIX}shop.orders{enc}") is None
    assert resource_ref(f"{RESOURCE_PREFIX}{enc}shop.orders") is None


@pytest.mark.parametrize(
    "text",
    ["größe", "naïve", "注文の合計", "주문 상태", "café ✓", "a\u200db", "a\u00a0b", "\ufeffbom"],
)
def test_ordinary_non_ascii_is_untouched(text: str) -> None:
    assert not has_controls(text)
    assert one_line(text) == text
    assert escape_controls(text) == text


def test_neighbours_of_the_bidi_ranges_are_not_controls() -> None:
    for c in (0x2027, 0x202F, 0x2065, 0x206A):
        assert not has_controls(chr(c)), f"U+{c:04X}"
