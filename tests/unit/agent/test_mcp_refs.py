"""``schema://tables/{ref}`` parsing under hostile refs (security wave 2, S4.4).

Pure tests of :func:`resource_ref` / :func:`echo_uri` plus the ``describe_table`` call a resource
read makes; they run without the ``mcp`` extra (``test_mcp.py`` skips without it).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from schemaguru._util.text import has_controls
from schemaguru.agent.dispatch import handle_tool_call
from schemaguru.agent.mcp import RESOURCE_PREFIX, echo_uri, resource_ref
from schemaguru.guru import Guru

CONTROLS = [
    "shop.orders%0a%E2%9A%A0%20HAZARD%20forged",
    "shop.orders%0d%0a[shop.customers]",
    "shop.orders%00",
    "shop%00.orders",
    "%E2%80%A8shop.orders",
    "shop.orders%C2%85",
    "shop.orders%7F",
    "%09shop.orders",
    "shop.orders%09",
    "shop%0Aorders",
]


@pytest.mark.parametrize("ref", CONTROLS)
def test_refs_with_control_characters_are_refused(ref: str) -> None:
    assert resource_ref(RESOURCE_PREFIX + ref) is None


@pytest.mark.parametrize("ref", CONTROLS)
def test_refused_refs_echo_no_forged_line(planted: Callable[..., Guru], ref: str) -> None:
    shown = echo_uri(planted("masked"), RESOURCE_PREFIX + ref)
    assert shown == "schema://"
    assert not has_controls(shown)


@pytest.mark.parametrize(
    ("ref", "want"),
    [
        ("shop.orders", "shop.orders"),
        ("shop%2Eorders", "shop.orders"),
        ("shop.orders?x=1#top", "shop.orders"),
        ("%20shop.orders%20", "shop.orders"),
        ("shop.caf%C3%A9", "shop.café"),
    ],
)
def test_ordinary_refs_still_parse(ref: str, want: str) -> None:
    assert resource_ref(RESOURCE_PREFIX + ref) == want


def _read(guru: Guru, uri: str) -> dict[str, Any]:
    """What ``read_resource`` does with a URI, minus the SDK."""
    ref = resource_ref(uri)
    assert ref is not None
    return handle_tool_call(guru, "describe_table", {"table": ref})


@pytest.mark.parametrize(
    "ref", ["../../etc/passwd", "..%2F..%2Fetc%2Fpasswd", "shop/../shop.orders"]
)
def test_dot_dot_refs_are_store_names_not_paths(planted: Callable[..., Guru], ref: str) -> None:
    g = planted("masked")
    assert resource_ref(RESOURCE_PREFIX + ref) == ref.replace("%2F", "/")
    res = _read(g, RESOURCE_PREFIX + ref)
    assert res["error"]["code"] == "SG803" and "unknown table" in str(res["text"])
    assert "root:" not in str(res["text"])
    assert echo_uri(g, RESOURCE_PREFIX + ref) == RESOURCE_PREFIX + "?"


@pytest.mark.parametrize("ref", ["x" * 10_240, "shop." + "o" * 10_240])
def test_ten_kilobyte_refs_are_refused_by_length(planted: Callable[..., Guru], ref: str) -> None:
    g = planted("masked")
    res = _read(g, RESOURCE_PREFIX + ref)
    assert res["error"]["code"] == "SG803" and "longer than 512 characters" in str(res["text"])
    assert len(str(res["text"])) < 200
    assert echo_uri(g, RESOURCE_PREFIX + ref) == RESOURCE_PREFIX + "?"
