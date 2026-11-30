"""Text helpers (layer 0)."""

from __future__ import annotations

import re

_SPLIT = re.compile(r"[\W_]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def name_tokens(name: str) -> list[str]:
    """Split a snake/camel/space-separated identifier into lowercase words.

    ``customerOrderId`` -> ``customer order id``; ``order_items`` -> ``order items``;
    ``HTTPRequest`` -> ``http request``.
    """
    return [t.lower() for t in _SPLIT.split(name) if t]


# C0/C1 controls (CR, LF, VT, FF, NEL, ...) and the Unicode line/paragraph separators: every
# character ``str.splitlines`` breaks on, plus the other invisible controls; and the bidi
# overrides and isolates (U+202A-U+202E, U+2066-U+2069), which visually reorder what follows.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]")


def has_controls(text: str) -> bool:
    return _CONTROL.search(text) is not None


def one_line(text: str) -> str:
    """Untrusted free text confined to one line: controls become single spaces."""
    return re.sub(r" {2,}", " ", _CONTROL.sub(" ", text))


def escape_controls(text: str) -> str:
    """Controls shown as visible ``\\uXXXX`` escapes (for names, which must stay distinct)."""
    return _CONTROL.sub(lambda m: f"\\u{ord(m.group()):04x}", text)
