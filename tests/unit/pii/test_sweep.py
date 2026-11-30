from __future__ import annotations

import pytest

from schemaguru.pii import sweep


def test_sweep_catches_embedded_pii() -> None:
    text, n = sweep("customer jane.doe@example.com asked about order 5")
    assert text == "customer <email> asked about order 5" and n == 1
    err = "ValueError: invalid value 'bob@corp.example' for column email (row 3)"
    out, n = sweep(err)
    assert "bob@corp.example" not in out and "<email>" in out and n == 1


def test_sweep_counts_multiple_kinds() -> None:
    payload = (
        "ip 10.1.2.3, card 4111 1111 1111 1111, iban DE89370400440532013000, "
        "id 123e4567-e89b-12d3-a456-426614174000, hash d41d8cd98f00b204e9800998ecf8427e, "
        "call +4915123456789"
    )
    out, n = sweep(payload)
    for t in ("<ip>", "<card>", "<iban>", "<uuid>", "<hex32>", "<phone>"):
        assert t in out, (t, out)
    assert n == 6


def test_sweep_leaves_ordinary_text() -> None:
    s = "orders has 1,234,567 rows; created 2024-01-15 10:30:00; 16 hex 0123456789abcdef; v1.2"
    assert sweep(s) == (s, 0)


def test_sweep_idempotent_and_counts_zero_second_time() -> None:
    out, n = sweep("a@b.co and c@d.org")
    assert n == 2
    assert sweep(out) == (out, 0)


def test_sweep_bad_checksums_untouched() -> None:
    s = "GB82WEST12345698765433 and 4111111111111112"
    assert sweep(s) == (s, 0)


def test_sweep_jwt() -> None:
    tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
    out, n = sweep(f"token={tok}")
    assert out == "token=<secret>" and n == 1


def test_sweep_trailing_punctuation() -> None:
    assert sweep("mail me at a@b.co.") == ("mail me at <email>.", 1)


# ----- S3.6: a card next to another number is still masked ----------------------------------

CARD = "4111 1111 1111 1111"  # the public test number


def test_s3_6_card_after_a_number_masked() -> None:
    """The whole digit run is masked, the quantity too. Masking only the Luhn-valid window
    left the rest of a number list visible (a phone pair kept a phone fragment), so recall wins
    over precision, like the path rule (S3.6 revised)."""
    from schemaguru.pii.mask import mask_free_text

    assert mask_free_text(f"qty 12 {CARD}") == ("qty <card>", 1)


def test_s3_6_card_before_a_number_masked() -> None:
    from schemaguru.pii.mask import mask_free_text

    assert mask_free_text(f"{CARD} 12") == ("<card>", 1)


def test_s3_6_card_across_a_joined_line_break_masked() -> None:
    from schemaguru._util.text import one_line
    from schemaguru.pii.mask import mask_free_text

    assert mask_free_text(one_line(f"ref 12\n{CARD}")) == ("ref <card>", 1)


def test_s3_6_card_glued_by_dashes_and_two_cards_in_one_run() -> None:
    assert sweep(f"12-{CARD.replace(' ', '-')}") == ("<card>", 1)
    assert sweep(f"{CARD} 5500 0000 0000 0004 7") == ("<card>", 1)


def test_s3_6_card_after_many_single_digits_masked() -> None:
    """A long run cannot push a card past a window cap: every group boundary is a start."""
    assert sweep("1 " * 60 + CARD) == ("<card>", 1)


@pytest.mark.parametrize(
    "sep",
    [" ", "-", ".", "/", "\u2010", "\u2013", "\u2015", "\u00a0", "\u202f", "  ", " - "],
)
def test_s3_6_card_separators_masked(sep: str) -> None:
    assert sweep(f"pay {CARD.replace(' ', sep)} now") == ("pay <card> now", 1)


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        (f"ref-{CARD}", "ref-<card>"),
        ("x4111111111111111", "x<card>"),
        ("id_4111111111111111", "id_<card>"),
        ("4111111111111111@x", "<card>@x"),
        (f"({CARD})", "(<card>)"),
    ],
)
def test_s3_6_card_glued_to_a_word_masked(text: str, masked: str) -> None:
    """The run boundary is "not a digit", not a word boundary: a card glued to a word is found."""
    assert sweep(text) == (masked, 1)


@pytest.mark.parametrize(
    "pair",
    ["928-548-8279 124-443-8993", "268-195-0446 600-166-5941", "542-299-3518 622-976-3140"],
)
def test_s3_6_phone_list_shows_no_digit_fragment(pair: str) -> None:
    """Each pair holds a Luhn-valid window across both numbers: no 3-digit fragment of either
    number stays visible (the whole run is ``<card>``, or each number is ``<phone>``)."""
    import re

    for text in (pair, f"call {pair} today", f"call {pair.replace(' ', ' or ')}"):
        out, n = sweep(text)
        assert n >= 1 and re.search(r"\d{3}", out) is None, (text, out)


def test_s3_6_e164_number_with_a_luhn_window_stays_a_phone() -> None:
    """``4915112345678`` passes Luhn; after its ``+`` it is a phone, masked whole as one."""
    assert sweep("call +4915112345678") == ("call <phone>", 1)
    assert sweep("x+4915112345678") == ("x+<card>", 1)  # not a phone shape: still masked
    assert sweep(f"+{CARD.replace(' ', '')}") == ("<card>", 1)  # 16 digits: not E.164


def test_s3_6_long_digit_run_is_linear() -> None:
    """Spans are computed once per run: 100k characters of digit groups in well under 1 s."""
    import random
    import time

    r = random.Random(7)
    payloads = [
        " ".join(str(r.randrange(10)) for _ in range(50_000)),  # random digits
        "1 " * 50_000 + "x",  # no window can be a card, so every window is checked
        "4111 " * 20_000 + "x",
    ]
    for payload in payloads:
        t0 = time.perf_counter()
        sweep(payload)
        assert time.perf_counter() - t0 < 1.0, payload[:20]


def test_s3_6_control_number_list_with_a_luhn_window_is_over_masked() -> None:
    """Accepted by design (S3.6 revised): a list of small numbers whose digits happen to form a
    Luhn-valid 16-digit window is masked whole. A leaked card costs more than a hidden list."""
    assert sweep("sizes 89 42 55 98 93 77 13 69") == ("sizes <card>", 1)


@pytest.mark.parametrize(
    "text",
    [
        "20261130123456",  # a compact timestamp
        "1 234 567.89",  # a grouped amount
        "isbn 978-3-16-148410-0",
        "ean 4006381333931",
        "at 2026 11 30 12 34 56",
        "order 1234567890123",
    ],
)
def test_s3_6_control_numbers_without_a_luhn_window_unmasked(text: str) -> None:
    assert sweep(text) == (text, 0)


def test_s3_6_control_non_luhn_number_not_a_card() -> None:
    for s in ("4111 1111 1111 1112", "4111111111111112", "qty 12 4111 1111 1111 1112"):
        assert sweep(s) == (s, 0), s


def test_s3_6_control_order_id_iban_phone_unchanged() -> None:
    assert sweep("order 1234567890123") == ("order 1234567890123", 0)
    assert sweep("pay to DE89 3704 0044 0532 0130 00") == ("pay to <iban>", 1)
    assert sweep("call +49 30 1234 5678") == ("call <phone>", 1)
    assert sweep("created 2026-11-30, 1,234,567 rows") == ("created 2026-11-30, 1,234,567 rows", 0)


# ----- S3.10: masking is a fixed point ----------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "1+2032996 <phone>+2032996",
        "..+684994370+491512345678922_..",
        "13240 9..+684994370+491512345678922_94_3972057-",
    ],
)
def test_s3_10_sweep_is_a_fixed_point(text: str) -> None:
    once, _ = sweep(text)
    assert sweep(once) == (once, 0), (text, once)


def test_s3_10_sweep_fixed_point_property() -> None:
    """20k random digit/separator strings (fixed seed), some holding a card or an E.164 number:
    a second sweep changes nothing and reports no hit."""
    import random

    from schemaguru._util.text import one_line

    r = random.Random(11)
    alpha = "0123456789" * 4 + " - ./x+@_\n\u2013"
    for _ in range(20_000):
        s = "".join(r.choice(alpha) for _ in range(r.randrange(10, 80)))
        if r.random() < 0.5:
            s = s.replace("x", CARD, 1)
        if r.random() < 0.3:
            s = s.replace("x", "+4915123456789", 1)
        once, _ = sweep(one_line(s))
        assert sweep(once) == (once, 0), (s, once)


def test_s3_10_control_one_pass_text_counts_hits_once() -> None:
    assert sweep(f"a@b.co and {CARD}") == ("<email> and <card>", 2)
    assert sweep("nothing here 12") == ("nothing here 12", 0)


# ----- S3.6 (third round): an E.164 run is masked whole as a phone ------------------------------


@pytest.mark.parametrize(
    "text",
    ["+1.2.3.4 567890128", "+15.100.100.1 1234", "call +15.100.100.1 1234 now", "+1 10.0.0.1 5550"],
)
def test_s3_6_e164_run_with_an_ip_shape_masked_whole(text: str) -> None:
    import re

    out, n = sweep(text)
    assert n == 1 and "<phone>" in out and re.search(r"\d", out) is None, (text, out)


def test_s3_6_control_whole_e164_number_still_a_phone() -> None:
    assert sweep("call +4915112345678") == ("call <phone>", 1)
    assert sweep("call +49 30 1234 5678 now") == ("call <phone> now", 1)
    assert sweep("+1 555 0100") == ("<phone>", 1)
    assert sweep("ip 10.0.0.1") == ("ip <ip>", 1)  # an IP without a leading '+' stays an IP


def test_s3_10_fixed_point_sweep_stays_fast_at_100k() -> None:
    """Up to three passes still keep the worst 100k-character inputs well under 1 s."""
    import random
    import time

    r = random.Random(1)
    n = 100_000
    seps = [" ", "-", ".", "/", "\u2010", "\u2015", "\u00a0", "\u202f", "  ", " - "]

    def rep(unit: str) -> str:
        return (unit * (n // len(unit) + 1))[:n]

    cases = [
        "".join(r.choice("0123456789") + r.choice(seps) for _ in range(n // 3))[:n],
        rep("7 - "),
        rep("+1 2 "),
        rep("+1"),
        rep("4111 "),
        rep("+1.2.3.4 5 "),
        rep("030 1234 5678 "),
        rep("1+2032996 "),
        "".join(r.choice("0123456789 -./+\u2013 x@\n") for _ in range(n)),
    ]
    for case in cases:
        t0 = time.perf_counter()
        sweep(case)
        assert time.perf_counter() - t0 < 1.0, case[:20]
