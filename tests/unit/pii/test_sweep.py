from __future__ import annotations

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
    from schemaguru.pii.mask import mask_free_text

    assert mask_free_text(f"qty 12 {CARD}") == ("qty 12 <card>", 1)


def test_s3_6_card_before_a_number_masked() -> None:
    from schemaguru.pii.mask import mask_free_text

    assert mask_free_text(f"{CARD} 12") == ("<card> 12", 1)


def test_s3_6_card_across_a_joined_line_break_masked() -> None:
    from schemaguru._util.text import one_line
    from schemaguru.pii.mask import mask_free_text

    assert mask_free_text(one_line(f"ref 12\n{CARD}")) == ("ref 12 <card>", 1)


def test_s3_6_card_glued_by_dashes_and_two_cards_in_one_run() -> None:
    assert sweep(f"12-{CARD.replace(' ', '-')}") == ("12-<card>", 1)
    out, _ = sweep(f"{CARD} 5500 0000 0000 0004 7")
    assert out == "<card> <card> 7", out


def test_s3_6_card_after_many_single_digits_masked() -> None:
    """A long run cannot push a card past a window cap: every group boundary is a start."""
    out, _ = sweep("1 " * 60 + CARD)
    assert out.endswith("<card>") and "4111" not in out, out


def test_s3_6_long_digit_run_is_linear() -> None:
    import time

    t0 = time.perf_counter()
    sweep("1 " * 50_000 + "x")
    sweep("4111 " * 20_000 + "x")
    assert time.perf_counter() - t0 < 2.0


def test_s3_6_control_non_luhn_number_not_a_card() -> None:
    for s in ("4111 1111 1111 1112", "4111111111111112", "qty 12 4111 1111 1111 1112"):
        assert sweep(s) == (s, 0), s


def test_s3_6_control_order_id_iban_phone_unchanged() -> None:
    assert sweep("order 1234567890123") == ("order 1234567890123", 0)
    assert sweep("pay to DE89 3704 0044 0532 0130 00") == ("pay to <iban>", 1)
    assert sweep("call +49 30 1234 5678") == ("call <phone>", 1)
    assert sweep("created 2026-11-30, 1,234,567 rows") == ("created 2026-11-30, 1,234,567 rows", 0)
