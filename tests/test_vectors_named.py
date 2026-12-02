"""Corpus rows that no other test file names, and the guard that keeps the corpus covered.

``VECTORS.md`` is the conformance corpus. A scan on 2026-12-02 found eleven of its case ids
named by no test, so a row could have been deleted or broken without a single test saying
which rule it carried. This file adds the whole-TLV cases for those rows and a guard that
fails, naming the ids, when any id in the corpus is mentioned by no test file.

Every expectation below is read from the clause the row cites, not from this package's
output (X.690 02/2021 for the encoding rules, X.680 02/2021 for the type tags, RFC 5280
for the profile):

* identifier octet: X.690 8.1.2.2 puts the class in bits 8-7 (universal 00, application 01,
  context 10, private 11), constructed in bit 6 and the number in bits 5-1;
* INTEGER: X.690 8.3.1, "The contents octets shall consist of one or more octets", and
  8.3.2 for the two's complement minimality;
* OBJECT IDENTIFIER: X.690 8.19.4, the first subidentifier is (X*40)+Y;
* UTCTime is universal 23 and GeneralizedTime 24 (X.680 Table 1), and the century rule is
  RFC 5280 4.1.2.5.1.
"""

from __future__ import annotations

import datetime
import re
from pathlib import Path

import pytest

from asn1core import (
    DecodeError,
    DerViolation,
    TagClass,
    check_generalized_time,
    check_integer,
    check_utc_time,
    decode,
    decode_oid,
    encode_der,
    validity_encoding_issue,
)

ROOT = Path(__file__).resolve().parent.parent
UTC = datetime.UTC

_ID_ROW = re.compile(r"^\|\s*`([a-z0-9][a-z0-9-]*)`\s*\|")


def test_every_vector_id_is_named_by_a_test_that_asserts_its_expectation() -> None:
    """The guard: every case id in VECTORS.md appears in some tests/test_*.py file.

    A mention is necessary, not sufficient, so the rows that were missing are asserted by the
    cases in this file rather than only named here. Only ids in the first column are read:
    the table rows that start with an empty cell and carry the id second are not covered by
    this guard (see the report for dk.vectors-coverage). The check exists so that a row added to
    the corpus without a test, or a test renamed away from its row, fails by name.
    """
    ids: list[str] = []
    for line in (ROOT / "VECTORS.md").read_text(encoding="utf-8").splitlines():
        found = _ID_ROW.match(line)
        if found:
            ids.append(found.group(1))
    assert len(ids) >= 56, "the id table was not parsed"

    haystack = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted((ROOT / "tests").glob("test_*.py"))
    )
    missing = [case_id for case_id in ids if case_id not in haystack]
    assert not missing, f"VECTORS.md ids named by no test: {missing}"


# ---------------------------------------------------------------------------
# Tag rows, as whole TLVs: identifier octet, then the length and content the row gives.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_id", "hex_string", "number", "tag_class", "constructed", "content"),
    [
        ("tag-u-12-seq", "3000", 16, TagClass.universal, True, b""),
        pytest.param(
            "tag-u-01-int",
            "020100",
            1,
            TagClass.universal,
            False,
            b"\x00",
            marks=pytest.mark.xfail(
                strict=True,
                reason="VECTORS.md says 'universal 1, INTEGER 0' but X.680 (02/2021) Table 1 "
                "numbers Boolean 1 and Integer 2, and octet 02 is number 2: the row's own "
                "bytes contradict its own words. Owner to correct the row.",
            ),
        ),
        ("tag-c-05", "a500", 5, TagClass.context, True, b""),
        ("tag-c-30", "9e00", 30, TagClass.context, False, b""),
        ("tag-p-1", "c10100", 1, TagClass.private, False, b"\x00"),
    ],
    ids=["tag-u-12-seq", "tag-u-01-int", "tag-c-05", "tag-c-30", "tag-p-1"],
)
def test_single_octet_tag_rows_decode_as_whole_objects(
    case_id: str,
    hex_string: str,
    number: int,
    tag_class: TagClass,
    constructed: bool,
    content: bytes,
) -> None:
    """The class, constructed bit and number come out of the octet by X.690 8.1.2.2 masks.

    ``tag-u-12-seq`` says "universal 16": 0x30 is 00 1 10000, number 16, which matches (the
    "12" in the id is a naming quirk). ``tag-u-01-int`` says "universal 1" but its own octet
    0x02 is number 2, and X.680 Table 1 gives Integer 2: that param is xfail(strict) with
    the row's recorded expectation, and the clause-based answer is asserted next.
    """
    raw = bytes.fromhex(hex_string)
    for der in (False, True):
        node, end = decode(raw, der=der)
        assert end == len(raw), case_id
        assert node.raw == raw, case_id
        assert node.tag.number == number, case_id
        assert node.tag.tag_class is tag_class, case_id
        assert node.tag.constructed is constructed, case_id
        assert node.content() == content, case_id
        if constructed:
            assert node.children == (), case_id
        assert encode_der(node) == raw, case_id


def test_tag_u_01_int_octet_is_universal_number_2_by_the_clause() -> None:
    """tag-u-01-int by X.690 8.1.2.2 and X.680 Table 1 (Integer is UNIVERSAL 2): 02 01 00 is 0."""
    node, end = decode(bytes.fromhex("020100"), der=True)
    assert end == 3
    assert (node.tag.tag_class, node.tag.number, node.tag.constructed) == (
        TagClass.universal,
        2,
        False,
    )
    assert check_integer(node.content()) == 0


# ---------------------------------------------------------------------------
# INTEGER rows
# ---------------------------------------------------------------------------


def test_int_zero_empty_is_refused_in_ber_and_in_der() -> None:
    """int-zero-empty: X.690 8.3.1 requires one or more contents octets, so 02 00 has none."""
    raw = bytes.fromhex("0200")
    with pytest.raises((DecodeError, DerViolation)):
        check_integer(b"")
    with pytest.raises((DecodeError, DerViolation)):
        decode(raw, der=True)
    # And zero is spelled with one octet, which is accepted: the pair to the refusal.
    assert check_integer(b"\x00") == 0


def test_int_boundary_127_is_one_octet_and_minimal() -> None:
    """int-boundary-127: 02 01 7F is 127, the last positive value that fits one octet."""
    raw = bytes.fromhex("02017f")
    for der in (False, True):
        node, end = decode(raw, der=der)
        assert end == len(raw)
        assert check_integer(node.content()) == 127
    # 00 7F is not minimal: the leading zero is redundant for 127 (X.690 8.3.2).
    with pytest.raises(DerViolation):
        decode(bytes.fromhex("0202007f"), der=True)


# ---------------------------------------------------------------------------
# OBJECT IDENTIFIER
# ---------------------------------------------------------------------------


def test_oid_first_arc_high_is_2_47_1() -> None:
    """oid-first-arc-high: 06 02 7F 01. 0x7F = 127 = 2*40 + 47 (X.690 8.19.4), then arc 1."""
    raw = bytes.fromhex("06027f01")
    for der in (False, True):
        node, end = decode(raw, der=der)
        assert end == len(raw)
        assert decode_oid(node.content()) == (2, 47, 1)
    # The shape every real certificate shows: 2.5.29.19 is 55 1D 13, and 0x55 = 85 = 2*40 + 5.
    assert decode_oid(bytes.fromhex("551d13")) == (2, 5, 29, 19)


# ---------------------------------------------------------------------------
# Time rows
# ---------------------------------------------------------------------------


def test_utc_time_form_is_universal_23_and_reads_2005() -> None:
    """utc-time-form: 17 0D then 050619040000Z. Identifier 0x17 is UTCTime (X.680 Table 1).

    The two-digit year 05 is below 50, so it reads 2005 (RFC 5280 4.1.2.5.1).
    """
    raw = bytes.fromhex("170d303530363139303430303030" + "5a")
    assert raw[2:] == b"050619040000Z"
    node, end = decode(raw, der=True)
    assert end == len(raw)
    assert node.tag.tag_class is TagClass.universal
    assert node.tag.number == 23
    assert node.tag.constructed is False
    assert check_utc_time(node.content()) == datetime.datetime(2005, 6, 19, 4, 0, 0, tzinfo=UTC)


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag, len(content)]) + content


def _certificate_with_validity(validity_bytes: bytes) -> bytes:
    tbs = _tlv(
        0x30,
        b"".join(
            (
                _tlv(0xA0, _tlv(0x02, b"\x02")),
                _tlv(0x02, b"\x01"),
                _tlv(0x30, b""),
                _tlv(0x30, b""),
                validity_bytes,
                _tlv(0x30, b""),
                _tlv(0x30, b""),
            )
        ),
    )
    return _tlv(0x30, tbs + _tlv(0x30, b"") + _tlv(0x03, b"\x00"))


def test_gen_time_2049_is_accepted_and_reported_not_rejected() -> None:
    """gen-time-2049: GeneralizedTime 20491231235959Z in a validity window parses and is reported.

    The value is a well-formed GeneralizedTime (X.680 Table 1, universal 24); that a CA should
    have spelled it as UTCTime is RFC 5280 4.1.2.5 production guidance, so it is reported by
    ``validity_encoding_issue`` and never raised.
    """
    value = _tlv(0x18, b"20491231235959Z")
    node, _ = decode(value, der=True)
    assert node.tag.number == 24
    assert check_generalized_time(node.content()) == datetime.datetime(
        2049, 12, 31, 23, 59, 59, tzinfo=UTC
    )
    window = _tlv(0x30, _tlv(0x17, b"490101000000Z") + value)
    issue = validity_encoding_issue(_certificate_with_validity(window))
    assert issue is not None
    assert "UTCTime" in issue


# ---------------------------------------------------------------------------
# Round trip property
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("hex_string", "canonical"),
    [
        ("02810100", "020100"),  # long-form length where short form covers it
        ("02020001", None),  # non-minimal INTEGER: BER keeps it, no tidy form is produced
        ("30800000", None),  # indefinite length, constructed
        ("0101ff", None),  # canonical, control: must round trip untouched
    ],
)
def test_noncanonical_input_is_refused_on_the_der_path_and_never_tidied_silently(
    hex_string: str, canonical: str | None
) -> None:
    """rt-noncanonical-refuses: DER raises; BER keeps the original octets, visibly different.

    The control row ``0101ff`` is canonical and must pass DER and re-encode to itself.
    """
    raw = bytes.fromhex(hex_string)
    if hex_string == "0101ff":
        node, _ = decode(raw, der=True)
        assert encode_der(node) == raw
        return
    with pytest.raises(DerViolation):
        decode(raw, der=True)
    node, _ = decode(raw)
    assert node.raw == raw, "the tolerant path must keep the document's own octets"
    if canonical is not None:
        assert encode_der(node) == bytes.fromhex(canonical)
        assert encode_der(node) != node.raw
