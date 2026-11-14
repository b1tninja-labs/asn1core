"""`asn1core.build.primitives`: every expected byte string is derived from the encoding rule, by hand.

The vectors are written out from Rec. ITU-T X.690 (02/2021), read through itulib, and not produced by
running the encoder: §8.3.2 and §8.3.3 (INTEGER), §8.6 and §11.2 (BIT STRING, named bits), §10.1
(definite minimal length), §11.5 (DEFAULT), §11.6 (SET OF), §11.7 and §11.8 (the two time types). The
second half reads every output back through the strict decoder and through the DER checks, which is the
property the module exists to have.
"""

from __future__ import annotations

import datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asn1core import (
    MAX_ARC_VALUE,
    BuildError,
    check_integer,
    decode,
    decode_oid,
    der_violations,
    validate_der,
)
from asn1core.build import (
    bit_string,
    bmp_string,
    boolean,
    default,
    enumerated,
    explicit,
    generalized_time,
    ia5_string,
    implicit,
    integer,
    named_bit_string,
    null,
    numeric_string,
    object_identifier,
    octet_string,
    printable_string,
    raw,
    sequence,
    set_of,
    time,
    utc_time,
    utf8_string,
    visible_string,
)

UTC = datetime.UTC


@pytest.mark.parametrize(
    ("value", "encoded"),
    [
        (0, "020100"),
        (1, "020101"),
        (127, "02017f"),
        (128, "02020080"),  # 8.3.2: 7f is the last positive that fits one octet
        (255, "020200ff"),
        (256, "02020100"),
        (65535, "020300ffff"),
        (-1, "0201ff"),
        (-127, "020181"),
        (-128, "020180"),  # one octet: the value is minimal, not "strip a zero"
        (-129, "0202ff7f"),
        (-32768, "02028000"),
        (-32769, "0203ff7fff"),
        (2**64, "0209" + "01" + "00" * 8),
    ],
)
def test_integer_is_minimal_twos_complement(value: int, encoded: str) -> None:
    assert integer(value).hex() == encoded


def test_integer_refuses_a_bool_and_a_float() -> None:
    for bad in (True, 1.0, "1", None):
        with pytest.raises(TypeError):
            integer(bad)  # type: ignore[arg-type]


@given(st.integers(min_value=-(2**200), max_value=2**200))
def test_integer_round_trips_through_the_strict_reader(value: int) -> None:
    node, end = decode(integer(value), der=True)
    assert end == len(integer(value))
    assert check_integer(node.payload or b"") == value


def test_boolean_and_null_and_enumerated() -> None:
    assert boolean(True).hex() == "0101ff"
    assert boolean(False).hex() == "010100"
    assert null().hex() == "0500"
    assert enumerated(1).hex() == "0a0101"
    assert enumerated(-1).hex() == "0a01ff"
    with pytest.raises(TypeError):
        boolean(1)  # type: ignore[arg-type]


def test_object_identifier_vectors() -> None:
    # 2.5.4.3 (commonName): 2*40+5 = 85 = 0x55, then 4, 3.
    assert object_identifier("2.5.4.3").hex() == "0603550403"
    # 1.2.840.113549: 42 = 0x2a, 840 = 0x86 0x48, 113549 = 0x86 0xf7 0x0d.
    assert object_identifier("1.2.840.113549").hex() == "06062a864886f70d"
    assert object_identifier((2, 999, 3)).hex() == "0603883703"
    assert decode_oid(
        decode(object_identifier("1.3.6.1.5.5.7.6.36"), der=True)[0].payload or b""
    ) == (
        1,
        3,
        6,
        1,
        5,
        5,
        7,
        6,
        36,
    )


def test_object_identifier_refuses_what_has_no_encoding() -> None:
    for bad in ("1", "3.1", "1.40", "1.2.-3", "a.b"):
        with pytest.raises(BuildError):
            object_identifier(bad)


@pytest.mark.parametrize(
    ("size", "prefix"),
    [
        (0, "0400"),
        (127, "047f"),
        (128, "048180"),  # 10.1: the minimum number of octets, and 128 needs a long form
        (255, "0481ff"),
        (256, "04820100"),  # the boundary the upstream encoder crashed at
        (65535, "0482ffff"),
        (65536, "0483010000"),
    ],
)
def test_octet_string_length_is_definite_and_minimal(size: int, prefix: str) -> None:
    assert octet_string(b"\xaa" * size).hex().startswith(prefix)
    assert len(octet_string(b"\xaa" * size)) == len(prefix) // 2 + size


def test_bit_string_unused_bits_are_zero_or_refused() -> None:
    assert bit_string(b"\xfe", 1).hex() == "030201fe"
    assert bit_string(b"", 0).hex() == "030100"
    assert bit_string(b"\xab\xcd").hex() == "030300abcd"
    for data, unused in ((b"\xff", 1), (b"\x01", 1), (b"\x80", 8), (b"", 3), (b"\x00", -1)):
        with pytest.raises(BuildError):
            bit_string(data, unused)


@pytest.mark.parametrize(
    ("positions", "encoded"),
    [
        ([], "030100"),  # X.690 11.2.2 NOTE 2: no 1 bits is length 1, initial octet 0
        ([0], "03020780"),  # digitalSignature alone
        ([0, 1], "030206c0"),
        ([5, 6], "03020106"),  # keyCertSign and cRLSign: unused = 1 because bit 6 is the last
        ([7], "03020001"),  # the last bit of the first octet: nothing unused
        ([8], "0303070080"),  # decipherOnly needs a second octet
        ([6, 0, 0], "03020182"),  # order and duplicates do not matter
    ],
)
def test_named_bit_string_removes_trailing_zero_bits(positions: list[int], encoded: str) -> None:
    assert named_bit_string(positions).hex() == encoded


def test_string_types_have_their_own_tags_and_alphabets() -> None:
    assert utf8_string("é").hex() == "0c02c3a9"
    assert printable_string("US").hex() == "13025553"
    assert ia5_string("a@b").hex() == "1603614062"
    assert numeric_string("12 3").hex() == "120431322033"
    assert visible_string("ok ~").hex() == "1a046f6b207e"
    assert bmp_string("A€").hex() == "1e04004120ac"


@pytest.mark.parametrize("bad", ["a_b", "a@b", "a&b", "a*b", "é"])
def test_printable_string_refuses_characters_outside_table_10(bad: str) -> None:
    with pytest.raises(BuildError) as caught:
        printable_string(bad)
    assert caught.value.rule == "printablestring-alphabet"


def test_other_alphabets_are_enforced() -> None:
    with pytest.raises(BuildError):
        ia5_string("é")
    with pytest.raises(BuildError):
        numeric_string("12a")
    with pytest.raises(BuildError):
        visible_string("tab\there")
    with pytest.raises(BuildError):
        bmp_string("\U0001f600")
    with pytest.raises(BuildError):
        utf8_string("\ud800")


def test_every_printable_character_the_alphabet_allows_is_encodable() -> None:
    from asn1core import PRINTABLE_ALPHABET

    text = "".join(sorted(PRINTABLE_ALPHABET))
    assert len(text) == 74  # Table 10
    node, _ = decode(printable_string(text), der=True)
    assert node.payload == text.encode("ascii")


def test_time_vectors() -> None:
    moment = datetime.datetime(2026, 11, 13, 12, 0, 0, tzinfo=UTC)
    assert utc_time(moment) == b"\x17\x0d261113120000Z"
    assert generalized_time(moment) == b"\x18\x0f20261113120000Z"
    # RFC 5280 4.1.2.5: through 2049 UTCTime, 2050 and later GeneralizedTime.
    assert time(datetime.datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC))[0] == 0x17
    assert time(datetime.datetime(2050, 1, 1, tzinfo=UTC)) == b"\x18\x0f20500101000000Z"
    assert time(datetime.datetime(1950, 1, 1, tzinfo=UTC)) == b"\x17\x0d500101000000Z"
    # 99991231235959Z is the "no well-defined expiration" value of 4.1.2.5.
    assert time(datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)) == (
        b"\x18\x0f99991231235959Z"
    )


def test_time_refuses_what_the_profile_cannot_spell() -> None:
    with pytest.raises(BuildError):
        time(datetime.datetime(2026, 1, 1))  # naive: no offset to guess
    with pytest.raises(BuildError):
        time(
            datetime.datetime(2026, 1, 1, 0, 0, 0, 5, tzinfo=UTC)
        )  # fractions: 11.7.3 vs the profile
    with pytest.raises(BuildError):
        utc_time(datetime.datetime(2050, 1, 1, tzinfo=UTC))
    with pytest.raises(BuildError):
        utc_time(datetime.datetime(1949, 12, 31, tzinfo=UTC))


def test_time_converts_other_offsets_to_zulu() -> None:
    plus_two = datetime.timezone(datetime.timedelta(hours=2))
    # 01:00 at +02:00 is 23:00 the previous day in Zulu.
    assert utc_time(datetime.datetime(2026, 1, 1, 1, 0, 0, tzinfo=plus_two)) == (
        b"\x17\x0d251231230000Z"
    )


def test_sequence_skips_none_and_keeps_order() -> None:
    assert sequence(integer(1), None, integer(2)).hex() == "3006020101020102"
    assert sequence().hex() == "3000"
    assert sequence(None, None).hex() == "3000"


def test_a_constructed_value_is_built_from_bytes_only() -> None:
    with pytest.raises(TypeError):
        sequence("not bytes")  # type: ignore[arg-type]


def test_set_of_is_in_ascending_order_of_encodings() -> None:
    # 11.6: encodings compared as octet strings, the shorter padded with trailing zeros.
    assert set_of(integer(5), integer(1), integer(3)).hex() == "3109020101020103020105"
    # Same first octets: 02 01 ff sorts before 02 02 00 80 because 01 < 02 in the length octet.
    assert set_of(integer(128), integer(-1)).hex() == "310702" + "01ff" + "02020080"
    # A shorter component is not simply smaller: 04 02 00 00 and 04 01 ff pad to compare 01 < 02.
    assert set_of(octet_string(b"\x00\x00"), octet_string(b"\xff")).hex() == (
        "310704" + "01ff" + "04020000"
    )
    assert set_of().hex() == "3100"


def test_set_of_output_passes_the_decoders_own_ordering_check() -> None:
    value = set_of(octet_string(b"b"), octet_string(b"a"), integer(9), null())
    validate_der(value)
    assert der_violations(value) == ()


def test_unsorted_set_of_is_what_the_decoder_refuses() -> None:
    # The negative control: `raw` admits the wrong order, and the strict reader says so.
    unsorted = raw(bytes.fromhex("3106020105020101"))
    assert der_violations(unsorted)[0].rule == "set-of-unsorted"


def test_default_omits_a_value_equal_to_its_default() -> None:
    assert default(False, False, boolean) is None
    assert default(True, False, boolean) == boolean(True)
    assert default(0, 0, integer) is None
    assert default(2, 0, integer) == integer(2)
    # X.690 11.5 in a SEQUENCE: the DEFAULT component is simply absent.
    assert sequence(default(False, False, boolean), integer(3)).hex() == "3003020103"


def test_explicit_and_implicit_tagging() -> None:
    assert explicit(0, integer(2)).hex() == "a003020102"
    assert explicit(3, sequence()).hex() == "a3023000"
    assert implicit(0, octet_string(b"ab")).hex() == "80026162"
    assert implicit(1, sequence(integer(1))).hex() == "a103020101"  # constructed stays constructed
    assert implicit(2, integer(5)).hex() == "820105"
    # A tag number of 31 or more takes the high-tag-number form (8.1.2.4).
    assert explicit(31, null()).hex() == "bf1f020500"
    assert explicit(200, null()).hex() == "bf8148020500"


def test_implicit_needs_a_canonical_value() -> None:
    with pytest.raises(BuildError):
        implicit(0, raw(bytes.fromhex("3106020105020101")))
    with pytest.raises(BuildError):
        implicit(0, b"\x02\x01")  # truncated


def test_raw_checks_framing_only() -> None:
    assert raw(bytes.fromhex("020105")) == b"\x02\x01\x05"
    assert raw(bytes.fromhex("02020005")) == b"\x02\x02\x00\x05"  # non-minimal INTEGER: BER-legal
    for bad in (b"", b"\x02", b"\x02\x05\x01", b"\x02\x01\x05\x00"):
        with pytest.raises(BuildError):
            raw(bad)


@given(st.lists(st.binary(max_size=40), max_size=8))
def test_set_of_and_sequence_of_arbitrary_octet_strings_are_canonical(items: list[bytes]) -> None:
    encoded = [octet_string(item) for item in items]
    for built in (sequence(*encoded), set_of(*encoded)):
        validate_der(built)
    assert [c.raw for c in decode(set_of(*encoded), der=True)[0].children] == sorted(encoded)


@given(
    st.lists(st.integers(min_value=0, max_value=MAX_ARC_VALUE), min_size=0, max_size=6),
    st.integers(min_value=0, max_value=2),
    st.integers(min_value=0, max_value=39),
)
def test_object_identifier_round_trips(tail: list[int], first: int, second: int) -> None:
    arcs = (first, second, *tail)
    node, _ = decode(object_identifier(arcs), der=True)
    assert decode_oid(node.payload or b"") == arcs
