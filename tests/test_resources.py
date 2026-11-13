"""RFC 3779 resource extensions: the RFC's own worked examples, then every refusal.

Vector sources (rfclib, read 2026-11-13): RFC 3779 Appendix B (two IP examples), Appendix C (the
AS example), and the encodings given inline in sections 2.2.3.6, 2.2.3.8 and 2.2.3.9. The second
Appendix B example is carried with erratum 6792 applied (``ac10`` where the RFC prints
``b010``); erratum 2537 is pinned by ``test_max_with_no_one_bit_is_accepted_per_erratum_2537``.
The hostile cases are derived from the rules in the module docstring, not from the code.
"""

from __future__ import annotations

import pytest

from asn1core import Asn1Error, DerViolation
from asn1core.resources import (
    ASResourceSet,
    ResourceError,
    parse_as_resources,
    parse_ip_resources,
    ranges_cover,
)

# Appendix B, first example: extnValue content (the OCTET STRING payload).
APPENDIX_B1 = bytes.fromhex(
    "3035"
    "302b"
    "0403000101"
    "3024"
    "030404"
    "0a0020"
    "030400"
    "0a0040"
    "030300"
    "0a01"
    "300c"
    "030404"
    "0a0230"
    "030400"
    "0a0240"
    "030300"
    "0a03"
    "3006"
    "04020002"
    "0500"
)
# Appendix B, second example, with erratum 6792 applied.
APPENDIX_B2 = bytes.fromhex(
    "302c3010040300010130090302000a030304ac10300704030001020500300f040200023009030700200100000002"
)
# Appendix C.
APPENDIX_C = bytes.fromhex("301aa014301202020087300802020bb802020f9f02021389a1020500")

V4_UNICAST = bytes.fromhex("0403000101")
V6 = bytes.fromhex("04020002")
NULL = bytes.fromhex("0500")


def ip(a: int, b: int, c: int, d: int) -> int:
    return (a << 24) | (b << 16) | (c << 8) | d


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    assert len(body) < 128
    return bytes([tag, len(body)]) + body


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, *parts)


def bs(bits: str) -> bytes:
    """A DER BIT STRING from a literal such as "1000"."""
    pad = -len(bits) % 8
    data = int(bits + "0" * pad, 2).to_bytes((len(bits) + pad) // 8, "big") if bits else b""
    return tlv(0x03, bytes([pad]), data)


def blocks(*families: bytes) -> bytes:
    return seq(*families)


def family(key: bytes, *items: bytes) -> bytes:
    return seq(key, seq(*items))


def v4(*items: bytes) -> bytes:
    return blocks(family(V4_UNICAST, *items))


def rng(low_bits: str, high_bits: str) -> bytes:
    return seq(bs(low_bits), bs(high_bits))


def asid(n: int) -> bytes:
    return tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def as_range(low: int, high: int) -> bytes:
    return seq(asid(low), asid(high))


def asnum(*items: bytes) -> bytes:
    return seq(tlv(0xA0, seq(*items)))


# ---- the RFC's worked examples ---------------------------------------------------------------


def test_appendix_b_first_example_decodes_to_the_listed_prefixes() -> None:
    res = parse_ip_resources(APPENDIX_B1)
    v4_family, v6_family = res.families
    assert (v4_family.afi, v4_family.safi, v4_family.inherit) == (1, 1, False)
    assert v4_family.ranges == (
        (ip(10, 0, 32, 0), ip(10, 0, 47, 255)),
        (ip(10, 0, 64, 0), ip(10, 0, 64, 255)),
        (ip(10, 1, 0, 0), ip(10, 1, 255, 255)),
        (ip(10, 2, 48, 0), ip(10, 2, 64, 255)),
        (ip(10, 3, 0, 0), ip(10, 3, 255, 255)),
    )
    assert (v6_family.afi, v6_family.safi, v6_family.inherit, v6_family.ranges) == (
        2,
        None,
        True,
        (),
    )


def test_appendix_b_second_example_with_erratum_6792() -> None:
    res = parse_ip_resources(APPENDIX_B2)
    unicast, multicast, v6 = res.families
    assert unicast.ranges == (
        (ip(10, 0, 0, 0), ip(10, 255, 255, 255)),
        (ip(172, 16, 0, 0), ip(172, 31, 255, 255)),
    )
    assert multicast.safi == 2
    assert multicast.inherit
    low = int.from_bytes(bytes.fromhex("20010000000200000000000000000000"), "big")
    assert v6.ranges == ((low, low | ((1 << 80) - 1)),)
    assert res.family(2) is v6
    assert res.family(1, 2) is multicast
    assert res.family(1) is None


def test_the_printed_b010_is_not_172_16() -> None:
    """Erratum 6792: the RFC's printed bytes name 176.16/12, so the uncorrected vector differs."""
    printed = APPENDIX_B2.replace(bytes.fromhex("04ac10"), bytes.fromhex("04b010"))
    assert parse_ip_resources(printed).families[0].ranges[1][0] == ip(176, 16, 0, 0)


def test_appendix_b_prefix_enumeration_recovers_the_listed_prefixes() -> None:
    fam = parse_ip_resources(APPENDIX_B1).families[0]
    assert list(fam.prefixes()) == [
        (ip(10, 0, 32, 0), 20),
        (ip(10, 0, 64, 0), 24),
        (ip(10, 1, 0, 0), 16),
        (ip(10, 2, 48, 0), 20),  # the range 10.2.48.0-10.2.64.255 is a /20 plus a /24
        (ip(10, 2, 64, 0), 24),
        (ip(10, 3, 0, 0), 16),
    ]


def test_section_2_2_3_8_prefix_example() -> None:
    """128.0.0.0 to 143.255.255.255 is the BIT STRING 1000: 03 02 04 80."""
    assert bs("1000") == bytes.fromhex("03020480")
    (fam,) = parse_ip_resources(v4(bs("1000"))).families
    assert fam.ranges == ((ip(128, 0, 0, 0), ip(143, 255, 255, 255)),)


def test_section_2_2_3_9_range_example() -> None:
    """129.64.0.0 to 143.255.255.255: min 03 03 06 81 40, max 03 02 04 80."""
    low = bs("1000000101")
    assert low == bytes.fromhex("0303068140")
    (fam,) = parse_ip_resources(v4(rng("1000000101", "1000"))).families
    assert fam.ranges == ((ip(129, 64, 0, 0), ip(143, 255, 255, 255)),)


def test_section_2_2_3_6_sort_order_is_by_address_not_by_der() -> None:
    """10.32.0.0/12 sorts before 10.64.0.0/16 although its BIT STRING sorts after."""
    p12, p16 = bs("000010100010"), bs("0000101001000000")
    assert p12 == bytes.fromhex("0303040a20")
    assert p16 == bytes.fromhex("0303000a40")
    (fam,) = parse_ip_resources(v4(p12, p16)).families
    assert fam.ranges[0][0] == ip(10, 32, 0, 0)
    with pytest.raises(ResourceError, match="unsorted or overlap"):
        parse_ip_resources(v4(p16, p12))


def test_max_with_no_one_bit_is_accepted_per_erratum_2537() -> None:
    """1 to 255: the max strips to 24 zero bits, so it has no 1 bit, which 2.2.3.9 once forbade."""
    (fam,) = parse_ip_resources(v4(rng("0" * 31 + "1", "0" * 24))).families
    assert fam.ranges == ((1, 255),)


def test_max_of_all_ones_is_the_empty_bit_string() -> None:
    """1.0.0.0 to 255.255.255.255 needs no max octets at all."""
    (fam,) = parse_ip_resources(v4(rng("00000001", ""))).families
    assert fam.ranges == ((ip(1, 0, 0, 0), 2**32 - 1),)


def test_default_route_prefix_is_the_whole_space() -> None:
    (fam,) = parse_ip_resources(v4(bs(""))).families
    assert fam.ranges == ((0, 2**32 - 1),)
    assert list(fam.prefixes()) == [(0, 0)]


def test_inherit_family_has_no_ranges() -> None:
    res = parse_ip_resources(blocks(seq(V6, NULL)))
    assert res.families[0].inherit
    assert res.families[0].ranges == ()


def test_ipv6_prefix_length_and_width() -> None:
    (fam,) = parse_ip_resources(blocks(family(V6, bs(format(0x20010DB8, "032b"))))).families
    assert list(fam.prefixes()) == [(0x20010DB8 << 96, 32)]


# ---- refusals --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "why"),
    [
        (v4(bs("00001010"), bs("00001010")), "unsorted or overlap"),
        (v4(bs("00001010"), bs("000010100000000")), "unsorted or overlap"),  # 10/8 then 10/15
        (v4(bs("0000101000000000"), bs("0000101000000001")), "must be combined"),
        (v4(rng("", "0")), "fits one prefix"),  # 0.0.0.0-127.255.255.255 is just 0/1
        (v4(rng("10", "1110")), "min ends in a zero bit"),
        (v4(rng("1", "11")), "max ends in a one bit"),
        (v4(rng("11", "10")), "min is above its max"),
        (v4(bs("1" * 33)), "33 bits"),
        (v4(tlv(0x04, b"\x00")), "neither a BIT STRING nor a SEQUENCE"),
        (v4(seq(bs("1"))), "SEQUENCE of min and max"),
    ],
)
def test_refuses_non_canonical_ip_resources(value: bytes, why: str) -> None:
    with pytest.raises(ResourceError, match=why):
        parse_ip_resources(value)


def test_families_must_ascend_and_be_unique() -> None:
    v4_inherit, v6_inherit = seq(bytes.fromhex("04020001"), NULL), seq(V6, NULL)
    with pytest.raises(ResourceError, match="not strictly ascending"):
        parse_ip_resources(blocks(v6_inherit, v4_inherit))
    with pytest.raises(ResourceError, match="share one AFI/SAFI"):
        parse_ip_resources(blocks(v4_inherit, v4_inherit))


def test_safi_family_may_not_precede_the_same_afi_without_one() -> None:
    with_safi = seq(V4_UNICAST, NULL)
    without = seq(bytes.fromhex("04020001"), NULL)
    with pytest.raises(ResourceError, match="not strictly ascending"):
        parse_ip_resources(blocks(with_safi, without))
    parse_ip_resources(blocks(without, with_safi))


def test_unknown_afi_and_bad_family_key_length() -> None:
    with pytest.raises(ResourceError, match="AFI 3"):
        parse_ip_resources(blocks(seq(bytes.fromhex("04020003"), NULL)))
    with pytest.raises(ResourceError, match="2 or 3"):
        parse_ip_resources(blocks(seq(bytes.fromhex("040100"), NULL)))
    with pytest.raises(ResourceError, match="two elements"):
        parse_ip_resources(blocks(seq(V6)))


def test_inherit_with_content_is_refused() -> None:
    with pytest.raises(ResourceError, match="inherit NULL carries content"):
        parse_ip_resources(blocks(seq(V6, bytes.fromhex("050100"))))


def test_trailing_bytes_and_non_der_are_refused() -> None:
    with pytest.raises(ResourceError, match="follow the extension value"):
        parse_ip_resources(APPENDIX_B1 + b"\x00")
    with pytest.raises(DerViolation):
        parse_ip_resources(bytes.fromhex("308100"))
    with pytest.raises(ResourceError, match="not a SEQUENCE"):
        parse_ip_resources(NULL)


# ---- AS identifiers --------------------------------------------------------------------------


def test_appendix_c_decodes_to_the_listed_numbers() -> None:
    res = parse_as_resources(APPENDIX_C)
    assert res.asnum == ASResourceSet(False, ((135, 135), (3000, 3999), (5001, 5001)))
    assert res.rdi == ASResourceSet(True, ())


def test_as_resources_inherit_only_and_rdi_only() -> None:
    res = parse_as_resources(seq(tlv(0xA0, NULL)))
    assert res.asnum == ASResourceSet(True, ())
    assert res.rdi is None
    rdi = parse_as_resources(seq(tlv(0xA1, NULL)))
    assert rdi.asnum is None
    assert rdi.rdi == ASResourceSet(True, ())


def test_as_number_extremes() -> None:
    res = parse_as_resources(asnum(asid(0), as_range(2, 2**32 - 1)))
    assert res.asnum == ASResourceSet(False, ((0, 0), (2, 2**32 - 1)))


@pytest.mark.parametrize(
    ("value", "why"),
    [
        (seq(), "neither asnum nor rdi"),
        (seq(tlv(0xA1, NULL), tlv(0xA0, NULL)), "out of order"),
        (seq(tlv(0xA0, NULL), tlv(0xA0, NULL)), "repeated"),
        (asnum(asid(42), asid(42)), "unsorted or overlap"),
        (asnum(asid(42), asid(43)), "must be combined"),
        (asnum(asid(43), asid(42)), "unsorted or overlap"),
        (asnum(as_range(1, 10), asid(5)), "unsorted or overlap"),
        (asnum(as_range(5, 3)), "min is above its max"),
        (asnum(tlv(0x02, b"\x80")), "outside"),
        (asnum(asid(2**32)), "outside"),
        (seq(tlv(0xA0, asid(1))), "neither NULL nor a SEQUENCE"),
        (seq(tlv(0x80, b"\x00")), "not .0. asnum or .1. rdi"),
        (seq(tlv(0xA0, NULL, NULL)), "exactly one"),
        (asnum(tlv(0x04, b"\x00")), "neither an INTEGER nor a SEQUENCE"),
        (asnum(seq(asid(1))), "min and max"),
    ],
)
def test_refuses_non_canonical_as_resources(value: bytes, why: str) -> None:
    with pytest.raises(Asn1Error, match=why):
        parse_as_resources(value)


# ---- subset arithmetic -----------------------------------------------------------------------


def test_ranges_cover() -> None:
    outer = ((10, 20), (30, 40))
    assert ranges_cover(outer, ((10, 20),))
    assert ranges_cover(outer, ((12, 15), (30, 30), (35, 40)))
    assert ranges_cover(outer, ())
    assert not ranges_cover(outer, ((9, 12),))
    assert not ranges_cover(outer, ((15, 31),))  # spans the gap
    assert not ranges_cover(outer, ((41, 41),))
    assert not ranges_cover((), ((1, 1),))


# ---- the lenient read ------------------------------------------------------------------------


def rules(res: object) -> list[str]:
    return [d.rule for d in res.defects]  # type: ignore[attr-defined]


def test_lenient_read_of_canonical_input_equals_the_strict_read() -> None:
    for sample in (APPENDIX_B1, APPENDIX_B2):
        strict = parse_ip_resources(sample)
        lenient = parse_ip_resources(sample, lenient=True)
        assert lenient == strict
        assert lenient.defects == ()
    assert parse_as_resources(APPENDIX_C, lenient=True) == parse_as_resources(APPENDIX_C)


def test_lenient_ip_read_reports_unsorted_and_overlapping_items_and_returns_the_set() -> None:
    # 11.0.0.0/8 listed before 10.0.0.0/8, then 10.0.0.0/8 again: unsorted, then overlapping
    eleven, ten = bs("00001011"), bs("00001010")
    value = v4(eleven, ten, ten)
    with pytest.raises(ResourceError, match="unsorted or overlap") as strict:
        parse_ip_resources(value)
    assert strict.value.rule == "ranges-unsorted-or-overlap"
    res = parse_ip_resources(value, lenient=True)
    assert rules(res) == ["ranges-unsorted-or-overlap", "ranges-unsorted-or-overlap"]
    (fam,) = res.families
    assert fam.ranges == ((ip(10, 0, 0, 0), ip(11, 255, 255, 255)),)  # adjacent /8s coalesce


def test_lenient_ip_read_reports_a_range_that_should_be_a_prefix() -> None:
    res = parse_ip_resources(v4(rng("", "0")), lenient=True)
    assert rules(res) == ["range-fits-prefix"]
    assert res.families[0].ranges == ((0, 2**31 - 1),)


def test_lenient_ip_read_reports_family_order_and_duplicates() -> None:
    v6 = family(V6, bs("1"))
    first = family(V4_UNICAST, bs("00001010"))
    out_of_order = parse_ip_resources(blocks(v6, first), lenient=True)
    assert rules(out_of_order) == ["family-order"]
    assert [f.afi for f in out_of_order.families] == [2, 1]  # encoded order is kept
    duplicate = parse_ip_resources(blocks(first, first), lenient=True)
    assert rules(duplicate) == ["family-duplicate"]


def test_lenient_as_read_reports_and_merges() -> None:
    res = parse_as_resources(asnum(asid(20), asid(10), as_range(11, 15)), lenient=True)
    assert rules(res) == ["ranges-unsorted-or-overlap", "ranges-contiguous"]
    assert res.asnum == ASResourceSet(False, ((10, 15), (20, 20)))
    swapped = parse_as_resources(seq(tlv(0xA1, NULL), tlv(0xA0, NULL)), lenient=True)
    assert rules(swapped) == ["asn-members-order"]
    assert swapped.asnum == ASResourceSet(True, ())


@pytest.mark.parametrize(
    "value",
    [
        v4(rng("11", "10")),  # min above max: not a set
        v4(bs("1" * 33)),  # more bits than the family has
        v4(tlv(0x04, b"\x00")),  # not an address item at all
        blocks(family(tlv(0x04, bytes.fromhex("0009")), bs("1"))),  # AFI this layer cannot size
    ],
)
def test_lenient_ip_read_still_refuses_what_is_not_a_set(value: bytes) -> None:
    with pytest.raises(ResourceError):
        parse_ip_resources(value, lenient=True)


def test_lenient_read_still_refuses_non_der_and_repeated_as_members() -> None:
    with pytest.raises(Asn1Error):
        parse_ip_resources(bytes.fromhex("3080") + b"\x00\x00", lenient=True)
    with pytest.raises(ResourceError, match="repeated"):
        parse_as_resources(seq(tlv(0xA0, NULL), tlv(0xA0, NULL)), lenient=True)
