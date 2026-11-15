"""Row `dk.build-resources`: the RFC 3779 IPAddrBlocks and ASIdentifiers builders.

The expected bytes are RFC 3779's own: Appendix B and C are copied as hex and rebuilt, and the
section 2.1 and 2.2.3 examples give the BIT STRING spellings. Erratum 6792 corrects Appendix B's
second example (``b010`` is 176.16/12, the RFC means 172.16/12 = ``ac10``) and its figure's "/47"
is the /48 its bytes show. Nothing is derived from the builder; the reader is a second oracle.
"""

from __future__ import annotations

import ipaddress
import random
from typing import Any, cast

import pytest

from asn1core.build.resources import (
    INHERIT,
    as_identifiers,
    as_identifiers_value,
    ip_addr_blocks,
    ip_addr_blocks_value,
    ip_family,
)
from asn1core.errors import BuildError
from asn1core.resources import (
    IPAddressFamily,
    parse_as_resources,
    parse_ip_resources,
)


def hx(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def one_item(prefix_or_range: str | tuple[int, int], afi: int = 1) -> bytes:
    """The addressesOrRanges member bytes for a single item, taken out of a built value."""
    value = ip_addr_blocks_value(ip_family(afi, [prefix_or_range]))
    # SEQUENCE { SEQUENCE { OCTET STRING (4 bytes), SEQUENCE { item } } }
    return value[2 + 2 + 4 + 2 :]


def test_appendix_b_examples_encode_to_the_rfc_bytes() -> None:
    # Appendix B, first example: six IPv4 unicast prefixes given out of order, and IPv6 inherit.
    first = ip_addr_blocks(
        ip_family(2, INHERIT),
        ip_family(
            1,
            [
                "10.3.0.0/16",
                "10.2.64.0/24",
                "10.0.64.0/24",
                "10.1.0.0/16",
                "10.2.48.0/20",
                "10.0.32.0/20",
            ],
            safi=1,
        ),
    )
    expected_first = hx(
        "30 46"
        " 06 08 2b06010505070107"
        " 01 01 ff"
        " 04 37"
        " 30 35"
        " 30 2b 04 03 000101 30 24"
        " 03 04 04 0a0020"
        " 03 04 00 0a0040"
        " 03 03 00 0a01"
        " 30 0c 03 04 04 0a0230 03 04 00 0a0240"
        " 03 03 00 0a03"
        " 30 06 04 02 0002 05 00"
    )
    assert first.encode() == expected_first
    assert first.dotted_oid == "1.3.6.1.5.5.7.1.7"
    assert first.critical is True

    # Second example, with erratum 6792's ac10 for 172.16/12 and the /48 the bytes show.
    second = ip_addr_blocks(
        ip_family(2, ["2001:0:2::/48"]),
        ip_family(1, INHERIT, safi=2),
        ip_family(1, ["172.16.0.0/12", "10.0.0.0/8"], safi=1),
    )
    expected_second = hx(
        "30 3d"
        " 06 08 2b06010505070107"
        " 01 01 ff"
        " 04 2e"
        " 30 2c"
        " 30 10 04 03 000101 30 09 03 02 00 0a 03 03 04 ac10"
        " 30 07 04 03 000102 05 00"
        " 30 0f 04 02 0002 30 09 03 07 00 200100000002"
    )
    assert second.encode() == expected_second
    assert parse_ip_resources(second.value).family(2).ranges == (  # type: ignore[union-attr]
        (
            int(ipaddress.ip_address("2001:0:2::")),
            int(ipaddress.ip_address("2001:0:2:ffff:ffff:ffff:ffff:ffff")),
        ),
    )


def test_appendix_c_example_encodes_to_the_rfc_bytes() -> None:
    # AS numbers 135, 3000 to 3999 and 5001, inherited routing domain identifiers.
    spec = as_identifiers([5001, (3000, 3999), 135], rdi=INHERIT)
    expected = hx(
        "30 2b"
        " 06 08 2b06010505070108"
        " 01 01 ff"
        " 04 1c"
        " 30 1a"
        " a0 14 30 12"
        " 02 02 0087"
        " 30 08 02 02 0bb8 02 02 0f9f"
        " 02 02 1389"
        " a1 02 05 00"
    )
    assert spec.encode() == expected
    assert spec.dotted_oid == "1.3.6.1.5.5.7.1.8"
    read = parse_as_resources(spec.value)
    assert read.asnum is not None
    assert read.asnum.ranges == ((135, 135), (3000, 3999), (5001, 5001))
    assert read.rdi is not None
    assert read.rdi.inherit


def test_a_range_is_written_as_a_prefix_when_it_is_one_and_a_range_otherwise() -> None:
    # 2.2.3.8: 128.0.0.0 - 143.255.255.255 is the 4-bit prefix 03 02 04 80.
    assert one_item((0x80000000, 0x8FFFFFFF)) == hx("03 02 04 80")
    # 2.2.3.9: 129.64.0.0 - 143.255.255.255 is not a prefix: min 03 03 06 81 40, max 03 02 04 80.
    assert one_item((0x81400000, 0x8FFFFFFF)) == hx("30 09 03 03 06 81 40 03 02 04 80")
    # 2.1.1: 10.5.0.4 (one address), 10.5.0/23 and the IPv6 2001:0:200/39.
    assert one_item("10.5.0.4/32") == hx("03 05 00 0a 05 00 04")
    assert one_item("10.5.0.0/23") == hx("03 04 01 0a 05 00")
    assert one_item("2001:0:200::/39", 2) == hx("03 06 01 20 01 00 00 02")
    # 2.1.2: 0/0 is length one, no subsequent octets; and 10.64/12 vs 10.64.0/20 differ.
    assert one_item("0.0.0.0/0") == hx("03 01 00")
    assert one_item("10.64.0.0/12") == hx("03 03 04 0a 40")
    assert one_item("10.64.0.0/20") == hx("03 04 04 0a 40 00")
    # The same range given as a tuple is the same prefix; one address off is a range.
    assert one_item((0x0A400000, 0x0A4FFFFF)) == one_item("10.64.0.0/12")
    # 10.64.0.0 - 10.79.255.254: min strips to ten bits (6 unused), max keeps all 32 (0 ones).
    assert one_item((0x0A400000, 0x0A4FFFFE)) == hx("30 0c 03 03 06 0a 40 03 05 00 0a 4f ff fe")
    # IPv6 2001:0:200:: - 2001:0:5ff:ffff:...: is no prefix (0x200 is not aligned to 0x400):
    # min 2001:0:200/39 (03 06 01 20 01 00 00 02), max 2001:0:4/39 after its nine one bits go.
    low = int(ipaddress.ip_address("2001:0:200::"))
    high = int(ipaddress.ip_address("2001:0:5ff:ffff:ffff:ffff:ffff:ffff"))
    assert one_item((low, high), 2) == hx("30 10 03 06 01 20 01 00 00 02 03 06 01 20 01 00 00 04")


def test_a_range_not_a_prefix_has_hand_derived_min_and_max_strings() -> None:
    # 10.2.48.0 - 10.2.64.255 (Appendix B): min 10.2.48/20 bits (4 unused), max all 32 bits.
    assert one_item((0x0A023000, 0x0A0240FF)) == hx("30 0c 03 04 04 0a0230 03 04 00 0a0240")
    # 10.0.0.1 - 10.0.0.2: neither end has anything to strip.
    assert one_item((0x0A000001, 0x0A000002)) == hx("30 0e 03 05 00 0a000001 03 05 00 0a000002")


def test_the_maximum_that_strips_to_nothing_is_the_empty_bit_string() -> None:
    # Erratum 2537: 2.2.3.9's "maximum MUST contain a 1 bit" is deleted. 10.0.0.0 - 255.255.255.255
    # is not a prefix; its max strips all 32 one bits and is 03 01 00.
    # The min 10.0.0.0 drops 25 trailing zero bits and keeps 7 (03 02 01 0a): a range's min is
    # stripped even where the same address as a prefix would keep all 8 bits.
    assert one_item((0x0A000000, 0xFFFFFFFF)) == hx("30 07 03 02 01 0a 03 01 00")
    # 0.0.0.0 as a min is likewise empty: 0.0.0.0 - 10.255.255.254 is not a prefix.
    assert one_item((0, 0x0AFFFFFE)) == hx("30 0a 03 01 00 03 05 00 0a ff ff fe")
    got = parse_ip_resources(ip_addr_blocks_value(ip_family(1, [(0x0A000000, 0xFFFFFFFF)])))
    assert got.families[0].ranges == ((0x0A000000, 0xFFFFFFFF),)
    assert got.defects == ()


def test_the_builder_round_trips_through_the_reader() -> None:
    rng = random.Random(3779)
    for width, afi in ((32, 1), (128, 2)):
        for _ in range(200):
            cuts = sorted(rng.sample(range(1 << 12), rng.randint(2, 12)))
            shift = rng.choice([0, 3, width - 12])
            points = [c << shift | rng.getrandbits(shift) if shift else c for c in cuts]
            points = sorted(set(points))
            ranges = [(points[i], points[i + 1] - 1) for i in range(0, len(points) - 1, 2)]
            if not ranges:
                continue
            fam = ip_family(afi, list(reversed(ranges)))
            value = ip_addr_blocks_value(fam)
            read = parse_ip_resources(value)
            assert read.defects == ()
            assert read.families[0].ranges == fam.ranges
            # the set is what was said, with contiguous items combined
            merged: list[tuple[int, int]] = []
            for lo, hi in ranges:
                if merged and lo == merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], hi)
                else:
                    merged.append((lo, hi))
            assert list(fam.ranges) == merged
            assert value == ip_addr_blocks_value(read.families[0])
    for _ in range(100):
        cuts = sorted({rng.getrandbits(32) for _ in range(rng.randint(2, 10))})
        numbers = [(cuts[i], cuts[i + 1] - 1) for i in range(0, len(cuts) - 1, 2)]
        if not numbers:
            continue
        spec = as_identifiers(list(reversed(numbers)))
        as_read = parse_as_resources(spec.value)
        assert as_read.defects == ()
        assert as_read.asnum is not None
        assert not as_read.asnum.inherit
        assert as_identifiers_value(as_read.asnum.ranges) == spec.value


def test_whole_extension_reads_back_through_the_certificate_free_parsers() -> None:
    spec = ip_addr_blocks(
        ip_family(1, ["10.0.0.0/8", "192.0.2.0/24"]),
        ip_family(2, ["2001:db8::/32"]),
        ip_family(1, INHERIT, safi=1),
    )
    read = parse_ip_resources(spec.value)
    assert [(f.afi, f.safi, f.inherit) for f in read.families] == [
        (1, None, False),
        (1, 1, True),
        (2, None, False),
    ]
    assert read.families[0].ranges == (
        (0x0A000000, 0x0AFFFFFF),
        (0xC0000200, 0xC00002FF),
    )


def test_families_are_written_ascending_and_a_missing_safi_comes_first() -> None:
    value = ip_addr_blocks_value(
        ip_family(2, INHERIT),
        ip_family(1, INHERIT, safi=2),
        ip_family(1, INHERIT, safi=1),
        ip_family(1, INHERIT),
    )
    keys = [
        f.afi.to_bytes(2, "big") + bytes([f.safi] if f.safi is not None else [])
        for f in parse_ip_resources(value).families
    ]
    assert keys == [hx("0001"), hx("000101"), hx("000102"), hx("0002")]


def test_adjacent_items_are_combined_and_overlap_is_refused() -> None:
    # Appendix B: prefixes 10.2.48/20 and 10.2.64/24 are not adjacent; 10.2.48/20 and 10.2.64.0/20
    # are, and combine into one range that is a prefix only if aligned.
    adjacent = ip_family(1, ["10.0.0.0/9", "10.128.0.0/9"])
    assert adjacent.ranges == ((0x0A000000, 0x0AFFFFFF),)
    assert one_item("10.0.0.0/9") != one_item("10.0.0.0/8")
    assert ip_addr_blocks_value(adjacent) == ip_addr_blocks_value(ip_family(1, ["10.0.0.0/8"]))
    # combining two prefixes can yield a range that is no prefix (Appendix B, 4 and 5)
    assert ip_family(1, ["10.2.48.0/20", "10.2.64.0/24"]).ranges == ((0x0A023000, 0x0A0240FF),)
    for items in (["10.0.0.0/8", "10.1.0.0/16"], ["10.0.0.0/8", "10.0.0.0/8"], [(0, 5), (5, 9)]):
        with pytest.raises(BuildError) as info:
            ip_family(1, items)
        assert info.value.rule == "resources-overlap"
    with pytest.raises(BuildError) as info:
        as_identifiers([(1, 10), 5])
    assert info.value.rule == "resources-overlap"
    # AS numbers 5 and 6 are contiguous and become the range 5-6; a lone number stays an id
    assert as_identifiers_value([5, 6]) == hx("30 0c a0 0a 30 08 30 06 02 01 05 02 01 06")
    assert as_identifiers_value([5, 7]) == hx("30 0a a0 08 30 06 02 01 05 02 01 07")


def test_as_identifiers_members_are_explicit_and_ordered() -> None:
    # 3.2.3: [0] and [1] EXPLICIT around the choice; asnum then rdi whichever way they are given.
    assert as_identifiers_value(asnum="inherit") == hx("30 04 a0 02 05 00")
    assert as_identifiers_value(rdi="inherit") == hx("30 04 a1 02 05 00")
    assert as_identifiers_value(rdi=[7], asnum="inherit") == hx(
        "30 0b a0 02 05 00 a1 05 30 03 02 01 07"
    )
    # 128 needs a leading zero octet, 0 is a single octet
    assert as_identifiers_value([0]) == hx("30 07 a0 05 30 03 02 01 00")
    assert as_identifiers_value([128]) == hx("30 08 a0 06 30 04 02 02 0080")


def test_criticality_defaults_to_critical_with_no_mandate() -> None:
    assert ip_addr_blocks(ip_family(1, INHERIT)).critical is True
    assert as_identifiers(INHERIT).critical is True
    assert ip_addr_blocks(ip_family(1, INHERIT)).mandate is None  # a SHOULD, 2.2.2
    assert as_identifiers(INHERIT).mandate is None  # a SHOULD, 3.2.2
    spec = as_identifiers(INHERIT, critical=False)
    assert spec.critical is False
    # FALSE is omitted (X.690 11.5): OID (10) + OCTET STRING of the 6-byte value, nothing between
    assert spec.encode() == hx("30 12 06 08 2b06010505070108 04 06 30 04 a0 02 05 00")


@pytest.mark.parametrize(
    ("build", "rule"),
    [
        (lambda: ip_family(3, ["10.0.0.0/8"]), "ip-afi"),
        (lambda: ip_family(1, INHERIT, safi=256), "ip-safi"),
        (lambda: ip_family(1, INHERIT, safi=-1), "ip-safi"),
        (lambda: ip_family(1, [(9, 3)]), "range-order"),
        (lambda: ip_family(1, [(0, 1 << 32)]), "ip-address-width"),
        (lambda: ip_family(1, [(-1, 4)]), "ip-address-width"),
        (lambda: ip_family(2, [(0, 1 << 128)]), "ip-address-width"),
        (lambda: ip_family(1, ["2001:db8::/32"]), "ip-family-mismatch"),
        (lambda: ip_family(2, ["10.0.0.0/8"]), "ip-family-mismatch"),
        (lambda: ip_family(1, ["10.0.0.1/8"]), "ip-prefix"),
        (lambda: ip_family(1, ["nonsense"]), "ip-prefix"),
        (lambda: ip_family(1, "bogus"), "ip-prefix"),
        (lambda: ip_family(1, []), "ip-family-empty"),
        (lambda: ip_addr_blocks_value(), "ip-blocks-empty"),
        (
            lambda: ip_addr_blocks_value(ip_family(1, INHERIT), ip_family(1, ["10.0.0.0/8"])),
            "ip-family-duplicate",
        ),
        (lambda: as_identifiers([-1]), "as-number-range"),
        (lambda: as_identifiers([(1, 1 << 32)]), "as-number-range"),
        (lambda: as_identifiers([(5, 3)]), "range-order"),
        (lambda: as_identifiers([]), "as-choice-empty"),
        (lambda: as_identifiers(cast(Any, "nope")), "as-choice"),
        (lambda: as_identifiers(), "as-identifiers-empty"),
    ],
)
def test_hostile_input_is_refused_by_rule(build, rule: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BuildError) as info:
        build()
    assert info.value.rule == rule


def test_the_largest_as_number_is_accepted_and_wrong_types_are_type_errors() -> None:
    top = (1 << 32) - 1
    assert parse_as_resources(as_identifiers_value([top])).asnum.ranges == ((top, top),)  # type: ignore[union-attr]
    assert as_identifiers_value([top]) == hx("30 0b a0 09 30 07 02 05 00ffffffff")
    with pytest.raises(TypeError):
        as_identifiers([True])
    with pytest.raises(TypeError):
        as_identifiers(cast(Any, ["12"]))
    with pytest.raises(TypeError):
        ip_family(cast(Any, True), INHERIT)
    with pytest.raises(TypeError):
        ip_family(1, cast(Any, [(1, 2, 3)]))


def test_a_hand_built_family_cannot_smuggle_in_a_non_canonical_list() -> None:
    sloppy = IPAddressFamily(1, None, False, ((0x0B000000, 0x0BFFFFFF), (0x0A000000, 0x0AFFFFFF)))
    # unsorted and contiguous: written sorted and combined, so the reader accepts it
    read = parse_ip_resources(ip_addr_blocks_value(sloppy))
    assert read.defects == ()
    assert read.families[0].ranges == ((0x0A000000, 0x0BFFFFFF),)
    wrong = IPAddressFamily(1, None, False, ((5, 1),))
    with pytest.raises(BuildError):
        ip_addr_blocks_value(wrong)
