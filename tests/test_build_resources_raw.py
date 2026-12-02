"""Row `dk.build-resources-raw`: writing the RFC 3779 values non-canonically, for negative tests.

The expectations are RFC 3779's: 2.2.3.3 (families), 2.2.3.6 (sorted, no overlap, combined),
2.2.3.7 (a prefix is a prefix), 2.2.3.9 (stripping, erratum 2537), 3.2.3.1 and 3.2.3.4. The reader
(`parse_ip_resources`, `parse_as_resources`, strict and ``lenient=True``) is the oracle: it decodes
the value as DER first, so a framing mistake in the raw builder would surface as a `DerViolation`
and not as the `ResourceError` these tests expect.
"""

from __future__ import annotations

import ipaddress
import random

import pytest

from asn1core.build.resources import (
    INHERIT,
    RawIPFamily,
    RawIPItem,
    RawRange,
    as_identifiers,
    as_identifiers_raw,
    as_identifiers_value,
    as_identifiers_value_raw,
    ip_addr_blocks,
    ip_addr_blocks_raw,
    ip_addr_blocks_value,
    ip_addr_blocks_value_raw,
    ip_family,
)
from asn1core.errors import BuildError
from asn1core.node import decode
from asn1core.resources import ResourceError, parse_as_resources, parse_ip_resources


def hx(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def ip(text: str) -> int:
    return int(ipaddress.ip_address(text))


def v4(*items: object, safi: int | None = None) -> RawIPFamily:
    return RawIPFamily(1, list(items), safi)  # type: ignore[arg-type]


# (name, raw value, the defect rules the lenient read reports; the strict read raises the first)
IP_SHAPES = [
    (
        "family-order",
        ip_addr_blocks_value_raw(RawIPFamily(2, INHERIT), RawIPFamily(1, INHERIT)),
        ["family-order"],
    ),
    (
        "safi-before-no-safi",
        ip_addr_blocks_value_raw(RawIPFamily(1, INHERIT, 1), RawIPFamily(1, INHERIT)),
        ["family-order"],
    ),
    (
        "family-duplicate",
        ip_addr_blocks_value_raw(RawIPFamily(1, INHERIT), RawIPFamily(1, INHERIT)),
        ["family-duplicate"],
    ),
    (
        "unsorted",
        ip_addr_blocks_value_raw(v4("10.3.0.0/16", "10.1.0.0/16")),
        ["ranges-unsorted-or-overlap"],
    ),
    (
        "overlap",
        ip_addr_blocks_value_raw(v4("10.0.0.0/8", "10.1.0.0/16")),
        ["ranges-unsorted-or-overlap"],
    ),
    (
        "contiguous",
        ip_addr_blocks_value_raw(v4("10.0.0.0/24", "10.0.1.0/24")),
        ["ranges-contiguous"],
    ),
    (
        "range-that-is-a-prefix",
        ip_addr_blocks_value_raw(v4((ip("10.0.0.0"), ip("10.0.0.255")))),
        ["range-fits-prefix"],
    ),
    (
        "min-trailing-zero",
        ip_addr_blocks_value_raw(v4(RawRange(ip("10.0.0.4"), ip("10.0.0.9"), min_bits=32))),
        ["range-min-trailing-zero"],
    ),
    (
        "max-trailing-one",
        ip_addr_blocks_value_raw(v4(RawRange(ip("10.0.0.4"), ip("10.0.0.9"), max_bits=32))),
        ["range-max-trailing-one"],
    ),
    (
        "ipv6-range-that-is-a-prefix",
        ip_addr_blocks_value_raw(
            RawIPFamily(2, [(ip("2001:db8::"), ip("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"))])
        ),
        ["range-fits-prefix"],
    ),
    (
        "two-faults-in-one-family",
        ip_addr_blocks_value_raw(
            v4("10.2.0.0/16", "10.0.0.0/16", (ip("10.1.0.0"), ip("10.1.255.255")))
        ),
        ["ranges-unsorted-or-overlap", "ranges-contiguous", "range-fits-prefix"],
    ),
]


@pytest.mark.parametrize(("name", "raw", "rules"), IP_SHAPES, ids=[s[0] for s in IP_SHAPES])
def test_every_non_canonical_shape_is_refused_strictly_and_reported_leniently(
    name: str, raw: bytes, rules: list[str]
) -> None:
    decode(raw, der=True)  # valid DER: the refusal below is the reader's rule, not a framing error
    with pytest.raises(ResourceError) as info:
        parse_ip_resources(raw)
    assert info.value.rule == rules[0], name
    lenient = parse_ip_resources(raw, lenient=True)
    assert sorted(d.rule for d in lenient.defects) == sorted(rules), name


AS_SHAPES = [
    (
        "unsorted",
        as_identifiers_value_raw(("asnum", [(300, 400), (10, 20)])),
        ["ranges-unsorted-or-overlap"],
    ),
    (
        "overlap",
        as_identifiers_value_raw(("asnum", [(10, 20), (15, 30)])),
        ["ranges-unsorted-or-overlap"],
    ),
    (
        "contiguous",
        as_identifiers_value_raw(("asnum", [(10, 20), 21])),
        ["ranges-contiguous"],
    ),
    (
        "rdi-before-asnum",
        as_identifiers_value_raw(("rdi", [5]), ("asnum", [7])),
        ["asn-members-order"],
    ),
    (
        "rdi-fault-too",
        as_identifiers_value_raw(("rdi", [5, 6]), ("asnum", [(1, 5), (3, 9)])),
        ["asn-members-order", "ranges-contiguous", "ranges-unsorted-or-overlap"],
    ),
]


@pytest.mark.parametrize(("name", "raw", "rules"), AS_SHAPES, ids=[s[0] for s in AS_SHAPES])
def test_every_non_canonical_as_shape_is_refused_strictly_and_reported_leniently(
    name: str, raw: bytes, rules: list[str]
) -> None:
    decode(raw, der=True)
    with pytest.raises(ResourceError) as info:
        parse_as_resources(raw)
    assert info.value.rule is not None, name
    lenient = parse_as_resources(raw, lenient=True)
    assert sorted(d.rule for d in lenient.defects) == sorted(rules), name


def test_the_lenient_read_still_says_the_same_set() -> None:
    raw = ip_addr_blocks_value_raw(v4("10.1.0.0/16", "10.0.0.0/16", "10.0.128.0/17"))
    fam = parse_ip_resources(raw, lenient=True).families[0]
    assert fam.ranges == ((ip("10.0.0.0"), ip("10.1.255.255")),)
    res = parse_as_resources(
        as_identifiers_value_raw(("asnum", [(10, 20), 21, (5, 12)])), lenient=True
    )
    assert res.asnum is not None
    assert res.asnum.ranges == ((5, 21),)


def test_the_raw_builder_with_canonical_input_matches_the_canonical_builder() -> None:
    # Appendix B's first example, with the families and prefixes already in order.
    canon = ip_addr_blocks_value(
        ip_family(1, ["10.0.32.0/20", "10.0.64.0/24", "10.1.0.0/16", "10.2.48.0/20"], safi=1),
        ip_family(2, INHERIT),
    )
    raw = ip_addr_blocks_value_raw(
        RawIPFamily(1, ["10.0.32.0/20", "10.0.64.0/24", "10.1.0.0/16", "10.2.48.0/20"], 1),
        RawIPFamily(2, INHERIT),
    )
    assert raw == canon
    rng = random.Random(3779)
    for _ in range(300):
        afi = rng.choice((1, 2))
        width = 32 if afi == 1 else 128
        items = []
        for _ in range(rng.randint(1, 5)):
            low = rng.getrandbits(width) >> rng.randint(0, width - 1)
            low <<= rng.randint(0, 3)
            low &= (1 << width) - 1
            items.append((low, min(low + rng.getrandbits(rng.randint(0, 20)), (1 << width) - 1)))
        try:
            fam = ip_family(afi, items)
        except BuildError:
            continue  # overlapping draw
        spelled: list[RawIPItem] = []
        for lo, hi in fam.ranges:
            size = hi - lo + 1
            if size & (size - 1) == 0 and lo % size == 0:
                plen = width - (size.bit_length() - 1)
                spelled.append(
                    ipaddress.IPv6Network((lo, plen))
                    if afi == 2
                    else ipaddress.IPv4Network((lo, plen))
                )
            else:
                spelled.append((lo, hi))
        assert ip_addr_blocks_value_raw(RawIPFamily(afi, spelled)) == ip_addr_blocks_value(fam)
    assert ip_addr_blocks_raw(RawIPFamily(1, ["10.0.0.0/8"])) == ip_addr_blocks(
        ip_family(1, ["10.0.0.0/8"])
    )
    assert ip_addr_blocks_raw(RawIPFamily(1, INHERIT), critical=False) == ip_addr_blocks(
        ip_family(1, INHERIT), critical=False
    )


def test_the_raw_as_builder_with_canonical_input_matches_the_canonical_builder() -> None:
    canon = as_identifiers_value([(10, 20), 30, (40, 50)], INHERIT)
    raw = as_identifiers_value_raw(("asnum", [(10, 20), 30, (40, 50)]), ("rdi", INHERIT))
    assert raw == canon
    assert as_identifiers_raw(("asnum", [(1, 5)])) == as_identifiers([(1, 5)])
    assert as_identifiers_raw(("asnum", INHERIT), critical=False) == as_identifiers(
        INHERIT, critical=False
    )


def test_the_adjacent_prefix_bytes_are_the_ones_derived_by_hand() -> None:
    # SEQUENCE { SEQUENCE { OCTET STRING 0001, SEQUENCE { BIT STRING 0a0000, BIT STRING 0a0001 } } }
    raw = ip_addr_blocks_value_raw(v4("10.0.0.0/24", "10.0.1.0/24"))
    assert raw == hx("30 14 30 12 04 02 00 01 30 0c 03 04 00 0a 00 00 03 04 00 0a 00 01")
    # 10.0.0.0-10.0.0.255 as a range: min 10.0.0.0 drops its 25 trailing zero bits (7 bits, one
    # unused: 03 02 01 0a), max drops its 8 trailing one bits (24 bits: 03 04 00 0a 00 00).
    ranged = ip_addr_blocks_value_raw(v4((ip("10.0.0.0"), ip("10.0.0.255"))))
    assert ranged == hx("30 14 30 12 04 02 00 01 30 0c 30 0a 03 02 01 0a 03 04 00 0a 00 00")
    # Two adjacent AS ids, each INTEGER (02 01 14, 02 01 15), inside [0] EXPLICIT.
    assert as_identifiers_value_raw(("asnum", [20, 21])) == hx(
        "30 0a a0 08 30 06 02 01 14 02 01 15"
    )


def test_empty_choices_are_written_where_the_asn1_allows_them() -> None:
    assert ip_addr_blocks_value_raw() == hx("30 00")
    empty_family = ip_addr_blocks_value_raw(RawIPFamily(1, []))
    assert empty_family == hx("30 08 30 06 04 02 00 01 30 00")
    res = parse_ip_resources(empty_family)
    assert res.families[0].ranges == ()
    assert not res.families[0].inherit
    assert parse_ip_resources(ip_addr_blocks_value_raw()).families == ()
    empty_set = as_identifiers_value_raw(("asnum", []))
    assert empty_set == hx("30 04 a0 02 30 00")
    parsed = parse_as_resources(empty_set)
    assert parsed.asnum is not None
    assert parsed.asnum.ranges == ()
    # ASIdentifiers with neither member: the ASN.1 allows it (both OPTIONAL), the reader refuses.
    nothing = as_identifiers_value_raw()
    assert nothing == hx("30 00")
    with pytest.raises(ResourceError) as info:
        parse_as_resources(nothing)
    assert info.value.rule is None


@pytest.mark.parametrize(
    "raw",
    [
        ip_addr_blocks_value_raw(v4(RawRange(ip("10.0.0.9"), ip("10.0.0.4")))),
        ip_addr_blocks_value_raw(RawIPFamily(1, INHERIT, address_family=b"\x00")),
        ip_addr_blocks_value_raw(RawIPFamily(1, INHERIT, address_family=b"\x00\x01\x01\x01")),
        ip_addr_blocks_value_raw(RawIPFamily(99, INHERIT)),
        ip_addr_blocks_value_raw(v4(RawRange(ip("10.0.0.4"), ip("10.0.0.9"), min_bits=40))),
    ],
    ids=["min-above-max", "key-1-octet", "key-4-octets", "unknown-afi", "bits-past-width"],
)
def test_structural_faults_are_writable_and_refused_even_leniently(raw: bytes) -> None:
    decode(raw, der=True)
    for lenient in (False, True):
        with pytest.raises(ResourceError) as info:
            parse_ip_resources(raw, lenient=lenient)
        assert info.value.rule is None


@pytest.mark.parametrize(
    "raw",
    [
        as_identifiers_value_raw(("asnum", [(20, 10)])),
        as_identifiers_value_raw(("asnum", [-1])),
        as_identifiers_value_raw(("asnum", [2**32])),
        as_identifiers_value_raw(("asnum", [1]), ("asnum", [2])),
    ],
    ids=["min-above-max", "negative", "above-32-bits", "repeated-member"],
)
def test_structural_as_faults_are_writable_and_refused_even_leniently(raw: bytes) -> None:
    decode(raw, der=True)
    for lenient in (False, True):
        with pytest.raises(ResourceError) as info:
            parse_as_resources(raw, lenient=lenient)
        assert info.value.rule is None


def test_a_single_number_range_is_written_as_a_range() -> None:
    raw = as_identifiers_value_raw(("asnum", [(5, 5)]))
    assert raw == hx("30 0c a0 0a 30 08 30 06 02 01 05 02 01 05")
    assert parse_as_resources(raw).asnum.ranges == ((5, 5),)  # type: ignore[union-attr]


def test_the_raw_builders_still_refuse_what_is_not_a_value() -> None:
    with pytest.raises(BuildError):
        ip_addr_blocks_value_raw(RawIPFamily(1, "bogus"))
    with pytest.raises(BuildError):
        ip_addr_blocks_value_raw(v4("2001:db8::/32"))
    with pytest.raises(BuildError):
        ip_addr_blocks_value_raw(v4(RawRange(ip("10.0.0.4"), ip("10.0.0.9"), min_bits=3)))
    with pytest.raises(BuildError):
        ip_addr_blocks_value_raw(v4((0, 1 << 32)))
    with pytest.raises(BuildError):
        ip_addr_blocks_value_raw(RawIPFamily(99, ["10.0.0.0/8"]))
    with pytest.raises(BuildError):
        as_identifiers_value_raw(("bogus", [1]))  # type: ignore[arg-type]
    with pytest.raises(BuildError):
        as_identifiers_value_raw(("asnum", "bogus"))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        as_identifiers_value_raw(("asnum", ["x"]))  # type: ignore[list-item]


def test_the_canonical_builders_are_unchanged() -> None:
    assert ip_addr_blocks_value(ip_family(1, ["10.0.0.0/24", "10.0.1.0/24"])) == hx(
        "30 0e 30 0c 04 02 00 01 30 06 03 04 01 0a 00 00"
    )
    with pytest.raises(BuildError):
        ip_addr_blocks_value(ip_family(1, [(1, 5)]), ip_family(1, [(1, 5)]))
