"""Builders for the RFC 3779 resource extensions, writing the canonical form the reader requires.

``IPAddrBlocks`` (id-pe 7, section 2.2) and ``ASIdentifiers`` (id-pe 8, section 3.2) say a *set*
of addresses or numbers; DER gives that set exactly one spelling and RFC 3779 states it. The reader,
`asn1core.resources`, refuses every other spelling, so the writer lives beside it and the two are
tested against each other and against the worked examples of Appendix B and C. Input is the set,
in Python terms: AFI and optional SAFI with CIDR prefixes or inclusive integer ranges, or
``"inherit"``; AS numbers and inclusive ranges, or ``"inherit"``. What is written, with the
paragraph of RFC 3779 each rule comes from (rfclib, 2026-11-15):

* Families ascending by addressFamily octets, one per AFI/SAFI, one without a SAFI before one
  with it (2.2.3.3). No family with nothing to say: "If no authorization is being granted for a
  particular AFI and optional SAFI, then there MUST NOT be an IPAddressFamily member" (2.2.3.3), so
  an empty family is refused, as is an ASIdentifiers with neither ``asnum`` nor ``rdi`` (3.2.3.1,
  3.2.3.3).
* Items sorted by lowest address (2.2.3.6, 3.2.3.4). Items that *overlap* are refused
  (``resources-overlap``): the RFC says "MUST NOT overlap each other" (2.2.3.6, 3.2.3.4), which is
  a statement about what an author may write, and an overlap is more likely a mistake than a
  request. Items that are *contiguous* are combined, "MUST be combined into a single range or,
  whenever possible, a single prefix" (2.2.3.6), "into a single range whenever possible" (3.2.3.4).
* A range that is exactly a prefix is a BIT STRING, any other an IPAddressRange (2.2.3.7, the
  pseudo code there). An AS range of one number is an ``id``, otherwise a ``range`` (3.2.3.5).
* A prefix BIT STRING holds the constant most-significant bits (2.2.3.8). In a range the min drops
  its trailing zero bits and the max its trailing one bits (2.2.3.9, 2.1.2), so 0.0.0.0 is the empty
  BIT STRING ``03 01 00`` as a min and 255.255.255.255 is as a max.
* ``ASIdentifiers`` members are ``[0] EXPLICIT`` and ``[1] EXPLICIT`` (3.2.3, Appendix A
  "DEFINITIONS EXPLICIT TAGS"); asnum before rdi (3.2.3.1). ``inherit`` is NULL (2.2.3.4, 3.2.3.2).

**Erratum 2537 (verified)** deletes the 2.2.3.9 sentence requiring a maximum to hold a 1 bit, so a
max that strips to nothing is written as the empty BIT STRING, as the reader accepts it.
**Erratum 6792** corrects Appendix B's 172.16/12 from ``b010`` to ``ac10`` (and the figure's
"2001:0:2/47" is the /48 whose bytes it shows); the test vectors carry the corrected bytes.

Criticality: "This extension SHOULD be CRITICAL" (2.2.2, 3.2.2), so critical is the default, and
being a SHOULD no mandate is recorded. RFC 6487 4.8.10 and 4.8.11 make it MUST for an RPKI
certificate, and forbid the SAFI and the rdi member there; those are profile rules, which this
layer lets a caller break (a test needs to) and the RPKI profile checks.

The ``*_raw`` builders at the end of the module write the same ASN.1 *without* these rules, for
negative tests only: RFC 3779 says a conforming CA MUST NOT produce what they can write.

Not covered: AFIs other than 1 and 2 (their address width is unknown here, and the reader refuses
them as well); attribute certificates (Appendix D); path validation (2.3, 3.3).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Literal

from ..errors import BuildError
from ..resources import (
    ID_PE_AUTONOMOUS_SYS_IDS,
    ID_PE_IP_ADDR_BLOCKS,
    MAX_AS_NUMBER,
    IPAddressFamily,
)
from .extensions import ExtensionSpec, _typed
from .primitives import bit_string, explicit, integer, null, octet_string, sequence

__all__ = [
    "INHERIT",
    "RawIPFamily",
    "RawRange",
    "as_identifiers",
    "as_identifiers_raw",
    "as_identifiers_value",
    "as_identifiers_value_raw",
    "ip_addr_blocks",
    "ip_addr_blocks_raw",
    "ip_addr_blocks_value",
    "ip_addr_blocks_value_raw",
    "ip_family",
]

INHERIT: Final = "inherit"
"""The ``inherit`` choice (NULL): the set is taken from the issuer's certificate (2.2.3.5, 3.2.3.3)."""

_WIDTH = {1: 32, 2: 128}
_OID_IP = tuple(int(arc) for arc in ID_PE_IP_ADDR_BLOCKS.split("."))
_OID_AS = tuple(int(arc) for arc in ID_PE_AUTONOMOUS_SYS_IDS.split("."))

Range = tuple[int, int]
type IPItem = Range | str | ipaddress.IPv4Network | ipaddress.IPv6Network
type ASItem = int | Range


def _int(value: object, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{what} must be an int, got {type(value).__name__}")
    return value


def _combine(ranges: Iterable[Range], what: str) -> tuple[Range, ...]:
    """Sort by lowest value, refuse overlap, combine contiguous items (2.2.3.6, 3.2.3.4)."""
    out: list[Range] = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1]:
            raise BuildError(
                f"{what} items overlap ({out[-1][0]}-{out[-1][1]} and {low}-{high}); RFC 3779 "
                "2.2.3.6 / 3.2.3.4 say they MUST NOT",
                rule="resources-overlap",
            )
        if out and low == out[-1][1] + 1:
            out[-1] = (out[-1][0], high)
        else:
            out.append((low, high))
    return tuple(out)


def _network(
    item: str | ipaddress.IPv4Network | ipaddress.IPv6Network, afi: int, width: int
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        net = ipaddress.ip_network(item, strict=True)
    except ValueError as exc:
        raise BuildError(f"not a prefix: {exc}", rule="ip-prefix") from exc
    if net.max_prefixlen != width:
        raise BuildError(f"prefix {net} is not in address family {afi}", rule="ip-family-mismatch")
    return net


def _ip_item(item: IPItem, afi: int, width: int) -> Range:
    if isinstance(item, str | ipaddress.IPv4Network | ipaddress.IPv6Network):
        net = _network(item, afi, width)
        return int(net.network_address), int(net.broadcast_address)
    if not isinstance(item, tuple) or len(item) != 2:
        raise TypeError("an address item is a CIDR string, a network object or a (low, high) tuple")
    low, high = _int(item[0], "range low"), _int(item[1], "range high")
    if not (0 <= low < 1 << width and 0 <= high < 1 << width):
        raise BuildError(
            f"address range {low}-{high} is outside the {width}-bit address space",
            rule="ip-address-width",
        )
    if low > high:
        raise BuildError(f"address range min {low} is above its max {high}", rule="range-order")
    return low, high


def ip_family(
    afi: int, items: Iterable[IPItem] | Literal["inherit"], *, safi: int | None = None
) -> IPAddressFamily:
    """One IPAddressFamily (2.2.3.2): its AFI, optional SAFI, and ``"inherit"`` or the items.

    ``items`` are CIDR strings (``"10.0.32.0/20"``), ``ipaddress`` networks, or inclusive integer
    ``(low, high)`` tuples; they are sorted, combined and checked for overlap (see the module
    docstring). Only AFI 1 (IPv4) and 2 (IPv6) are built.
    """
    afi = _int(afi, "afi")
    if afi not in _WIDTH:
        raise BuildError(f"AFI {afi} is not one this layer can size (only 1 and 2)", rule="ip-afi")
    if safi is not None:
        safi = _int(safi, "safi")
        if not 0 <= safi <= 255:
            raise BuildError(f"SAFI {safi} is not one octet (2.2.3.3)", rule="ip-safi")
    if isinstance(items, str):
        if items != INHERIT:
            raise BuildError(f"a family's items are prefixes or {INHERIT!r}", rule="ip-prefix")
        return IPAddressFamily(afi, safi, True, ())
    ranges = _combine((_ip_item(i, afi, _WIDTH[afi]) for i in items), "address")
    if not ranges:
        raise BuildError(
            "an IPAddressFamily with no addresses must not be present (RFC 3779 2.2.3.3)",
            rule="ip-family-empty",
        )
    return IPAddressFamily(afi, safi, False, ranges)


def _address_bits(value: int, bit_len: int, width: int) -> bytes:
    """The most-significant ``bit_len`` bits of ``value`` as a DER BIT STRING (2.1.1, 2.1.2)."""
    nbytes = (bit_len + 7) // 8
    unused = nbytes * 8 - bit_len
    shift = width - bit_len  # negative only for a raw bit count above the width
    top = value >> shift if shift >= 0 else value << -shift
    return bit_string((top << unused).to_bytes(nbytes, "big") if nbytes else b"", unused)


def _stripped_lengths(low: int, high: int, width: int) -> tuple[int, int]:
    """Bit counts of a range's min (trailing zeros stripped) and max (trailing ones stripped)."""
    zeros = (low & -low).bit_length() - 1 if low else width
    inverted = ~high & ((1 << width) - 1)
    ones = (inverted & -inverted).bit_length() - 1 if inverted else width
    return width - zeros, width - ones


def _address_or_range(low: int, high: int, width: int) -> bytes:
    size = high - low + 1
    if size & (size - 1) == 0 and low % size == 0:  # exactly a prefix (2.2.3.7)
        return _address_bits(low, width - (size.bit_length() - 1), width)
    min_len, max_len = _stripped_lengths(low, high, width)
    return sequence(_address_bits(low, min_len, width), _address_bits(high, max_len, width))


def ip_addr_blocks_value(*families: IPAddressFamily) -> bytes:
    """The DER of ``IPAddrBlocks ::= SEQUENCE OF IPAddressFamily`` (2.2.3), canonical.

    Families are given in any order and written ascending by addressFamily octets (2.2.3.3); two
    for one AFI/SAFI are refused (``ip-family-duplicate``) and so is no family at all
    (``ip-blocks-empty``: 2.2.3.3 forbids a member with nothing to grant, and 6487 4.8.10 asks for a
    non-empty set or inherit). Each family is re-checked through `ip_family`, so a hand-built
    `IPAddressFamily` cannot smuggle in an unsorted or overlapping list.
    """
    if not families:
        raise BuildError("IPAddrBlocks needs at least one family", rule="ip-blocks-empty")
    keyed: dict[bytes, bytes] = {}
    for fam in families:
        checked = ip_family(fam.afi, INHERIT if fam.inherit else fam.ranges, safi=fam.safi)
        width = _WIDTH[checked.afi]
        key = checked.afi.to_bytes(2, "big") + (
            bytes([checked.safi]) if checked.safi is not None else b""
        )
        if key in keyed:
            raise BuildError(
                f"two IPAddressFamily members for AFI {checked.afi} SAFI {checked.safi} "
                "(RFC 3779 2.2.3.3)",
                rule="ip-family-duplicate",
            )
        choice = (
            null()
            if checked.inherit
            else sequence(*(_address_or_range(lo, hi, width) for lo, hi in checked.ranges))
        )
        keyed[key] = sequence(octet_string(key), choice)
    # Byte order puts "AFI" before "AFI | SAFI", which is 2.2.3.3's "without a SAFI MUST precede".
    return sequence(*(keyed[key] for key in sorted(keyed)))


def ip_addr_blocks(*families: IPAddressFamily, critical: bool | None = None) -> ExtensionSpec:
    """The ``id-pe-ipAddrBlocks`` extension (2.2.1): critical unless told otherwise (2.2.2 SHOULD)."""
    return _typed(_OID_IP, ip_addr_blocks_value(*families), critical, True)


def _as_range(item: ASItem) -> Range:
    if isinstance(item, tuple):
        if len(item) != 2:
            raise TypeError("an AS range is a (min, max) tuple")
        low, high = _int(item[0], "AS min"), _int(item[1], "AS max")
    else:
        low = high = _int(item, "AS number")
    for number in (low, high):
        if not 0 <= number <= MAX_AS_NUMBER:
            raise BuildError(
                f"AS number {number} is outside 0..{MAX_AS_NUMBER}", rule="as-number-range"
            )
    if low > high:
        raise BuildError(f"AS range min {low} is above its max {high}", rule="range-order")
    return low, high


def _as_choice(spec: Iterable[ASItem] | Literal["inherit"], what: str) -> bytes:
    if isinstance(spec, str):
        if spec != INHERIT:
            raise BuildError(f"{what} is AS numbers or {INHERIT!r}", rule="as-choice")
        return null()
    ranges = _combine((_as_range(i) for i in spec), "AS number")
    if not ranges:
        raise BuildError(
            f"{what} with no numbers must be absent (RFC 3779 3.2.3.3)", rule="as-choice-empty"
        )
    return sequence(*(integer(lo) if lo == hi else _as_range_der(lo, hi) for lo, hi in ranges))


def _as_range_der(low: int, high: int) -> bytes:
    return sequence(integer(low), integer(high))


def as_identifiers_value(
    asnum: Iterable[ASItem] | Literal["inherit"] | None = None,
    rdi: Iterable[ASItem] | Literal["inherit"] | None = None,
) -> bytes:
    """The DER of ``ASIdentifiers`` (3.2.3): ``asnum`` and ``rdi`` each ``None`` (absent),
    ``"inherit"``, or AS numbers and inclusive ``(min, max)`` ranges, sorted and combined.

    Both absent is refused (``as-identifiers-empty``): 3.2.3.1 has the SEQUENCE "containing one or
    more forms". AS numbers are held to 0..4294967295 like the reader; a negative one or one above
    is ``as-number-range``. RFC 6487 4.8.11 forbids ``rdi``; here it is written when asked for.
    """
    if asnum is None and rdi is None:
        raise BuildError(
            "ASIdentifiers needs asnum or rdi (RFC 3779 3.2.3.1)", rule="as-identifiers-empty"
        )
    return sequence(
        explicit(0, _as_choice(asnum, "asnum")) if asnum is not None else None,
        explicit(1, _as_choice(rdi, "rdi")) if rdi is not None else None,
    )


def as_identifiers(
    asnum: Iterable[ASItem] | Literal["inherit"] | None = None,
    rdi: Iterable[ASItem] | Literal["inherit"] | None = None,
    *,
    critical: bool | None = None,
) -> ExtensionSpec:
    """The ``id-pe-autonomousSysIds`` extension (3.2.1): critical unless told otherwise (3.2.2)."""
    return _typed(_OID_AS, as_identifiers_value(asnum, rdi), critical, True)


# -- non-canonical writers, for negative tests ----------------------------------------------------

type RawIPItem = IPItem | RawRange
type ASMember = tuple[Literal["asnum", "rdi"], Iterable[ASItem] | Literal["inherit"]]


@dataclass(frozen=True, slots=True)
class RawRange:
    """An ``IPAddressRange`` written exactly as asked, even where it is a prefix (2.2.3.7).

    ``min_bits`` and ``max_bits`` are the BIT STRING lengths of min and max. Left as ``None`` they
    are the canonical stripped lengths (2.2.3.9); a larger count keeps trailing zero bits in the min
    or trailing one bits in the max, which the reader reports as ``range-min-trailing-zero`` and
    ``range-max-trailing-one``. A count that would drop a significant bit is refused, and one above
    the family width (by up to 8) is written so the reader's width refusal can be tested.
    """

    low: int
    high: int
    min_bits: int | None = None
    max_bits: int | None = None


@dataclass(frozen=True, slots=True)
class RawIPFamily:
    """One ``IPAddressFamily`` for `ip_addr_blocks_raw`, with nothing sorted or checked.

    ``items`` is ``"inherit"`` or the items in the order to write them: a CIDR string or network is
    written as the prefix BIT STRING it is; a ``(low, high)`` tuple or `RawRange` is always an
    ``IPAddressRange``; an empty list writes an empty ``SEQUENCE OF`` (the ASN.1 allows it).
    ``address_family`` replaces the 2 or 3 octets built from ``afi`` and ``safi`` (to write a
    ``SIZE (2..3)`` violation); ``afi`` is still what sizes the addresses.
    """

    afi: int
    items: Iterable[RawIPItem] | Literal["inherit"]
    safi: int | None = None
    address_family: bytes | None = None


def _raw_bits(value: int, bits: int | None, floor: int, width: int, what: str) -> bytes:
    count = floor if bits is None else _int(bits, f"{what} bits")
    if not floor <= count <= width + 8:
        raise BuildError(
            f"{what} BIT STRING of {count} bits would drop a significant bit (needs at least "
            f"{floor}) or is more than 8 bits past the width",
            rule="ip-raw-bits",
        )
    return _address_bits(value, count, width)


def _raw_ip_item(item: RawIPItem, afi: int, width: int) -> bytes:
    if isinstance(item, str | ipaddress.IPv4Network | ipaddress.IPv6Network):
        net = _network(item, afi, width)
        return _address_bits(int(net.network_address), net.prefixlen, width)
    if isinstance(item, tuple):
        if len(item) != 2:
            raise TypeError("an address item is a CIDR string, a network, a tuple or a RawRange")
        item = RawRange(item[0], item[1])
    if not isinstance(item, RawRange):
        raise TypeError("an address item is a CIDR string, a network, a tuple or a RawRange")
    low, high = _int(item.low, "range low"), _int(item.high, "range high")
    if not (0 <= low < 1 << width and 0 <= high < 1 << width):
        raise BuildError(
            f"address range {low}-{high} is outside the {width}-bit address space",
            rule="ip-address-width",
        )
    min_len, max_len = _stripped_lengths(low, high, width)
    return sequence(
        _raw_bits(low, item.min_bits, min_len, width, "min"),
        _raw_bits(high, item.max_bits, max_len, width, "max"),
    )


def _raw_family(fam: RawIPFamily) -> bytes:
    afi = _int(fam.afi, "afi")
    if not 0 <= afi <= 0xFFFF:
        raise BuildError(f"AFI {afi} is not two octets", rule="ip-afi")
    if fam.safi is not None and not 0 <= _int(fam.safi, "safi") <= 255:
        raise BuildError(f"SAFI {fam.safi} is not one octet (2.2.3.3)", rule="ip-safi")
    key = fam.address_family
    if key is None:
        key = afi.to_bytes(2, "big") + (bytes([fam.safi]) if fam.safi is not None else b"")
    if isinstance(fam.items, str):
        if fam.items != INHERIT:
            raise BuildError(f"a family's items are prefixes or {INHERIT!r}", rule="ip-prefix")
        return sequence(octet_string(key), null())
    if afi not in _WIDTH:
        raise BuildError(f"AFI {afi} has no known address width, only inherit", rule="ip-afi")
    width = _WIDTH[afi]
    return sequence(octet_string(key), sequence(*(_raw_ip_item(i, afi, width) for i in fam.items)))


def ip_addr_blocks_value_raw(*families: RawIPFamily) -> bytes:
    """The DER of ``IPAddrBlocks`` with the caller's family and item order, nothing combined.

    For negative tests; RFC 3779 says a conforming CA MUST NOT produce this. Duplicate families,
    unsorted, overlapping and adjacent items, a prefix spelled as a range, a min with trailing zero
    bits and a max with trailing one bits are written as given (2.2.3.3, 2.2.3.6, 2.2.3.7,
    2.2.3.9), and so are an empty ``SEQUENCE OF``, no family at all, and the structural faults
    `RawIPFamily` and `RawRange` allow. Every element is still valid DER. For canonical input
    spelled the canonical way the bytes equal `ip_addr_blocks_value`'s.
    """
    return sequence(*(_raw_family(fam) for fam in families))


def ip_addr_blocks_raw(*families: RawIPFamily, critical: bool | None = None) -> ExtensionSpec:
    """The ``id-pe-ipAddrBlocks`` extension around `ip_addr_blocks_value_raw`.

    For negative tests; RFC 3779 says a conforming CA MUST NOT produce this.
    """
    return _typed(_OID_IP, ip_addr_blocks_value_raw(*families), critical, True)


def _raw_as_item(item: ASItem) -> bytes:
    if isinstance(item, tuple):
        if len(item) != 2:
            raise TypeError("an AS range is a (min, max) tuple")
        return _as_range_der(_int(item[0], "AS min"), _int(item[1], "AS max"))
    return integer(_int(item, "AS number"))


def _raw_as_choice(spec: Iterable[ASItem] | Literal["inherit"], what: str) -> bytes:
    if isinstance(spec, str):
        if spec != INHERIT:
            raise BuildError(f"{what} is AS numbers or {INHERIT!r}", rule="as-choice")
        return null()
    return sequence(*(_raw_as_item(i) for i in spec))


def as_identifiers_value_raw(*members: ASMember) -> bytes:
    """The DER of ``ASIdentifiers`` with the members as given, nothing sorted or combined.

    For negative tests; RFC 3779 says a conforming CA MUST NOT produce this. Each member is
    ``("asnum" | "rdi", spec)`` with ``spec`` ``"inherit"`` or items: an ``int`` is written as an
    ``id``, a ``(min, max)`` tuple always as an ``ASRange`` (even for one number), in the caller's
    order, overlapping or adjacent items left unmerged (3.2.3.4), out-of-range numbers and ``min``
    above ``max`` included. Members keep their order (rdi before asnum, 3.2.3.1) and may repeat; no
    member at all and an empty ``SEQUENCE OF`` are written, as the ASN.1 allows both.
    """
    parts = []
    for kind, spec in members:
        if kind not in ("asnum", "rdi"):
            raise BuildError(
                f"an ASIdentifiers member is asnum or rdi, not {kind!r}", rule="as-member"
            )
        parts.append(explicit(0 if kind == "asnum" else 1, _raw_as_choice(spec, kind)))
    return sequence(*parts)


def as_identifiers_raw(*members: ASMember, critical: bool | None = None) -> ExtensionSpec:
    """The ``id-pe-autonomousSysIds`` extension around `as_identifiers_value_raw`.

    For negative tests; RFC 3779 says a conforming CA MUST NOT produce this.
    """
    return _typed(_OID_AS, as_identifiers_value_raw(*members), critical, True)
