"""RFC 3779 IP address and AS number resource extensions, read as integer ranges.

An RPKI certificate (RFC 6487) carries its resources in two extensions defined by RFC 3779:
``IPAddrBlocks`` (id-pe 7) and ``ASIdentifiers`` (id-pe 8). Every RPKI path check is a subset
check over what these decode to, so this module answers one question: what set of addresses or
numbers does this extension value say, and is that statement in the canonical form the RFC
requires?

Both parsers read the ``extnValue`` content (``Extension.value``) strictly as DER. The shapes the
RFC forbids are refused with a named `ResourceError` rather than normalised, for the reason
asn1core refuses everything else: a non-canonical resource set read quietly as a canonical one is
a different certificate that compares equal to the first.

Rules enforced, with the RFC 3779 paragraph each comes from (rfclib, 2026-11-13):

* IPAddressFamily entries unique per AFI/SAFI and ascending, an address family without a SAFI
  before one with it (section 2.2.3.3);
* addressesOrRanges sorted by lowest address, not overlapping, with contiguous items combined
  (section 2.2.3.6);
* a range that fits one prefix is a prefix, any other is an IPAddressRange (section 2.2.3.7);
* the ``min`` of a range has no trailing zero bits and the ``max`` has no trailing one bits
  (section 2.2.3.9, and the worked example in Appendix B);
* ASN ranges ascending, not overlapping, contiguous series combined (section 3.2.3.4).

**Erratum 2537 (verified).** Section 2.2.3.9's last paragraph says a maximum address MUST contain
at least one 1 bit. The RFC Editor's verified erratum says that text should be deleted, because it
contradicts the rule for stripping trailing one bits in the paragraph before it (a maximum such as
255.255.255.255 strips to an empty BIT STRING). This module follows the erratum: an empty or
all-zero ``max`` BIT STRING is accepted. Erratum 6792 corrects Appendix B's second example
(``b010`` should read ``ac10``); the test vector here carries the corrected bytes.

What is deliberately **not** here, because it is a profile rule and not an encoding rule: RFC 6487
section 4.8.10 forbids the SAFI, section 4.8.11 forbids RDIs, and both require a non-empty set or
``inherit``. `IPAddressFamily.safi` and `ASResources.rdi` are decoded so the caller can refuse
them with a reason. Inheritance is not resolved either: that needs the issuer's certificate.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from .cert import Certificate
from .der import check_bit_string, check_integer
from .errors import CertificateError
from .node import Defect, Node, decode
from .tag import Tag, TagClass

__all__ = [
    "ID_PE_AUTONOMOUS_SYS_IDS",
    "ID_PE_IP_ADDR_BLOCKS",
    "ASResourceSet",
    "ASResources",
    "IPAddressFamily",
    "IPResources",
    "ResourceError",
    "as_resources_of",
    "ip_resources_of",
    "parse_as_resources",
    "parse_ip_resources",
    "ranges_cover",
]

ID_PE_IP_ADDR_BLOCKS = "1.3.6.1.5.5.7.1.7"
ID_PE_AUTONOMOUS_SYS_IDS = "1.3.6.1.5.5.7.1.8"

MAX_AS_NUMBER = 2**32 - 1
_WIDTH = {1: 32, 2: 128}  # AFI -> address bits; RFC 3779 names no other family this layer knows

_SEQUENCE = Tag(16, True, TagClass.universal)
_OCTET_STRING = Tag(4, False, TagClass.universal)
_BIT_STRING = Tag(3, False, TagClass.universal)
_INTEGER = Tag(2, False, TagClass.universal)
_NULL = Tag(5, False, TagClass.universal)
_ASNUM = Tag(0, True, TagClass.context)
_RDI = Tag(1, True, TagClass.context)

Range = tuple[int, int]


class ResourceError(CertificateError):
    """Well-formed DER, but not a canonical RFC 3779 resource extension.

    ``rule`` names the canonical-form rule when the fault is one a lenient read can report as data
    (see `parse_ip_resources`); structural faults carry no rule and are never tolerated.
    """

    def __init__(self, message: str, *, offset: int | None = None, rule: str | None = None) -> None:
        super().__init__(message, offset=offset)
        self.rule = rule


class _Sink:
    """Where a canonical-form fault goes: raised when strict, kept as a `Defect` when lenient."""

    def __init__(self, lenient: bool) -> None:
        self.lenient = lenient
        self.defects: list[Defect] = []

    def fault(self, rule: str, message: str) -> None:
        if not self.lenient:
            raise ResourceError(message, rule=rule)
        self.defects.append(Defect(rule=rule, message=message, offset=None))


def _merge(ranges: list[Range]) -> tuple[Range, ...]:
    """Sort and coalesce: the set a non-canonical list says, in the canonical spelling."""
    out: list[Range] = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], high))
        else:
            out.append((low, high))
    return tuple(out)


@dataclass(frozen=True, slots=True)
class IPAddressFamily:
    """One IPAddressFamily: AFI, optional SAFI, and inherit or inclusive integer ranges."""

    afi: int
    safi: int | None
    inherit: bool
    ranges: tuple[Range, ...]

    @property
    def width(self) -> int:
        return _WIDTH[self.afi]

    def prefixes(self) -> Iterator[tuple[int, int]]:
        """Yield ``(address, prefix_length)`` pairs, the minimal CIDR cover of the ranges."""
        width = self.width
        for low, high in self.ranges:
            while low <= high:
                size = low & -low if low else 1 << width
                while size > high - low + 1:
                    size >>= 1
                yield low, width - (size.bit_length() - 1)
                low += size


@dataclass(frozen=True, slots=True)
class IPResources:
    """The decoded IPAddrBlocks extension; ``families`` is in the order they were encoded."""

    families: tuple[IPAddressFamily, ...]
    defects: tuple[Defect, ...] = ()

    def family(self, afi: int, safi: int | None = None) -> IPAddressFamily | None:
        for fam in self.families:
            if fam.afi == afi and fam.safi == safi:
                return fam
        return None


@dataclass(frozen=True, slots=True)
class ASResourceSet:
    """An ASIdentifierChoice: ``inherit``, or inclusive ``(min, max)`` ranges of AS numbers."""

    inherit: bool
    ranges: tuple[Range, ...]


@dataclass(frozen=True, slots=True)
class ASResources:
    """The decoded ASIdentifiers extension. ``rdi`` is decoded so a profile can refuse it."""

    asnum: ASResourceSet | None
    rdi: ASResourceSet | None
    defects: tuple[Defect, ...] = ()


def ranges_cover(outer: tuple[Range, ...], inner: tuple[Range, ...]) -> bool:
    """True when every value of ``inner`` lies inside ``outer``.

    Both sides must be sorted, non-overlapping tuples as the parsers return them. This is the
    RFC 3779 section 2.3 / 3.3 subset test once inheritance has been resolved by the caller.
    """
    cursor = 0
    for low, high in inner:
        while cursor < len(outer) and outer[cursor][1] < low:
            cursor += 1
        if cursor == len(outer) or not (outer[cursor][0] <= low and high <= outer[cursor][1]):
            return False
    return True


def ip_resources_of(cert: Certificate, *, lenient: bool = False) -> IPResources | None:
    """The certificate's IPAddrBlocks, or None when it has no such extension."""
    ext = cert.extension(ID_PE_IP_ADDR_BLOCKS)
    return None if ext is None else parse_ip_resources(ext.value, lenient=lenient)


def as_resources_of(cert: Certificate, *, lenient: bool = False) -> ASResources | None:
    """The certificate's ASIdentifiers, or None when it has no such extension."""
    ext = cert.extension(ID_PE_AUTONOMOUS_SYS_IDS)
    return None if ext is None else parse_as_resources(ext.value, lenient=lenient)


def _whole(value: bytes) -> Node:
    node, end = decode(value, der=True)
    if end != len(value):
        raise ResourceError(f"{len(value) - end} octet(s) follow the extension value", offset=end)
    return node


def parse_ip_resources(value: bytes, *, lenient: bool = False) -> IPResources:
    """Decode ``IPAddrBlocks`` (RFC 3779 section 2.2.3) from an extension's ``extnValue`` content.

    ``lenient=True`` reads a certificate whose resource set breaks a *canonical-form* rule and
    reports each break in ``IPResources.defects`` (rule names: ``family-order``,
    ``family-duplicate``, ``ranges-unsorted-or-overlap``, ``ranges-contiguous``,
    ``range-fits-prefix``, ``range-min-trailing-zero``, ``range-max-trailing-one``). The ranges
    returned are then the *set* the extension states, sorted and coalesced, which is what an
    inventory wants and what a path check must not trust without looking at ``defects``. Families
    keep their encoded order. Structure (tags, element counts, bit counts, an unknown AFI, a range
    whose min exceeds its max) and DER spelling are still refused: those are not a different
    spelling of a set, they are not a set.

    Raises:
        ResourceError: the structure or a canonical-form rule above is violated.
        DerViolation, DecodeError: from the codec; the input must be DER.
    """
    top = _whole(value)
    if top.tag != _SEQUENCE:
        raise ResourceError("IPAddrBlocks is not a SEQUENCE")
    sink = _Sink(lenient)
    families: list[IPAddressFamily] = []
    previous: bytes | None = None
    for item in top.children:
        if item.tag != _SEQUENCE or len(item.children) != 2:
            raise ResourceError("IPAddressFamily is not a SEQUENCE of two elements")
        key_node, choice = item.children
        if key_node.tag != _OCTET_STRING or key_node.payload is None:
            raise ResourceError("addressFamily is not an OCTET STRING")
        key = key_node.payload
        if len(key) not in (2, 3):
            raise ResourceError(f"addressFamily is {len(key)} octets, RFC 3779 allows 2 or 3")
        # Octet order with a shorter string first is exactly "an addressFamily without a SAFI
        # MUST precede one that contains an SAFI" (2.2.3.3), and bytes compare that way.
        if previous is not None and key <= previous:
            if key != previous:
                sink.fault(
                    "family-order",
                    "IPAddressFamily entries are not strictly ascending by addressFamily",
                )
            else:
                sink.fault("family-duplicate", "two IPAddressFamily entries share one AFI/SAFI")
        previous = key
        afi = int.from_bytes(key[:2], "big")
        if afi not in _WIDTH:
            raise ResourceError(f"AFI {afi} is not one this layer can size (only 1 and 2)")
        safi = key[2] if len(key) == 3 else None
        if choice.tag == _NULL:
            if choice.payload != b"":
                raise ResourceError("inherit NULL carries content")
            families.append(IPAddressFamily(afi, safi, True, ()))
            continue
        if choice.tag != _SEQUENCE:
            raise ResourceError("ipAddressChoice is neither NULL nor a SEQUENCE")
        ranges = _ip_ranges(choice.children, _WIDTH[afi], sink)
        families.append(IPAddressFamily(afi, safi, False, ranges))
    return IPResources(tuple(families), tuple(sink.defects))


def _bits(node: Node, width: int) -> tuple[int, int]:
    """(value left-aligned in ``width`` bits with the unused tail zero, bit count)."""
    if node.tag != _BIT_STRING or node.payload is None:
        raise ResourceError("IPAddress is not a BIT STRING")
    unused, data = check_bit_string(node.payload)
    count = len(data) * 8 - unused
    if count > width:
        raise ResourceError(f"IPAddress has {count} bits, the family allows {width}")
    return int.from_bytes(data, "big") << (width - len(data) * 8) if data else 0, count


def _ip_ranges(items: tuple[Node, ...], width: int, sink: _Sink) -> tuple[Range, ...]:
    out: list[Range] = []
    for item in items:
        if item.tag == _BIT_STRING:
            low, count = _bits(item, width)
            high = low | ((1 << (width - count)) - 1)
        elif item.tag == _SEQUENCE:
            if len(item.children) != 2:
                raise ResourceError("IPAddressRange is not a SEQUENCE of min and max")
            low, low_count = _bits(item.children[0], width)
            high_value, high_count = _bits(item.children[1], width)
            if low_count and (low >> (width - low_count)) & 1 == 0:
                sink.fault(
                    "range-min-trailing-zero",
                    "range min ends in a zero bit that RFC 3779 2.2.3.9 strips",
                )
            if high_count and (high_value >> (width - high_count)) & 1:
                sink.fault(
                    "range-max-trailing-one",
                    "range max ends in a one bit that RFC 3779 2.2.3.9 strips",
                )
            high = high_value | ((1 << (width - high_count)) - 1)
            if low > high:
                raise ResourceError("range min is above its max")
            span = high - low + 1
            if span & (span - 1) == 0 and low % span == 0:
                sink.fault(
                    "range-fits-prefix",
                    "a range that fits one prefix is encoded as a range (RFC 3779 2.2.3.7)",
                )
        else:
            raise ResourceError("IPAddressOrRange is neither a BIT STRING nor a SEQUENCE")
        _append(out, low, high, "address", sink)
    return _merge(out) if sink.lenient else tuple(out)


def _append(out: list[Range], low: int, high: int, what: str, sink: _Sink) -> None:
    """Enforce sorted, non-overlapping, non-contiguous (RFC 3779 2.2.3.6 and 3.2.3.4).

    Compared with the previous item only, as the RFC states the order; a lenient caller merges
    the whole list afterwards, so a fault that is not adjacent still yields the right set.
    """
    if out:
        previous_high = out[-1][1]
        if low <= previous_high:
            sink.fault("ranges-unsorted-or-overlap", f"{what} items are unsorted or overlap")
        elif low == previous_high + 1:
            sink.fault("ranges-contiguous", f"contiguous {what} items must be combined into one")
    out.append((low, high))


def parse_as_resources(value: bytes, *, lenient: bool = False) -> ASResources:
    """Decode ``ASIdentifiers`` (RFC 3779 section 3.2.3) from an extension's ``extnValue`` content.

    ``lenient=True`` behaves as for `parse_ip_resources`: ``ranges-unsorted-or-overlap``,
    ``ranges-contiguous`` and ``asn-members-order`` (rdi before asnum) are reported in
    ``ASResources.defects`` and the ranges are returned sorted and coalesced. A *repeated* member
    stays an error, since there is no saying which of two statements is the certificate's.

    AS numbers are bounded to 0..4294967295, the range an RPKI AS number can take; the RFC types
    them as unbounded INTEGERs and a negative one is refused.

    Raises:
        ResourceError: the structure or a canonical-form rule above is violated.
        DerViolation, DecodeError: from the codec; the input must be DER.
    """
    top = _whole(value)
    if top.tag != _SEQUENCE:
        raise ResourceError("ASIdentifiers is not a SEQUENCE")
    if not top.children:
        raise ResourceError("ASIdentifiers carries neither asnum nor rdi")
    sink = _Sink(lenient)
    slots: dict[int, ASResourceSet] = {}
    last_slot = -1
    for item in top.children:
        if item.tag not in (_ASNUM, _RDI):
            raise ResourceError("ASIdentifiers member is not [0] asnum or [1] rdi")
        slot = item.tag.number
        if slot in slots:
            raise ResourceError("ASIdentifiers members are repeated")
        if slot <= last_slot:
            sink.fault("asn-members-order", "ASIdentifiers members are out of order")
        last_slot = slot
        if len(item.children) != 1:
            raise ResourceError("an EXPLICIT tag wraps exactly one ASIdentifierChoice")
        slots[slot] = _as_choice(item.children[0], sink)
    return ASResources(slots.get(0), slots.get(1), tuple(sink.defects))


def _as_choice(node: Node, sink: _Sink) -> ASResourceSet:
    if node.tag == _NULL:
        if node.payload != b"":
            raise ResourceError("inherit NULL carries content")
        return ASResourceSet(True, ())
    if node.tag != _SEQUENCE:
        raise ResourceError("ASIdentifierChoice is neither NULL nor a SEQUENCE")
    out: list[Range] = []
    for item in node.children:
        if item.tag == _INTEGER:
            low = high = _asid(item)
        elif item.tag == _SEQUENCE:
            if len(item.children) != 2:
                raise ResourceError("ASRange is not a SEQUENCE of min and max")
            low, high = _asid(item.children[0]), _asid(item.children[1])
            if low > high:
                raise ResourceError("ASRange min is above its max")
        else:
            raise ResourceError("ASIdOrRange is neither an INTEGER nor a SEQUENCE")
        _append(out, low, high, "AS number", sink)
    return ASResourceSet(False, _merge(out) if sink.lenient else tuple(out))


def _asid(node: Node) -> int:
    if node.tag != _INTEGER or node.payload is None:
        raise ResourceError("ASId is not an INTEGER")
    number = check_integer(node.payload)
    if not 0 <= number <= MAX_AS_NUMBER:
        raise ResourceError(f"AS number {number} is outside 0..{MAX_AS_NUMBER}")
    return number
