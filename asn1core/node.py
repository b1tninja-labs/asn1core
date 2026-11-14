"""The node: tag, content, and **the octets it came from**.

This module owns the one property that makes the package worth having. ``Node.raw`` holds the
exact TLV bytes that were parsed, so a signature can be verified over the bytes it was made
over, which is what RFC 5280 section 4.1.1.3 requires of a TBSCertificate and what snmpy's
codec cannot do: decoding ``02 81 01 00`` and re-encoding gives ``02 01 00``, four octets
become three, and the original is gone.

The rest is discipline about framing:

* a declared length is checked against the bytes present before anything is sliced, because
  Python slicing truncates silently and a decoder that relies on it returns a short value
  *and* an offset past the end of the buffer - the reference implementation does exactly this,
  answering ``6`` for a 4-byte input;
* length 0 parses as empty, never as absent, which are different answers;
* a constructed object's children must tile its content exactly, so an inner length that
  overruns its parent is an error rather than a coincidence;
* identical children stay distinct objects, because aliasing here produces wrong certificates.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .errors import (
    DecodeError,
    DepthExceeded,
    DerViolation,
    NodeLimitExceeded,
    RestrictionViolation,
    TruncatedError,
)
from .length import INDEFINITE, check_length_canonical, decode_length, encode_length
from .oid import check_oid
from .tag import Tag, decode_tag, encode_tag
from .time import check_der_generalized_time, check_utc_time

__all__ = [
    "DEPTH_CEILING",
    "MAX_DEPTH",
    "MAX_NODES",
    "BerRestrictions",
    "Defect",
    "Limits",
    "Node",
    "content_offset",
    "decode",
    "encode_der",
    "iter_defects",
    "offset_of",
]

# Nesting limit. 10,000 levels is the corpus case, and CPython's own recursion limit is the
# wrong place to discover it, so the decoder counts depth and raises DepthExceeded.
MAX_DEPTH = 64

# The decoder recurses, two Python frames per level, so a caller-supplied ``max_depth`` is clamped to
# this ceiling: asking for 100,000 levels used to end in RecursionError, which is not this package's
# error. A request above the ceiling is not honoured, and the document is refused at the ceiling.
DEPTH_CEILING = 256

# Node-count cap. A node costs about 7 microseconds, so a 3 MB SEQUENCE of a million INTEGERs is 7 s of
# CPU for the caller who asked for a certificate. The corpora at hand (PKITS, the Windows store, 75
# real certificates) top out at 131 nodes, so "20 times the largest" would be 2,620 and would refuse
# any CRL of a few hundred entries; the default is instead sized to the largest CRL a caller can
# reasonably hold in memory (about 70,000 revoked entries at 7 nodes each) and costs about 3.5 s to hit.
# A caller with a bigger CRL passes ``Limits(max_nodes=...)``.
MAX_NODES = 500_000


@dataclass(frozen=True, slots=True)
class Limits:
    """Resource limits for one ``decode`` call: nesting depth and total node count."""

    max_depth: int = MAX_DEPTH
    max_nodes: int = MAX_NODES


@dataclass(frozen=True, slots=True)
class BerRestrictions:
    """Restrictions a protocol places on BER that are neither BER's nor DER's.

    ``definite_only`` refuses the indefinite length form; ``primitive_strings`` refuses the constructed
    form of the universal string types (the set X.690 10.2 names for DER); ``primitive_simple_types``
    refuses the constructed form of INTEGER and OBJECT IDENTIFIER. RFC 3417 section 8 (1)-(2) requires
    the definite form and the primitive form of INTEGER, OCTET STRING and OBJECT IDENTIFIER in every SNMP
    message, so SNMP sets all three. RFC 4511 section 5.1 (LDAP) bars the indefinite form and a
    constructed OCTET STRING only. A long-form length with more octets than needed stays legal (the
    RFC 3417 section 8.1 example uses one).

    Only universal tags can be checked without a schema. An implicitly tagged OCTET STRING, such as
    SNMP's ``[APPLICATION 0] IMPLICIT OCTET STRING``, sent constructed is the caller's to refuse.
    A violation raises `RestrictionViolation`, whose ``rule`` uses the `DerViolation` vocabulary.
    """

    definite_only: bool = False
    primitive_strings: bool = False
    primitive_simple_types: bool = False


_NO_RESTRICTIONS = BerRestrictions()


class _Budget:
    """Nodes still allowed in one ``decode`` call; one instance is shared down the recursion."""

    __slots__ = ("left", "total")

    def __init__(self, total: int) -> None:
        self.total = total
        self.left = total


# X.690 10.2 names bitstring, octetstring and the restricted character string types: UTF8String (12),
# NumericString, PrintableString, TeletexString, VideotexString, IA5String (18-22), GraphicString,
# VisibleString, GeneralString, UniversalString (25-28) and BMPString (30). Tag 29 is the unrestricted
# CHARACTER STRING, a SEQUENCE-like type with no string form. ObjectDescriptor (7) is left out: it is a
# tagged GraphicString whose own clause does not say, so refusing it would be a guess.
_STRING_TAGS = frozenset({3, 4, 12, 18, 19, 20, 21, 22, 25, 26, 27, 28, 30})
# Universal string types whose values are checked against an X.680 alphabet (PrintableString and
# the alphabets of `der.RESTRICTED_ALPHABETS`).
_ALPHABET_TAGS = frozenset({18, 19, 22, 26})
# The simple types RFC 3417 section 8 (2) names besides OCTET STRING: INTEGER and OBJECT IDENTIFIER.
_SIMPLE_TAGS = frozenset({2, 6})


@dataclass(frozen=True, slots=True)
class Defect:
    """A value-level fault that was reported rather than refused.

    Only produced when the caller asked for ``lenient_values=True``. ``rule`` is the same name the
    strict path puts in ``DerViolation.rule``, so one vocabulary serves both modes.
    """

    rule: str
    message: str
    offset: int | None


@dataclass(slots=True)
class Node:
    """One TLV object.

    ``raw`` is the original bytes of this object including its own tag and length octets.
    ``payload`` and ``children`` are mutually exclusive: primitive nodes carry content bytes,
    constructed nodes carry child nodes. Neither is derived from re-encoding anything.
    """

    tag: Tag
    raw: bytes
    payload: bytes | None = None
    children: tuple[Node, ...] = ()
    defects: tuple[Defect, ...] = ()

    @property
    def constructed(self) -> bool:
        return self.tag.constructed

    def content(self) -> bytes:
        """The content octets as they appeared in the input, never a re-encoding."""
        if self.payload is not None:
            return self.payload
        return b"".join(child.raw for child in self.children)


def decode(
    buffer: bytes,
    offset: int = 0,
    *,
    der: bool = False,
    max_depth: int | None = None,
    lenient_values: bool = False,
    limits: Limits | None = None,
    restrictions: BerRestrictions = _NO_RESTRICTIONS,
) -> tuple[Node, int]:
    """Parse one object, returning it and the offset just past its last octet.

    With ``der=True`` every BER toleration becomes a ``DerViolation``. With ``der=False`` the
    encoding is accepted but still fully framed: tolerance is about canonicality, never about
    whether the bytes make sense, and a truncated buffer raises TruncatedError either way.

    ``lenient_values=True`` changes one thing: a *value* that is no member of its type (today only a
    PrintableString outside X.680 Table 10, rule ``printable-charset``) is kept, with the octets
    untouched, and recorded in ``Node.defects`` instead of raising. Every spelling rule of DER is
    still enforced under ``der=True``. See ``iter_defects`` for collecting them.

    Raises:
        TruncatedError: the buffer ends inside the object, at any depth.
        DecodeError: the encoding violates X.690 (reserved length form, non-minimal tag
            number, indefinite length with no terminator).
        DerViolation: legal BER on the DER path.
        DepthExceeded: nesting passed ``max_depth`` (clamped to ``DEPTH_CEILING``), for any value
            of ``max_depth``; ``RecursionError`` never escapes.
        NodeLimitExceeded: the document holds more than ``limits.max_nodes`` objects.

    ``max_depth``, when given, overrides ``limits.max_depth``.

    ``restrictions`` narrows BER the way a protocol does (`BerRestrictions`); a violation raises
    `RestrictionViolation`. Under ``der=True`` both restrictions already hold.
    """
    if offset >= len(buffer):
        raise TruncatedError("buffer is empty at the requested offset", offset=offset)
    chosen = limits if limits is not None else Limits()
    depth_limit = min(max_depth if max_depth is not None else chosen.max_depth, DEPTH_CEILING)
    try:
        return _parse(
            buffer,
            offset,
            der=der,
            depth=1,
            max_depth=depth_limit,
            budget=_Budget(chosen.max_nodes),
            limit=None,
            lenient=lenient_values,
            restrictions=restrictions,
        )
    except RecursionError:
        # The ceiling keeps this unreachable on a normal stack; a caller already deep in its own
        # recursion can still get here, and the answer is the same as for too much nesting.
        raise DepthExceeded(
            "nesting exhausted the interpreter's stack before the depth limit", offset=offset
        ) from None


def _parse(
    buffer: bytes,
    offset: int,
    *,
    der: bool,
    depth: int,
    max_depth: int,
    budget: _Budget,
    limit: int | None,
    lenient: bool = False,
    restrictions: BerRestrictions = _NO_RESTRICTIONS,
) -> tuple[Node, int]:
    """Parse one object, bounded by ``limit`` when it is a child.

    ``limit`` is what keeps a nested object from reading past its parent. Without it the
    reference behaviour is reproduced exactly: ``30 04 01 02`` reports success and hands back
    an offset of 6 for a 4-byte buffer, because slicing in Python is patient and lies about it.
    """
    if depth > max_depth:
        raise DepthExceeded(f"nesting exceeds the limit of {max_depth}", offset=offset)

    budget.left -= 1
    if budget.left < 0:
        raise NodeLimitExceeded(
            f"the document holds more than {budget.total} objects", offset=offset
        )

    tag, after_tag = decode_tag(buffer, offset, der=der)
    if tag.is_universal() and tag.number == 0:
        # X.680 Table 1 reserves UNIVERSAL 0 for the encoding rules, and X.690 8.1.5 gives it one use:
        # `00 00` closing an indefinite length. That use is consumed by `_children_indefinite` before
        # it calls here, so reaching this point with tag 0 means an end-of-contents marker where an
        # element was expected (DER, or BER outside an indefinite construction). The rule is from the
        # review that found it; X.690 itself could not be read when it was written (itulib corpus not
        # built), so the clause number is unverified.
        raise DecodeError("UNIVERSAL 0 (end-of-contents) is not an element", offset=offset)
    length, content_start = decode_length(buffer, after_tag)
    length_octets = buffer[after_tag:content_start]
    if (
        restrictions.primitive_simple_types
        and tag.constructed
        and tag.is_universal()
        and tag.number in _SIMPLE_TAGS
    ):
        raise RestrictionViolation(
            f"constructed encoding of universal simple type {tag.number} is refused by the "
            "caller's restrictions",
            rule="constructed-simple-type",
            offset=offset,
        )
    if (
        restrictions.primitive_strings
        and tag.constructed
        and tag.is_universal()
        and tag.number in _STRING_TAGS
    ):
        raise RestrictionViolation(
            f"constructed encoding of universal string type {tag.number} is refused by the "
            "caller's restrictions",
            rule="constructed-string",
            offset=offset,
        )

    if length == INDEFINITE:
        if der:
            raise DerViolation(
                "indefinite length is not permitted by DER",
                rule="indefinite-length",
                offset=after_tag,
            )
        if restrictions.definite_only:
            raise RestrictionViolation(
                "indefinite length is refused by the caller's restrictions",
                rule="indefinite-length",
                offset=after_tag,
            )
        if not tag.constructed:
            # X.690 (02/2021) 8.1.3.2 a) requires a sender to use the definite form when the
            # encoding is primitive, and 7.1 dynamic conformance gives a receiver no licence to
            # accept what no conforming sender may emit. Refusing is therefore a cited answer,
            # not a defensive guess: the earlier text here called the corpus row "unresolved",
            # which stopped being true when the clause was read on 2026-11-07 and left the
            # error message arguing with VECTORS.md.
            raise DecodeError(
                "indefinite length on a primitive encoding is never conforming (X.690 8.1.3.2 a)",
                offset=after_tag,
            )
        children, end = _children_indefinite(
            buffer,
            content_start,
            der=der,
            depth=depth,
            max_depth=max_depth,
            budget=budget,
            limit=limit,
            lenient=lenient,
            restrictions=restrictions,
        )
        return Node(tag=tag, raw=buffer[offset:end], children=children), end

    content_end = content_start + length
    if content_end > len(buffer):
        raise TruncatedError(
            f"object declares {length} content octets, {len(buffer) - content_start} present",
            offset=content_start,
        )
    if limit is not None and content_end > limit:
        raise DecodeError(
            f"object ending at {content_end} overruns its parent, which ends at {limit}",
            offset=content_start,
        )
    if der:
        check_length_canonical(length_octets, length, offset=after_tag)

    if tag.constructed:
        if der and tag.is_universal() and tag.number in _STRING_TAGS:
            # X.690 (02/2021) 10.2: for bitstring, octetstring and restricted character string
            # types the constructed form shall not be used. A definite-length constructed OCTET
            # STRING is legal BER (8.7.3) and the one place this check was missing: the same value
            # then had two encodings, and a signature over one does not cover the other.
            raise DerViolation(
                f"constructed encoding of universal string type {tag.number} (X.690 10.2)",
                rule="constructed-string",
                offset=offset,
            )
        children, cursor = _children_definite(
            buffer,
            content_start,
            content_end,
            der=der,
            depth=depth,
            max_depth=max_depth,
            budget=budget,
            lenient=lenient,
            restrictions=restrictions,
        )
        if cursor != content_end:
            # Unreachable while _parse honours limit, and a real check rather than an assert:
            # under python -O an assert here would delete the guarantee this function exists for.
            raise DecodeError("constructed children do not tile the parent exactly", offset=cursor)
        node = Node(tag=tag, raw=buffer[offset:content_end], children=children)
        if der:
            # SET OF ordering is a constructed-level rule, so it has to be reachable from
            # here. Checking only the primitive branch - as the first draft of this function
            # did - silently leaves the one DER restriction that X.509 name comparison
            # depends on unenforced.
            _der_value_check(tag, b"", node, offset=content_start, lenient=lenient)
        return node, content_end

    payload = buffer[content_start:content_end]
    node = Node(tag=tag, raw=buffer[offset:content_end], payload=payload)
    if der:
        _der_value_check(tag, payload, node, offset=content_start, lenient=lenient)
    elif lenient and tag.is_universal() and tag.number in _ALPHABET_TAGS:
        _record_charset(node, payload, offset=content_start)
    return node, content_end


def _record_charset(node: Node, payload: bytes, *, offset: int) -> None:
    """Keep the octets and note the refusal the strict path would have made."""
    from .der import check_printable_string, check_restricted_string

    try:
        if node.tag.number == 19:
            check_printable_string(payload, offset=offset)
        else:
            check_restricted_string(node.tag.number, payload, offset=offset)
    except DerViolation as violation:
        node.defects = (
            Defect(
                rule=violation.rule or "printable-charset", message=str(violation), offset=offset
            ),
        )


def content_offset(node: Node) -> int:
    """The offset of ``node``'s first content octet within ``node.raw``: its tag and length octets.

    Read from the octets themselves, so a long-form length with more octets than needed (legal BER,
    RFC 3417 section 8 (1)) and the indefinite form are counted as they were sent.
    """
    _, after_tag = decode_tag(node.raw)
    _, start = decode_length(node.raw, after_tag)
    return start


def offset_of(root: Node, path: Sequence[int]) -> int:
    """The offset within ``root.raw`` of the descendant reached by the child indices in ``path``.

    Children tile their parent's content in order, for definite and indefinite lengths alike, so the
    position is the parent's content offset plus the sizes of the earlier siblings, with nothing
    re-encoded. This is what a caller needs to splice or zero one field in place: RFC 3414 section
    6.3.2 computes the USM MAC over the whole message with msgAuthenticationParameters set to zero
    octets. A value nested inside an OCTET STRING is a separate decode; add ``content_offset`` of the
    OCTET STRING to cross into it.

    Raises:
        IndexError: an index in ``path`` names no child.
        ValueError: ``path`` continues below a primitive node.
    """
    node = root
    position = 0
    for depth, index in enumerate(path):
        if node.payload is not None:
            raise ValueError(f"path step {depth} descends into a primitive node")
        if not 0 <= index < len(node.children):
            raise IndexError(f"path step {depth}: index {index} of {len(node.children)} children")
        position += content_offset(node) + sum(len(child.raw) for child in node.children[:index])
        node = node.children[index]
    return position


def iter_defects(node: Node) -> tuple[Defect, ...]:
    """Every defect recorded anywhere in the tree under ``node``, in document order."""
    found: list[Defect] = list(node.defects)
    for child in node.children:
        found.extend(iter_defects(child))
    return tuple(found)


def encode_der(node: Node) -> bytes:
    """Re-serialise a node in canonical DER.

    For a node that was parsed from canonical input this must reproduce ``node.raw`` byte for
    byte - the ``rt-idempotent`` corpus row. Where it does not, either the encoder and the
    decoder disagree about the rules or the input was not canonical, and the third case has to
    surface as an error rather than as a quiet normalisation.
    """
    if node.payload is not None:
        content = node.payload
    else:
        content = b"".join(encode_der(child) for child in node.children)
    return encode_tag(node.tag) + encode_length(len(content)) + content


def _children_definite(
    buffer: bytes,
    start: int,
    end: int,
    *,
    der: bool,
    depth: int,
    max_depth: int,
    budget: _Budget,
    lenient: bool = False,
    restrictions: BerRestrictions = _NO_RESTRICTIONS,
) -> tuple[tuple[Node, ...], int]:
    """Parse children until the parent's content is exactly consumed.

    Each child is bounded by ``end``, so the cursor can never leave the parent and the tiling
    is exact by construction rather than by luck.
    """
    children: list[Node] = []
    cursor = start
    while cursor < end:
        child, cursor = _parse(
            buffer,
            cursor,
            der=der,
            depth=depth + 1,
            max_depth=max_depth,
            budget=budget,
            limit=end,
            lenient=lenient,
            restrictions=restrictions,
        )
        children.append(child)
    return tuple(children), cursor


def _children_indefinite(
    buffer: bytes,
    start: int,
    *,
    der: bool,
    depth: int,
    max_depth: int,
    budget: _Budget,
    limit: int | None,
    lenient: bool = False,
    restrictions: BerRestrictions = _NO_RESTRICTIONS,
) -> tuple[tuple[Node, ...], int]:
    """Parse children until an end-of-contents marker **at an object boundary**.

    This is the fix for the worst framing defect in the reference codec, which located the
    terminator with ``buffer.index(b"\\0\\0")`` and so reported the first pair of zero bytes
    anywhere ahead of the cursor - including inside an OCTET STRING, a zero-padded INTEGER or
    an address. Walking the contained objects is the only way to know that a pair of NULs is a
    terminator rather than data.
    """
    children: list[Node] = []
    cursor = start
    while True:
        if cursor + 1 >= len(buffer):
            raise TruncatedError(
                "indefinite length is never closed by an end-of-contents marker", offset=cursor
            )
        if buffer[cursor] == 0x00 and buffer[cursor + 1] == 0x00:
            return tuple(children), cursor + 2
        child, cursor = _parse(
            buffer,
            cursor,
            der=der,
            depth=depth + 1,
            max_depth=max_depth,
            budget=budget,
            limit=limit,
            lenient=lenient,
            restrictions=restrictions,
        )
        children.append(child)


def _der_value_check(
    tag: Tag, payload: bytes, node: Node, *, offset: int, lenient: bool = False
) -> None:
    """Apply the value-level DER restrictions assertable without a schema.

    Imported lazily because der.py imports this module: a top-level import here would be a
    cycle. The dependency stays one-way at call time, which keeps the parser free of policy
    and the policy free of the parser.
    """
    if not tag.is_universal():
        return
    from .der import (
        check_bit_string,
        check_boolean,
        check_integer,
        check_printable_string,
        check_restricted_string,
        check_set_of,
    )

    if tag.number == 1:
        check_boolean(payload, offset=offset)
    elif tag.number == 2:
        check_integer(payload, offset=offset)
    elif tag.number == 3:
        check_bit_string(payload, offset=offset)
    elif tag.number == 6:
        # oid-canonical-form. This check carries more weight than the others: identifiers carry
        # meaning, and a spelling a peer reads as a different OID is an identity substitution
        # rather than a formatting difference.
        check_oid(payload, offset=offset)
    elif tag.number == 23:
        # utc-time-canonical. Value-level and DER-path only: the 11-octet minute-precision form
        # is legal BER and legal ASN.1, and a tolerant decode must keep those octets rather than
        # decide what year they mean.
        check_utc_time(payload, offset=offset)
    elif tag.number == 24:
        # general-time-canonical: century present, seconds present, and a fraction only in the form
        # X.690 11.7.3-11.7.4 allows (row dk.der-time-fraction). RFC 5280's no-fraction rule belongs to
        # the certificate and CRL readers, not to DER.
        check_der_generalized_time(payload, offset=offset)
    elif tag.number == 17:
        check_set_of(node)
    elif tag.number == 19:
        # printable-charset. Tag 19 is PrintableString (X.680 Table 1 puts character string types in
        # 18-22 and 25-30; 13 is Relative-OID and 14 is the TIME type). Unlike every other check here this
        # one refuses a *value*, not a spelling, so it is deliberately absent from the tolerant path: a
        # certificate that shipped a `&` in a PrintableString must stay inspectable.
        if lenient:
            _record_charset(node, payload, offset=offset)
        else:
            check_printable_string(payload, offset=offset)
    elif tag.number in _ALPHABET_TAGS:
        # numeric-charset, ia5-charset, visible-charset (row dk.lenient-other-values): the same
        # value-not-spelling refusal as PrintableString, for the other one-octet alphabets of X.680 41.
        if lenient:
            _record_charset(node, payload, offset=offset)
        else:
            check_restricted_string(tag.number, payload, offset=offset)
