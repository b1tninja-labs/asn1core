"""Row ``dk.corpus``, framing half: real certificates, one framing rule broken, at a real object boundary.

The canonicality half (`tests/test_negative_canonical.py`) breaks DER rules inside well-framed BER. This
half breaks *framing* itself, so every mutant is not BER at all and must be refused by both paths:

(a) asn1core raises the named error class, with an offset inside the buffer and, where a single octet is
    at fault, at that octet - and never ``IndexError``, ``struct.error``, ``MemoryError`` or
    ``RecursionError``. ``TruncatedError`` means the buffer ended; ``DecodeError`` that the octets are
    not X.690; ``DepthExceeded`` / ``NodeLimitExceeded`` that a resource limit fired.
(b) ``cryptography`` (a second implementation, Rust ``asn1``) refuses the same document with ``ValueError``.

The mutants are spliced from the four vendored certificate fixtures at object boundaries found by
`_spans`, a scanner in this file that does not use asn1core. Expectations come from Rec. ITU-T X.690
(02/2021), read through the primarysource ``itu_*`` tools on 2026-11-14, never from asn1core's output
(AGENTS.md invariant 7):

* §8.1.3.3 definite length "shall represent the number of octets in the contents octets", so a child
  that claims more octets than its parent holds is not an encoding of anything.
* §8.1.3.5 c) the long-form initial octet "111111112 shall not be used" (reserved length 0xFF).
* §8.1.3.2 a) a sender "shall use the definite form if the encoding is primitive", so ``02 80 ...`` is
  not BER; §8.1.5 the end-of-contents octets "shall be present" when the length is indefinite.
* §8.1.2.4.2 c) "bits 7 to 1 of the first subsequent octet shall not all be zero", and §8.1.2.4 reserves
  the high-tag-number form for numbers of 31 or more (so ``1F 02`` for INTEGER is refused).

Findings from running them are recorded in ROADMAP.md row ``dk.corpus``. The certdata corpus is not used.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

import mutate as m
import pytest
from cryptography import x509

from asn1core import (
    MAX_DEPTH,
    DecodeError,
    DepthExceeded,
    DerViolation,
    Limits,
    NodeLimitExceeded,
    TruncatedError,
    decode,
    parse_certificate,
)

FIXTURES = Path(__file__).parent / "fixtures"
CERTIFICATES = ("root-rsa.der", "root-ecdsa.der", "multivalue-rdn.der", "ecdsa-padded-r.der")

# What must never escape a decoder reachable from the network.
LEAKS = (IndexError, struct.error, RecursionError, MemoryError)


@dataclass(frozen=True)
class Span:
    """Where one object of a definite-length document sits: identifier at ``start``, length octets at
    ``length_at``, contents from ``body`` up to ``end``."""

    start: int
    length_at: int
    body: int
    end: int
    depth: int


def _spans(buffer: bytes, offset: int = 0, depth: int = 0, stop: int | None = None) -> list[Span]:
    """Every object of ``buffer`` in document order, children after their parent."""
    found: list[Span] = []
    stop = len(buffer) if stop is None else stop
    while offset < stop:
        start = offset
        offset += 1
        if buffer[start] & 0x1F == 0x1F:
            while buffer[offset] & 0x80:
                offset += 1
            offset += 1
        length_at = offset
        first = buffer[offset]
        if first < 0x80:
            length, body = first, offset + 1
        else:
            count = first & 0x7F
            length = int.from_bytes(buffer[offset + 1 : offset + 1 + count], "big")
            body = offset + 1 + count
        found.append(Span(start, length_at, body, body + length, depth))
        if buffer[start] & 0x20:
            found.extend(_spans(buffer, body, depth + 1, body + length))
        offset = body + length
    return found


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _top(buffer: bytes) -> dict[str, Span]:
    """The outer SEQUENCE, its three children, and two fields of the TBSCertificate."""
    spans = _spans(buffer)
    children = [s for s in spans if s.depth == 1]
    fields = [s for s in spans if s.depth == 2 and s.start < children[1].start]
    base = 1 if buffer[fields[0].start] == 0xA0 else 0  # the [0] version slot
    return {
        "outer": spans[0],
        "tbs": children[0],
        "algorithm": children[1],
        "signature": children[2],
        "serial": fields[base],
        "subject": fields[base + 4],
    }


def _cuts(buffer: bytes) -> list[tuple[str, int]]:
    """Every boundary of the top four levels: before the tag, before the length, before the contents, and
    before the last octet of each object."""
    points: set[tuple[str, int]] = set()
    for s in _spans(buffer):
        if s.depth <= 3:
            points |= {("start", s.start), ("length", s.length_at)}
            points |= {("body", s.body), ("last", s.end - 1)}
    return sorted(p for p in points if 0 < p[1] < len(buffer))


def _put_length(buffer: bytes, span: Span, new_length: int) -> bytes:
    """Re-state ``span``'s length in the same number of octets, leaving every parent stale on purpose."""
    width = span.body - span.length_at
    if width == 1:
        assert new_length < 0x80
        octets = bytes([new_length])
    else:
        octets = bytes([0x80 | (width - 1)]) + new_length.to_bytes(width - 1, "big")
    return buffer[: span.length_at] + octets + buffer[span.body :]


def _cryptography_refuses(document: bytes) -> bool:
    try:
        x509.load_der_x509_certificate(document)
    except ValueError:
        return True
    return False


def _error_of(document: bytes, **kwargs: object) -> DecodeError:
    """The DecodeError ``decode`` raises. A clean return, or a leaked low-level exception, fails the test."""
    try:
        decode(document, **kwargs)  # type: ignore[arg-type]
    except DecodeError as error:
        return error
    except LEAKS as leak:  # pragma: no cover - the defect these tests exist to catch
        pytest.fail(f"{type(leak).__name__} escaped the decoder: {leak}")
    pytest.fail("the decoder accepted a document that X.690 does not allow")


def _inside(error: DecodeError, document: bytes) -> None:
    assert error.offset is not None
    assert 0 <= error.offset <= len(document)


# --- truncation ----------------------------------------------------------------------------------------

TRUNCATIONS = [
    pytest.param(name, point, id=f"{name}:{label}@{point}")
    for name in CERTIFICATES
    for label, point in _cuts(_fixture(name))
]


@pytest.mark.parametrize(("name", "point"), TRUNCATIONS)
def test_truncation_at_a_real_object_boundary_is_truncated_error(name: str, point: int) -> None:
    """X.690 8.1.3.3: the outer length promises more octets than the buffer holds, whatever boundary is cut."""
    original = _fixture(name)
    mutant = original[:point]
    error = _error_of(mutant)
    assert isinstance(error, TruncatedError), (type(error), error)
    _inside(error, mutant)
    assert _cryptography_refuses(mutant)
    # the mutation is the only difference: the original frames to its last octet
    assert decode(original)[1] == len(original)


@pytest.mark.parametrize("name", CERTIFICATES)
def test_a_cut_with_the_outer_length_restated_leaves_the_last_child_overrunning(name: str) -> None:
    """The truncation a careful attacker sends: the outer length is fixed up, the last child is not."""
    original = _fixture(name)
    outer = _top(original)["outer"]
    mutant = _put_length(original[:-1], outer, outer.end - outer.body - 1)
    assert len(mutant) == len(original) - 1
    error = _error_of(mutant)
    _inside(error, mutant)
    assert _cryptography_refuses(mutant)
    with pytest.raises(DecodeError):
        parse_certificate(mutant)


# --- a length that overruns its parent ------------------------------------------------------------------


# Not "serial": a primitive that swallows one octet of its sibling leaves a tail that can tile by luck, and
# BER framing alone cannot tell (the probe showed 3 of 4 fixtures parse). Each target below must overrun.
@pytest.mark.parametrize("target", ["subject", "algorithm", "signature", "tbs"])
@pytest.mark.parametrize("name", CERTIFICATES)
def test_a_child_that_claims_one_octet_more_than_its_parent_holds_is_refused(
    name: str, target: str
) -> None:
    """X.690 8.1.3.3: contents octets are counted, so the children must tile their parent exactly."""
    original = _fixture(name)
    span = _top(original)[target]
    mutant = _put_length(original, span, span.end - span.body + 1)
    _inside(_error_of(mutant), mutant)
    assert _cryptography_refuses(mutant)


@pytest.mark.parametrize("target", ["serial", "signature"])
@pytest.mark.parametrize("name", CERTIFICATES)
def test_a_child_that_claims_four_gigabytes_is_refused_without_allocating(
    name: str, target: str
) -> None:
    """AGENTS.md invariant 4: a length read from the wire is compared to the bytes present, never allocated."""
    original = _fixture(name)
    span = _top(original)[target]
    mutant = original[: span.length_at] + b"\x84\xff\xff\xff\xff" + original[span.body :]
    _inside(_error_of(mutant), mutant)
    assert _cryptography_refuses(mutant)


# --- reserved length 0xFF -------------------------------------------------------------------------------


@pytest.mark.parametrize("target", ["outer", "serial", "subject", "signature"])
@pytest.mark.parametrize("name", CERTIFICATES)
def test_length_octet_ff_is_reserved_and_names_its_own_offset(name: str, target: str) -> None:
    """X.690 8.1.3.5 c): ``11111111`` shall not be used. The octets are not BER, so a DecodeError that is not
    a TruncatedError, naming the offending octet."""
    original = _fixture(name)
    span = _top(original)[target]
    mutant = original[: span.length_at] + b"\xff" + original[span.length_at + 1 :]
    error = _error_of(mutant)
    assert not isinstance(error, TruncatedError)
    assert error.offset == span.length_at
    assert _cryptography_refuses(mutant)


# --- indefinite length without a terminator ------------------------------------------------------------


def _indefinite_open(buffer: bytes, span: Span, *, terminate: bytes) -> bytes:
    """Re-state ``span`` as ``80``, keep its contents, and close it with ``terminate`` (not ``00 00``)."""
    head = buffer[: span.length_at] + b"\x80"
    return head + buffer[span.body : span.end] + terminate + buffer[span.end :]


@pytest.mark.parametrize("terminate", [b"", b"\x00"], ids=("no-terminator", "one-zero-octet"))
@pytest.mark.parametrize("target", ["outer", "tbs", "subject"])
@pytest.mark.parametrize("name", CERTIFICATES)
def test_indefinite_length_without_the_two_zero_octets_is_refused(
    name: str, target: str, terminate: bytes
) -> None:
    """X.690 8.1.5: the end-of-contents octets are two zero octets and must be present. For ``outer`` the buffer
    ends first: TruncatedError. Inside, the siblings that follow are read as more children until the parent
    runs out, so any DecodeError."""
    original = _fixture(name)
    mutant = _indefinite_open(original, _top(original)[target], terminate=terminate)
    error = _error_of(mutant)
    _inside(error, mutant)
    if target == "outer":
        assert isinstance(error, TruncatedError), (type(error), error)
    assert _cryptography_refuses(mutant)


@pytest.mark.parametrize("name", CERTIFICATES)
def test_primitive_indefinite_length_is_refused_even_when_terminated(name: str) -> None:
    """X.690 8.1.3.2 a): a sender shall use the definite form if the encoding is primitive. ``02 80 ... 00 00``
    is not BER, and the terminator being present does not rescue it."""
    original = _fixture(name)
    span = _top(original)["serial"]
    mutant = _indefinite_open(original, span, terminate=b"\x00\x00")
    error = _error_of(mutant)
    assert not isinstance(error, TruncatedError)
    assert error.offset is not None
    assert span.start <= error.offset <= span.body
    assert _cryptography_refuses(mutant)


# --- non-minimal tag number ----------------------------------------------------------------------------

NON_MINIMAL_TAGS = (
    ("high-form-for-2", b"\x1f\x02"),
    ("leading-zero-group", b"\x1f\x80\x02"),
    ("two-leading-zero-groups", b"\x1f\x80\x80\x02"),
)


def _with_serial_tag(name: str, tag: bytes) -> tuple[bytes, int]:
    """The certificate with the serial's identifier replaced (lengths re-derived), and where it now sits."""
    tree = m.parse(_fixture(name))
    serial = m.serial(tree)
    assert serial.tag == b"\x02"  # vacuity
    serial.tag = tag
    mutant = m.encode(tree)
    start = next(s.start for s in _spans(mutant) if mutant[s.start : s.start + len(tag)] == tag)
    return mutant, start


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (reported, not fixed here): decode(der=False) accepts all three spellings and reads INTEGER, "
        "though X.690 8.1.2.2 (single octet for 0..30) and 8.1.2.4.2 c) (no leading zero group) are shall-rules "
        "of BER itself, cryptography refuses them, and decode()'s own docstring lists a non-minimal tag number "
        "under DecodeError. Only der=True refuses, with DerViolation."
    ),
)
@pytest.mark.parametrize(("label", "tag"), NON_MINIMAL_TAGS, ids=[t[0] for t in NON_MINIMAL_TAGS])
@pytest.mark.parametrize("name", CERTIFICATES)
def test_a_non_minimal_tag_number_is_refused_at_the_identifier(
    name: str, label: str, tag: bytes
) -> None:
    """X.690 8.1.2.2: a number from 0 to 30 "shall comprise a single octet"; 8.1.2.4.2 c): bits 7 to 1 of
    the first subsequent octet "shall not all be zero". Lengths are re-derived, so the tag is the only fault."""
    mutant, start = _with_serial_tag(name, tag)
    error = _error_of(mutant)
    assert not isinstance(error, TruncatedError)
    assert error.offset is not None
    assert start <= error.offset <= start + len(tag)
    assert _cryptography_refuses(mutant)


@pytest.mark.parametrize(("label", "tag"), NON_MINIMAL_TAGS, ids=[t[0] for t in NON_MINIMAL_TAGS])
@pytest.mark.parametrize("name", CERTIFICATES)
def test_a_non_minimal_tag_number_is_a_der_violation_at_the_identifier(
    name: str, label: str, tag: bytes
) -> None:
    """What does hold today: the DER path refuses the same mutants, by name, at the identifier. (The rule
    is the one the sibling file's canonicality half would call tag-number-not-minimal.)"""
    mutant, start = _with_serial_tag(name, tag)
    with pytest.raises(DerViolation) as raised:
        decode(mutant, der=True)
    assert raised.value.offset == start
    assert _cryptography_refuses(mutant)


@pytest.mark.parametrize("document", [b"\x1f", b"\x1f\x81", b"\x1f\xff\xff"])
def test_a_high_tag_number_that_never_ends_is_truncated(document: bytes) -> None:
    """X.690 8.1.2.4.2 a): bit 8 stays one until the last identifier octet; the buffer ends first."""
    error = _error_of(document)
    assert isinstance(error, TruncatedError)
    _inside(error, document)


# --- trailing octets -----------------------------------------------------------------------------------

TRAILERS = (
    ("zero-octet", b"\x00"),
    ("end-of-contents", b"\x00\x00"),
    ("empty-sequence", b"\x30\x00"),
    ("second-certificate-prefix", b"\x30\x82"),
    ("text", b"\r\n"),
)


@pytest.mark.parametrize(("label", "trailer"), TRAILERS, ids=[t[0] for t in TRAILERS])
@pytest.mark.parametrize("name", CERTIFICATES)
def test_octets_after_the_certificate_are_not_part_of_it(
    name: str, label: str, trailer: bytes
) -> None:
    """A certificate is one object (RFC 5280 4.1). ``decode`` reports where it ends and leaves the rest to the
    caller; the certificate entry point and ``cryptography`` refuse a document with a tail."""
    original = _fixture(name)
    mutant = original + trailer
    node, end = decode(mutant)
    assert end == len(original)
    assert node.raw == original
    with pytest.raises(DecodeError):
        parse_certificate(mutant)
    assert _cryptography_refuses(mutant)


# --- depth and node limits ----------------------------------------------------------------------------


def _nested(depth: int) -> bytes:
    """``depth`` SEQUENCEs inside one another, lengths derived innermost first."""
    body = b""
    for _ in range(depth):
        body = b"\x30" + m.minimal_length(len(body)) + body
    return body


def _in_place_of_the_serial(name: str, payload: bytes) -> bytes:
    """``payload`` where the serial number was, every enclosing length re-derived."""
    tree = m.parse(_fixture(name))
    serial = m.serial(tree)
    serial.tag = b"\x30"
    serial.content = payload
    return m.encode(tree)


@pytest.mark.parametrize("name", CERTIFICATES)
@pytest.mark.parametrize("depth", [MAX_DEPTH, MAX_DEPTH + 1, 300, 5000])
def test_nesting_past_the_depth_limit_is_depth_exceeded_not_recursion_error(
    name: str, depth: int
) -> None:
    """A parser reachable from the network turns a small packet into a named error, never a crash.

    The nesting sits inside a real certificate. The root, the TBSCertificate and the serial's own SEQUENCE
    already take three levels, so a payload of ``MAX_DEPTH`` SEQUENCEs crosses the limit of ``MAX_DEPTH``.
    """
    mutant = _in_place_of_the_serial(name, _nested(depth))
    error = _error_of(mutant)
    assert isinstance(error, DepthExceeded), (type(error), error)
    _inside(error, mutant)
    assert _cryptography_refuses(mutant)


@pytest.mark.parametrize("name", CERTIFICATES)
def test_nesting_within_the_limit_still_parses(name: str) -> None:
    """The control for the case above: a shallow payload in the same place frames to the last octet."""
    mutant = _in_place_of_the_serial(name, _nested(10))
    node, end = decode(mutant)
    assert end == len(mutant) == len(node.raw)


def test_a_raised_depth_limit_is_clamped_by_the_ceiling() -> None:
    """``max_depth`` above the ceiling does not let a hostile document through to the interpreter's stack."""
    assert isinstance(_error_of(_nested(5000), max_depth=10**9), DepthExceeded)


@pytest.mark.parametrize("name", CERTIFICATES)
def test_more_objects_than_the_node_limit_is_node_limit_exceeded(name: str) -> None:
    """A limit above the certificate's object count admits it; one below refuses it, inside the buffer."""
    original = _fixture(name)
    count = len(_spans(original))
    assert decode(original, limits=Limits(max_nodes=count + 10_000))[1] == len(original)
    error = _error_of(original, limits=Limits(max_nodes=count // 2))
    assert isinstance(error, NodeLimitExceeded)
    _inside(error, original)


def test_a_flat_sequence_of_hundreds_of_thousands_of_empty_objects_hits_the_node_limit() -> None:
    """1.2 megabytes that would build a tree of 600 000 nodes: the default cap refuses it."""
    payload = b"\x05\x00" * 600_000
    document = b"\x30\x83" + len(payload).to_bytes(3, "big") + payload
    assert isinstance(_error_of(document), NodeLimitExceeded)
