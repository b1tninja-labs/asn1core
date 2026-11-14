"""A TLV tree for splicing canonicality mutations into real DER, written without asn1core.

The negative-canonical corpus (`tests/test_negative_canonical.py`, row ``dk.corpus``) needs documents
that break exactly one DER rule and are otherwise well-framed BER. Splicing new octets into a byte
string leaves every enclosing length stale, so the document then fails for a framing reason and the
rule under test is never reached (`PLAN.md` dk.corpus records the probe that made that mistake).

This module parses a definite-length document into a tree, lets a mutation change one node, and
serialises the tree again, deriving every length from the content below it: minimal definite form
(X.690 10.1) unless the mutation asked otherwise for that node. It is deliberately independent of the
codec under test - the expectation must come from the encoding rule, not from asn1core's own reading.

``encode(tree, rederive=False)`` reproduces the stale-length splice on purpose, for the test that
shows why re-derivation is needed.
"""

from __future__ import annotations

import copy
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass
class Tlv:
    """One object: identifier octets, and either primitive content or children.

    ``inner`` holds the parsed content of a primitive OCTET STRING that encapsulates DER (an
    ``extnValue``), so a mutation can reach inside it and the wrapper's length is still re-derived.
    ``long_form`` forces the long form with that many subsequent length octets; ``indefinite`` uses
    ``80`` and an end-of-contents marker.
    """

    tag: bytes
    original_length: bytes
    content: bytes | None = None
    children: list[Tlv] | None = None
    inner: Tlv | None = None
    long_form: int | None = None
    indefinite: bool = False

    @property
    def constructed(self) -> bool:
        return bool(self.tag[0] & 0x20)

    def kids(self) -> list[Tlv]:
        if self.children is None:
            raise ValueError("primitive node has no children")
        return self.children


def _read_tag(buffer: bytes, offset: int) -> int:
    end = offset + 1
    if buffer[offset] & 0x1F == 0x1F:
        while buffer[end] & 0x80:
            end += 1
        end += 1
    return end


def _read_length(buffer: bytes, offset: int) -> tuple[int, int]:
    first = buffer[offset]
    if first < 0x80:
        return first, offset + 1
    count = first & 0x7F
    if count == 0:
        raise ValueError("the mutator reads definite-length input only")
    value = int.from_bytes(buffer[offset + 1 : offset + 1 + count], "big")
    return value, offset + 1 + count


def parse_one(buffer: bytes, offset: int = 0) -> tuple[Tlv, int]:
    after_tag = _read_tag(buffer, offset)
    length, start = _read_length(buffer, after_tag)
    end = start + length
    if end > len(buffer):
        raise ValueError("truncated input")
    node = Tlv(tag=buffer[offset:after_tag], original_length=buffer[after_tag:start])
    if node.constructed:
        children: list[Tlv] = []
        cursor = start
        while cursor < end:
            child, cursor = parse_one(buffer, cursor)
            children.append(child)
        if cursor != end:
            raise ValueError("children do not tile their parent")
        node.children = children
    else:
        node.content = buffer[start:end]
    return node, end


def parse(buffer: bytes) -> Tlv:
    node, end = parse_one(buffer)
    if end != len(buffer):
        raise ValueError("trailing octets")
    return node


def open_inner(node: Tlv) -> Tlv:
    """Parse a primitive node's content as exactly one encapsulated object, and keep it attached."""
    if node.content is None:
        raise ValueError("only a primitive node encapsulates")
    node.inner = parse(node.content)
    return node.inner


def minimal_length(length: int) -> bytes:
    """X.690 10.1: short form below 128, otherwise the fewest long-form octets."""
    if length < 0x80:
        return bytes([length])
    octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def long_form_length(length: int, count: int) -> bytes:
    """The long form with ``count`` subsequent octets - legal BER per X.690 8.1.3.5 NOTE 2."""
    return bytes([0x80 | count]) + length.to_bytes(count, "big")


def encode(node: Tlv, *, rederive: bool = True) -> bytes:
    """Serialise ``node``. With ``rederive`` every length is computed from what it now encloses."""
    if node.inner is not None:
        body = encode(node.inner, rederive=rederive)
    elif node.children is not None:
        body = b"".join(encode(child, rederive=rederive) for child in node.children)
    else:
        body = node.content or b""
    if node.indefinite:
        return node.tag + b"\x80" + body + b"\x00\x00"
    if node.long_form is not None:
        return node.tag + long_form_length(len(body), node.long_form) + body
    length = minimal_length(len(body)) if rederive else node.original_length
    return node.tag + length + body


def clone(node: Tlv) -> Tlv:
    return copy.deepcopy(node)


def walk(node: Tlv) -> Iterator[Tlv]:
    yield node
    if node.inner is not None:
        yield from walk(node.inner)
    for child in node.children or ():
        yield from walk(child)


# --- locating the fields of an X.509 certificate (RFC 5280 4.1), by tag, not by asn1core ---

VERSION_SLOT = b"\xa0"
EXTENSIONS_SLOT = b"\xa3"


def tbs(cert: Tlv) -> Tlv:
    return cert.kids()[0]


def _base(cert: Tlv) -> int:
    return 1 if tbs(cert).kids()[0].tag == VERSION_SLOT else 0


def serial(cert: Tlv) -> Tlv:
    return tbs(cert).kids()[_base(cert)]


def subject(cert: Tlv) -> Tlv:
    return tbs(cert).kids()[_base(cert) + 4]


def signature_value(cert: Tlv) -> Tlv:
    return cert.kids()[2]


def extensions(cert: Tlv) -> list[Tlv]:
    for field_ in tbs(cert).kids():
        if field_.tag == EXTENSIONS_SLOT:
            return field_.kids()[0].kids()
    raise LookupError("certificate has no extensions")


def encode_oid_content(arcs: tuple[int, ...]) -> bytes:
    """X.690 8.19 content octets, for matching an extension's OID without asn1core."""
    values = [arcs[0] * 40 + arcs[1], *arcs[2:]]
    out = bytearray()
    for value in values:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        out.extend(reversed(chunk))
    return bytes(out)


def extension(cert: Tlv, arcs: tuple[int, ...]) -> Tlv:
    wanted = encode_oid_content(arcs)
    for ext in extensions(cert):
        if ext.kids()[0].content == wanted:
            return ext
    raise LookupError(f"certificate has no extension {arcs}")
