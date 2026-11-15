"""Row ``dk.set-der-order``: DER orders a SET by tag and a SET OF by encoding.

X.690 (02/2021) 10.3 orders the components of a set by the tags of X.680 8.6: universal, application,
context-specific, private, ascending by number within a class. 11.6 orders the components of a set-of
as octet strings, the shorter padded with trailing 0-octets. Both are universal 17 and a schema-less
decoder cannot tell them apart, so a document is accepted when either order holds. Two components with
one tag can only be a SET OF, so there the encoding order alone decides - which keeps RDN ordering in
X.509 Names enforced. Expectations are written from the clauses, not from the code under test.
"""

from __future__ import annotations

from pathlib import Path

import mutate as m
import pytest

from asn1core.cert import parse_certificate
from asn1core.errors import DerViolation
from asn1core.node import decode

FIXTURES = Path(__file__).parent / "fixtures"


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    if len(body) >= 0x80:
        raise ValueError("test helper handles short lengths only")
    return bytes([tag, len(body)]) + body


def set_of(*parts: bytes) -> bytes:
    return tlv(0x31, *parts)


SEQ = tlv(0x30, tlv(0x13, b"a"))  # universal 16, constructed
TELETEX = tlv(0x14, b"tx")  # universal 20
APP0 = tlv(0x40, b"x")  # application 0
CTX = [tlv(0x80 | n, b"x") for n in range(3)]  # context [0], [1], [2]
PRIV0 = tlv(0xC0, b"x")  # private 0


def refused(document: bytes) -> str:
    with pytest.raises(DerViolation) as caught:
        decode(document, der=True)
    message = str(caught.value)
    assert "set-of-unsorted" in message
    return message


def test_a_der_set_ordered_by_tag_is_accepted_and_one_out_of_order_is_refused() -> None:
    # SEQUENCE (16) then TeletexString (20): tag order, not encoding order (0x30 > 0x14).
    decode(set_of(SEQ, TELETEX), der=True)
    # the same two reversed are in encoding order, so they read as a valid SET OF.
    decode(set_of(TELETEX, SEQ), der=True)
    # tags 16, 2, 4: not ascending by tag (16 first) and not ascending by encoding (0x30 first).
    message = refused(set_of(SEQ, tlv(0x02, b"\x01"), tlv(0x04, b"o")))
    assert "neither" in message


def test_context_tags_ascending_are_accepted_and_descending_are_refused() -> None:
    decode(set_of(*CTX), der=True)
    refused(set_of(CTX[1], CTX[0]))
    refused(set_of(CTX[2], CTX[0], CTX[1]))
    # the constructed bit is not part of the order: [0] constructed (0xA0) before [1] primitive (0x81)
    # is tag order but not encoding order, and [1] constructed before [0] primitive is neither.
    decode(set_of(tlv(0xA0, tlv(0x04, b"x")), CTX[1], tlv(0xA2, tlv(0x04, b"x"))), der=True)
    refused(set_of(tlv(0xA1, tlv(0x04, b"x")), CTX[0]))


def test_classes_order_universal_application_context_private() -> None:
    decode(set_of(SEQ, APP0, CTX[0], PRIV0), der=True)
    # each of these is out of tag order and out of encoding order (SEQ is 0x30, APP0 0x40, ...).
    refused(set_of(PRIV0, SEQ, APP0))
    refused(set_of(SEQ, CTX[0], APP0, PRIV0))
    refused(set_of(SEQ, APP0, PRIV0, CTX[0]))


def test_a_set_of_identical_tags_unsorted_is_refused_and_sorted_is_accepted() -> None:
    low, high = tlv(0x04, b"a"), tlv(0x04, b"b")
    decode(set_of(low, high), der=True)
    refused(set_of(high, low))


def test_a_set_of_with_duplicate_tags_sorted_by_encoding_is_accepted() -> None:
    a, b = tlv(0x04, b"a"), tlv(0x04, b"b")
    decode(set_of(a, b, b), der=True)
    decode(set_of(tlv(0x02, b"\x01"), tlv(0x02, b"\x02"), a), der=True)


def test_padded_comparison_agrees_with_plain_for_complete_encodings() -> None:
    # X.690 11.6 pads the shorter with 0-octets. A definite-length TLV is never a proper prefix of
    # another, so the first differing octet decides and padding changes no verdict.
    short, long_ = tlv(0x04, b"\x01"), tlv(0x04, b"\x01\x00")
    decode(set_of(short, long_), der=True)
    refused(set_of(long_, short))


def _reversed_rdn_cert() -> bytes:
    cert = m.parse((FIXTURES / "multivalue-rdn.der").read_bytes())
    rdn = next(r for r in m.subject(cert).kids() if len(r.kids()) > 1)
    rdn.children = list(reversed(rdn.kids()))
    return m.encode(cert)


def test_a_misordered_multivalued_rdn_is_still_refused_by_decode_and_by_parse_certificate() -> None:
    document = _reversed_rdn_cert()
    refused(document)
    with pytest.raises(DerViolation) as caught:
        parse_certificate(document)
    assert "set-of-unsorted" in str(caught.value)
    parse_certificate((FIXTURES / "multivalue-rdn.der").read_bytes())
