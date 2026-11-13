"""X.690 (02/2021) 10.2: DER never uses the constructed form for string types.

Read via itulib on 2026-11-13: "For bitstring, octetstring and restricted character string types,
the constructed form of encoding shall not be used." Found by signeddata, whose CMS reader took a
definite-length constructed OCTET STRING under ``der=True``.
"""

from __future__ import annotations

import pytest

from asn1core import DerViolation, decode

# 24 <len> <primitive OCTET STRING "ab">: constructed OCTET STRING, definite length, one segment.
_CONSTRUCTED_OCTETS = bytes.fromhex("2404" + "0402" + "6162")


def test_definite_constructed_octet_string_is_refused_under_der() -> None:
    with pytest.raises(DerViolation) as caught:
        decode(_CONSTRUCTED_OCTETS, der=True)
    assert caught.value.rule == "constructed-string"


def test_the_same_bytes_are_legal_ber() -> None:
    node, end = decode(_CONSTRUCTED_OCTETS)
    assert end == len(_CONSTRUCTED_OCTETS)
    assert node.constructed
    assert node.content() == bytes.fromhex("04026162")


@pytest.mark.parametrize("number", [3, 12, 18, 19, 20, 21, 22, 25, 26, 27, 28, 30])
def test_every_string_type_of_10_2_is_refused_when_constructed(number: int) -> None:
    # tag byte: universal, constructed bit set, number below 31
    raw = bytes([0x20 | number, 0x00])
    with pytest.raises(DerViolation) as caught:
        decode(raw, der=True)
    assert caught.value.rule == "constructed-string"
    decode(raw)  # BER still accepts the empty constructed form


def test_a_constructed_sequence_and_context_tag_are_untouched() -> None:
    decode(bytes.fromhex("3000"), der=True)
    # [4] EXPLICIT wrapping an OCTET STRING is constructed and not a universal string type
    decode(bytes.fromhex("a4040402" + "6162"), der=True)
