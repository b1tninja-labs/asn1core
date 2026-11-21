"""``build.ec_public_key(algorithm=...)`` (row ``dk.ec-dh-builder``).

RFC 5480 section 2.1.2 defines two "restricted" EC algorithm identifiers beside id-ecPublicKey:
id-ecDH (1.3.132.1.12) and id-ecMQV (1.3.132.1.13). "the parameters are always ECParameters and they
MUST always be present", so the builder writes the curve's namedCurve for all three. The expected
bytes below are derived by hand from the encoding rules, not by calling the encoder.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from asn1core.build import ec_public_key
from asn1core.errors import BuildError
from asn1core.keys import (
    ID_EC_DH,
    ID_EC_MQV,
    EcKeyMaterial,
    EcPublicKey,
    key_material,
    parse_spki,
)

ID_EC_PUBLIC_KEY = (1, 2, 840, 10045, 2, 1)
P256 = (1, 2, 840, 10045, 3, 1, 7)
# 06 08 then 1.2.840.10045.3.1.7: 2a 86 48 ce 3d 03 01 07.
P256_TLV = bytes.fromhex("06082a8648ce3d030107")
# 06 05 then 1.3.132.1.12 / 1.3.132.1.13: 2b 81 04 01 0c / 0d (132 is 81 04 in base 128).
ECDH_TLV = bytes.fromhex("06052b8104010c")
ECMQV_TLV = bytes.fromhex("06052b8104010d")
ECPK_TLV = bytes.fromhex("06072a8648ce3d0201")
POINT = b"\x04" + bytes(range(64))


def _expected(algorithm_tlv: bytes) -> bytes:
    """SEQUENCE { SEQUENCE { alg, P-256 }, BIT STRING { 00, point } }, lengths written out."""
    alg = b"\x30" + bytes([len(algorithm_tlv) + len(P256_TLV)]) + algorithm_tlv + P256_TLV
    bits = b"\x03" + bytes([1 + len(POINT)]) + b"\x00" + POINT
    return b"\x30" + bytes([len(alg) + len(bits)]) + alg + bits


def test_ecdh_and_ecmqv_keys_round_trip_through_the_reader_and_key_material() -> None:
    for oid, name, tlv in (
        (ID_EC_DH, "id-ecDH", ECDH_TLV),
        (ID_EC_MQV, "id-ecMQV", ECMQV_TLV),
    ):
        expected = _expected(tlv)
        assert expected[:2] in (b"\x30\x57",)
        by_oid = ec_public_key(P256, POINT, algorithm=oid)
        by_name = ec_public_key(P256, POINT, algorithm=name)
        assert by_oid == expected
        assert by_name == expected

        info = parse_spki(by_oid)
        assert info.algorithm.oid == oid
        assert info.key == EcPublicKey(curve=P256, point=POINT)

        material = key_material(by_oid)
        assert isinstance(material, EcKeyMaterial)
        assert material.algorithm == oid
        assert material.curve == P256
        assert material.curve_name == "P-256"
        assert material.point == POINT
        assert material.x == POINT[1:33]
        assert material.y == POINT[33:]
        assert not material.compressed

    # the compressed form is a point too (RFC 5480 2.2): the same builder carries it
    compressed = b"\x03" + bytes(range(32))
    material = key_material(ec_public_key(P256, compressed, algorithm="id-ecMQV"))
    assert isinstance(material, EcKeyMaterial)
    assert material.compressed
    assert material.y is None
    assert material.y_parity == 1

    # cryptography reads id-ecPublicKey and does not read the restricted identifiers
    private = ec.generate_private_key(ec.SECP256R1())
    point = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    default = ec_public_key(P256, point)
    loaded = serialization.load_der_public_key(default)
    assert isinstance(loaded, ec.EllipticCurvePublicKey)
    assert loaded.public_numbers() == private.public_key().public_numbers()
    for oid in (ID_EC_DH, ID_EC_MQV):
        built = ec_public_key(P256, point, algorithm=oid)
        with pytest.raises(ValueError, match="Unknown key type"):
            serialization.load_der_public_key(built)
        read = key_material(built)  # asn1core reads what cryptography will not
        assert isinstance(read, EcKeyMaterial)
        assert read.point == point


def test_the_builder_refuses_an_unknown_algorithm_and_keeps_the_default_bytes() -> None:
    default = _expected(ECPK_TLV)
    assert default[:2] == b"\x30\x59"  # 21 + 68 = 89 octets of content (ecDH is 19 + 68 = 87)
    assert ec_public_key(P256, POINT) == default
    assert ec_public_key(P256, POINT, algorithm=ID_EC_PUBLIC_KEY) == default
    assert ec_public_key(P256, POINT, algorithm="id-ecPublicKey") == default
    assert ec_public_key("1.2.840.10045.3.1.7", POINT) == default  # a dotted curve still works

    for bad in (
        (1, 2, 3),
        "id-ecdsa",
        "",
        (1, 3, 132, 1, 14),
        (1, 2, 840, 113549, 1, 1, 1),  # rsaEncryption
    ):
        with pytest.raises(BuildError) as excinfo:
            ec_public_key(P256, POINT, algorithm=bad)
        assert excinfo.value.rule == "ec-algorithm"
