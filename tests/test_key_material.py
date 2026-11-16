"""A typed view of the key in a SubjectPublicKeyInfo (row ``dk.key-material``).

Built for a weak-key screener: EC points as fixed-width big-endian ``x`` and ``y``, RSA modulus and
exponent, and the raw key octets for everything else. The expectations come from `cryptography`, an
independent reader, and from the encodings RFC 5480 2.2 (ECPoint), RFC 8017 A.1.1 (RSAPublicKey) and
RFC 9881 4 (ML-DSA keys: 1312, 1952 and 2592 octets) give.

Point-on-curve is deliberately not checked here: it is arithmetic, which belongs to ``sigwire[verify]``
(see the row). `test_malformed_encodings_are_refused_and_an_off_curve_point_is_not_checked` pins that.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509 import load_der_x509_certificate

from asn1core import Tag, TagClass, parse_certificate
from asn1core.build import (
    algorithm_identifier,
    bit_string,
    ec_public_key,
    null,
    object_identifier,
    okp_public_key,
    rsa_public_key,
    sequence,
    tlv,
)
from asn1core.keys import (
    EcKeyMaterial,
    PublicKeyError,
    RawKeyMaterial,
    RsaKeyMaterial,
    key_material,
)

FIXTURES = Path(__file__).parent / "fixtures"
CURVES = {
    "secp256r1": (ec.SECP256R1(), "P-256", 32),
    "secp384r1": (ec.SECP384R1(), "P-384", 48),
    "secp521r1": (ec.SECP521R1(), "P-521", 66),
}
ML_DSA = {
    "44": ((2, 16, 840, 1, 101, 3, 4, 3, 17), 1312),
    "65": ((2, 16, 840, 1, 101, 3, 4, 3, 18), 1952),
    "87": ((2, 16, 840, 1, 101, 3, 4, 3, 19), 2592),
}


def _spki_of(fixture: str) -> tuple[bytes, object]:
    der = (FIXTURES / fixture).read_bytes()
    return parse_certificate(der).subject_public_key_info, load_der_x509_certificate(
        der
    ).public_key()


def _uncompressed(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _compressed(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )


def test_ec_keys_of_real_certificates_agree_with_cryptography() -> None:
    """The vendored certificates' EC keys, and fresh keys on all three curves, through an independent reader."""
    cases: list[tuple[bytes, ec.EllipticCurvePublicNumbers, str]] = []
    for fixture in ("root-ecdsa.der", "ecdsa-padded-r.der"):
        spki, public = _spki_of(fixture)
        if isinstance(public, ec.EllipticCurvePublicKey):
            cases.append((spki, public.public_numbers(), public.curve.name))
    for name, (curve, _, _) in CURVES.items():
        key = ec.generate_private_key(curve)
        cases.append(
            (ec_public_key(_oid(name), _uncompressed(key)), key.public_key().public_numbers(), name)
        )
    assert len(cases) >= 4

    for spki, numbers, curve_name in cases:
        material = key_material(spki)
        assert isinstance(material, EcKeyMaterial)
        _, nist, width = CURVES[curve_name]
        assert material.curve_name == nist
        assert material.curve == _oid(curve_name)
        assert material.compressed is False
        assert material.y_parity is None or material.y_parity == numbers.y & 1
        assert material.x == numbers.x.to_bytes(width, "big")
        assert material.y == numbers.y.to_bytes(width, "big")
        assert len(material.x) == len(material.y) == width, "fixed width, leading zeros kept"


def test_a_compressed_point_reports_x_and_the_parity_of_y() -> None:
    """RFC 5480 2.2 paragraph 5: 0x02 or 0x03 marks the compressed form. y needs a modular square root,
    which is arithmetic, so it is reported as the parity the first octet carries and not computed."""
    seen = set()
    for name, (curve, nist, width) in CURVES.items():
        for _ in range(6):
            key = ec.generate_private_key(curve)
            material = key_material(ec_public_key(_oid(name), _compressed(key)))
            assert isinstance(material, EcKeyMaterial)
            numbers = key.public_key().public_numbers()
            assert material.compressed is True
            assert material.curve_name == nist
            assert material.x == numbers.x.to_bytes(width, "big")
            assert material.y is None
            assert material.y_parity == numbers.y & 1
            seen.add(material.y_parity)
    assert seen == {0, 1}, "both parities occurred"


def test_rsa_modulus_and_exponent_of_real_certificates_agree_with_cryptography() -> None:
    spki, public = _spki_of("root-rsa.der")
    assert isinstance(public, rsa.RSAPublicKey)
    material = key_material(spki)
    assert isinstance(material, RsaKeyMaterial)
    numbers = public.public_numbers()
    assert material.modulus == numbers.n
    assert material.exponent == numbers.e
    assert material.modulus_bytes == numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    assert material.modulus_bits == numbers.n.bit_length()

    fresh = rsa.generate_private_key(65537, 2048).public_key().public_numbers()
    again = key_material(rsa_public_key(fresh.n, fresh.e))
    assert isinstance(again, RsaKeyMaterial)
    assert (again.modulus, again.exponent, again.modulus_bits) == (fresh.n, fresh.e, 2048)


def test_ml_dsa_and_eddsa_keys_are_raw_and_size_checked() -> None:
    """RFC 9881 4 paragraph 8 sizes (erratum 8699 confirms 2592 for ML-DSA-87), RFC 9881 2 paragraph 8
    (parameters MUST be absent); EdDSA is RFC 8410 with the lengths RFC 8032 gives."""
    for tag, (oid, size) in ML_DSA.items():
        key = bytes(range(256)) * (size // 256 + 1)
        key = key[:size]
        material = key_material(okp_public_key(oid, key))
        assert isinstance(material, RawKeyMaterial)
        assert material.family == "ml-dsa"
        assert material.algorithm_name == f"ML-DSA-{tag}"
        assert material.key == key
        assert material.unused_bits == 0
        for wrong in (size - 1, size + 1, 0):
            with pytest.raises(PublicKeyError):
                key_material(okp_public_key(oid, bytes(wrong)))
        with pytest.raises(PublicKeyError):  # parameters present
            key_material(sequence(algorithm_identifier(oid, null()), bit_string(key)))

    raw = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    edwards = key_material(okp_public_key((1, 3, 101, 112), raw))
    assert isinstance(edwards, RawKeyMaterial)
    assert (edwards.family, edwards.algorithm_name, edwards.key) == ("eddsa", "Ed25519", raw)

    other = key_material(
        sequence(algorithm_identifier((1, 2, 3, 4, 5)), bit_string(b"\x01\x02\x03", unused=0))
    )
    assert isinstance(other, RawKeyMaterial)
    assert (other.family, other.algorithm_name, other.key) == ("other", None, b"\x01\x02\x03")


def test_malformed_encodings_are_refused_and_an_off_curve_point_is_not_checked() -> None:
    p256 = _oid("secp256r1")
    good = bytes([4]) + (b"\x11" * 32) + (b"\x22" * 32)
    well_formed = key_material(ec_public_key(p256, good))
    assert isinstance(well_formed, EcKeyMaterial)
    assert well_formed.y == b"\x22" * 32

    # RFC 5480 2.2: any first octet but 04, 02, 03 "MUST be rejected"; the hybrid forms MUST NOT be used.
    for form in (0, 1, 5, 6, 7, 8, 0xFF):
        with pytest.raises(PublicKeyError):
            key_material(ec_public_key(p256, bytes([form]) + good[1:]))
    for wrong in (good[:-1], good + b"\x00", good[:33], bytes([2]) + b"\x11" * 31, b"\x04"):
        with pytest.raises(PublicKeyError):
            key_material(ec_public_key(p256, wrong))
    # A BIT STRING with unused bits is not an octet string. Built by hand because the builder will
    # not write one; the last bit is zero, so DER allows it.
    padded = b"\x01" + b"\x04" + b"\x02" * 64
    key_bits = b"\x03" + bytes([len(padded)]) + padded
    ec_algorithm = algorithm_identifier((1, 2, 840, 10045, 2, 1), object_identifier(p256))
    with pytest.raises(PublicKeyError):
        key_material(sequence(ec_algorithm, key_bits))
    for parameters in (null(), sequence()):  # implicitCurve, specifiedCurve: RFC 5480 2.1.1
        with pytest.raises(PublicKeyError):
            key_material(
                sequence(
                    algorithm_identifier((1, 2, 840, 10045, 2, 1), parameters), bit_string(good)
                )
            )
    with pytest.raises(PublicKeyError):
        key_material(ec_public_key(p256, good) + b"\x00")  # octets after the SPKI
    with pytest.raises(PublicKeyError):
        key_material(
            sequence(
                algorithm_identifier((1, 2, 840, 113549, 1, 1, 1), null()),
                bit_string(sequence(b"\x02\x01\x00", b"\x02\x01\x03")),
            )
        )  # modulus 0

    # (1, 1) is not on P-256. This layer reports the encoding and leaves the arithmetic to
    # sigwire[verify]: the same bytes come back with no complaint.
    off_curve = bytes([4]) + (1).to_bytes(32, "big") + (1).to_bytes(32, "big")
    material = key_material(ec_public_key(p256, off_curve))
    assert isinstance(material, EcKeyMaterial)
    assert (material.x, material.y) == ((1).to_bytes(32, "big"), (1).to_bytes(32, "big"))


def _oid(name: str) -> tuple[int, ...]:
    return {
        "secp256r1": (1, 2, 840, 10045, 3, 1, 7),
        "secp384r1": (1, 3, 132, 0, 34),
        "secp521r1": (1, 3, 132, 0, 35),
    }[name]


def test_a_negative_encoded_rsa_modulus_is_refused_by_default_and_read_when_lenient() -> None:
    """Real trust stores carry one: Microsoft's "Root Agency" test root has a 512-bit modulus written
    with its sign bit set and no padding octet, which as an INTEGER is negative (X.690 8.3.2). By default
    the key is refused like any malformed one; ``lenient=True`` reads the same octets as the unsigned
    number every RSA implementation means and reports the defect, so a screener still sees the key."""
    modulus_octets = b"\x81" + b"\x55" * 62 + b"\x23"  # 64 octets, top bit set: negative as written
    rsa_key = sequence(_integer_tlv(modulus_octets), _integer_tlv(b"\x01\x00\x01"))
    spki = sequence(algorithm_identifier((1, 2, 840, 113549, 1, 1, 1), null()), bit_string(rsa_key))

    with pytest.raises(PublicKeyError):
        key_material(spki)
    material = key_material(spki, lenient=True)
    assert isinstance(material, RsaKeyMaterial)
    assert material.modulus == int.from_bytes(modulus_octets, "big")
    assert material.modulus_bits == 512
    assert material.exponent == 65537
    assert [defect.rule for defect in material.defects] == ["rsa-negative-modulus"]

    clean = key_material(rsa_public_key(material.modulus, 65537), lenient=True)
    assert isinstance(clean, RsaKeyMaterial)
    assert clean.defects == ()
    with pytest.raises(PublicKeyError):  # zero is still no modulus, however lenient
        key_material(
            sequence(
                algorithm_identifier((1, 2, 840, 113549, 1, 1, 1), null()),
                bit_string(sequence(_integer_tlv(b"\x00"), _integer_tlv(b"\x03"))),
            ),
            lenient=True,
        )


def _integer_tlv(octets: bytes) -> bytes:
    """An INTEGER with exactly these content octets, which the builder will not write if non-minimal."""
    return tlv(Tag(2, False, TagClass.universal), octets)
