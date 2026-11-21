"""dk.spki-key: AlgorithmIdentifier and SubjectPublicKeyInfo contents.

Vectors are hand-assembled from the encoding rules (the helper below is test-only and does not
touch asn1core), except the RFC 8410 section 4 example, which is the specification's own, and the
two fixture certificates, which are cross-checked against `cryptography` when it is installed.
"""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from asn1core import parse_certificate
from asn1core.keys import (
    ID_DSA,
    ID_EC_DH,
    ID_EC_MQV,
    ID_ED25519,
    ID_RSA_ENCRYPTION,
    DsaParameters,
    DsaPublicKey,
    EcPublicKey,
    OkpPublicKey,
    PublicKeyError,
    RsaPublicKey,
    UnknownKey,
    parse_dsa_parameters,
    parse_spki,
)
from asn1core.node import decode

FIXTURES = Path(__file__).parent / "fixtures"


def tlv(tag: int, content: bytes) -> bytes:
    assert len(content) < 0x80 or len(content) < 0x100
    head = bytes([tag, len(content)]) if len(content) < 0x80 else bytes([tag, 0x81, len(content)])
    return head + content


def oid(dotted_body: str) -> bytes:
    """Content octets of an OID given as hex, so the test never calls encode_oid."""
    return tlv(0x06, bytes.fromhex(dotted_body))


NULL = bytes.fromhex("0500")
RSA_OID = oid("2a864886f70d010101")
EC_OID = oid("2a8648ce3d0201")
P256 = oid("2a8648ce3d030107")
ED25519 = oid("2b6570")


def spki(algorithm_content: bytes, key: bytes, unused: int = 0) -> bytes:
    return tlv(0x30, tlv(0x30, algorithm_content) + tlv(0x03, bytes([unused]) + key))


def rsa_key(n: bytes, e: bytes) -> bytes:
    return tlv(0x30, tlv(0x02, n) + tlv(0x02, e))


def test_rfc_8410_section_4_example_is_an_ed25519_key() -> None:
    der = base64.b64decode("MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=")
    info = parse_spki(der)
    assert info.algorithm.oid == ID_ED25519
    assert not info.algorithm.parameters_present
    assert isinstance(info.key, OkpPublicKey)
    assert info.key.key.hex() == "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1"
    assert info.raw == der


def test_ed25519_with_null_parameters_is_refused() -> None:
    with pytest.raises(PublicKeyError, match="MUST be absent"):
        parse_spki(spki(ED25519 + NULL, bytes(32)))


def test_ed25519_of_the_wrong_length_is_refused() -> None:
    with pytest.raises(PublicKeyError, match="expected 32"):
        parse_spki(spki(ED25519, bytes(31)))


def test_rsa_reads_modulus_and_exponent() -> None:
    n = bytes.fromhex("00c5" + "11" * 30)
    info = parse_spki(spki(RSA_OID + NULL, rsa_key(n, bytes.fromhex("010001"))))
    assert info.algorithm.oid == ID_RSA_ENCRYPTION
    assert info.algorithm.parameters_null
    assert info.key == RsaPublicKey(modulus=int.from_bytes(n, "big"), public_exponent=65537)


def test_rsa_without_null_parameters_is_refused_and_absent_is_not_null() -> None:
    key = rsa_key(bytes.fromhex("00c5"), bytes.fromhex("03"))
    with pytest.raises(PublicKeyError, match="absent"):
        parse_spki(spki(RSA_OID, key))
    ok = parse_spki(spki(RSA_OID + NULL, key))
    assert ok.algorithm.parameters_present
    ed = parse_spki(spki(ED25519, bytes(32)))
    assert not ed.algorithm.parameters_present


def test_rsa_rejects_non_positive_and_trailing_content() -> None:
    with pytest.raises(PublicKeyError, match="positive"):
        parse_spki(spki(RSA_OID + NULL, rsa_key(bytes.fromhex("80"), bytes.fromhex("03"))))
    good = rsa_key(bytes.fromhex("00c5"), bytes.fromhex("03"))
    with pytest.raises(PublicKeyError, match="follow the RSAPublicKey"):
        parse_spki(spki(RSA_OID + NULL, good + b"\x00"))


def test_rsa_pss_parameters_are_optional_and_kept_undecoded() -> None:
    pss = oid("2a864886f70d01010a")
    key = rsa_key(bytes.fromhex("00c5"), bytes.fromhex("03"))
    assert isinstance(parse_spki(spki(pss, key)).key, RsaPublicKey)
    with_params = parse_spki(spki(pss + tlv(0x30, b""), key))
    assert with_params.algorithm.parameters is not None
    assert with_params.algorithm.parameters.raw == bytes.fromhex("3000")


def test_ec_named_curve_point_is_returned_as_sent() -> None:
    point = b"\x04" + bytes(range(64))
    info = parse_spki(spki(EC_OID + P256, point))
    assert info.key == EcPublicKey(curve=(1, 2, 840, 10045, 3, 1, 7), point=point)
    assert isinstance(info.key, EcPublicKey)
    assert not info.key.compressed
    squeezed = parse_spki(spki(EC_OID + P256, b"\x02" + bytes(32))).key
    assert isinstance(squeezed, EcPublicKey)
    assert squeezed.compressed


@pytest.mark.parametrize(
    ("parameters", "text"),
    [(b"", "MUST be present"), (NULL, "implicitCurve"), (tlv(0x30, b""), "specifiedCurve")],
)
def test_ec_parameters_other_than_named_curve_are_refused(parameters: bytes, text: str) -> None:
    with pytest.raises(PublicKeyError, match=text):
        parse_spki(spki(EC_OID + parameters, b"\x04" + bytes(64)))


@pytest.mark.parametrize("first", [0x00, 0x05, 0x06, 0x07])
def test_ec_hybrid_and_unknown_point_forms_are_refused(first: int) -> None:
    with pytest.raises(PublicKeyError, match="first octet"):
        parse_spki(spki(EC_OID + P256, bytes([first]) + bytes(64)))


def test_ec_point_length_is_checked_for_p256() -> None:
    with pytest.raises(PublicKeyError, match="expected 65"):
        parse_spki(spki(EC_OID + P256, b"\x04" + bytes(63)))


def test_ecdh_and_ecmqv_use_the_named_curve_rules() -> None:
    """RFC 5480 section 2.1.2: id-ecDH and id-ecMQV use ECParameters and an ECPoint.

    The arcs are section 2.1.2's own: 1.3.132.1.12 and 1.3.132.1.13. The content octets are the
    base-128 encoding of those arcs, written out so this test does not call an encoder.
    """
    assert ID_EC_DH == (1, 3, 132, 1, 12)
    assert ID_EC_MQV == (1, 3, 132, 1, 13)
    point = b"\x04" + bytes(range(64))
    reference = parse_spki(spki(EC_OID + P256, point))
    # 1.3.132.1.12 and 1.3.132.1.13.
    for name, body in ((ID_EC_DH, "2b8104010c"), (ID_EC_MQV, "2b8104010d")):
        algorithm = oid(body)
        info = parse_spki(spki(algorithm + P256, point))
        assert info.algorithm.oid == name
        assert type(info.key) is type(reference.key)
        assert info.key == EcPublicKey(curve=(1, 2, 840, 10045, 3, 1, 7), point=point)
        with pytest.raises(PublicKeyError, match="implicitCurve"):
            parse_spki(spki(algorithm + NULL, point))
        with pytest.raises(PublicKeyError, match="specifiedCurve"):
            parse_spki(spki(algorithm + tlv(0x30, b""), point))
        with pytest.raises(PublicKeyError, match="first octet"):
            parse_spki(spki(algorithm + P256, b"\x06" + bytes(64)))
    unknown = parse_spki(spki(oid("2a03") + NULL, b"\x01\x02"))
    assert isinstance(unknown.key, UnknownKey)


def test_key_with_unused_bits_is_refused() -> None:
    with pytest.raises(PublicKeyError, match="unused"):
        parse_spki(spki(ED25519, bytes(31) + b"\x00", unused=1))


def test_unknown_algorithm_is_kept_not_guessed() -> None:
    info = parse_spki(spki(oid("2a03") + NULL, b"\x01\x02"))
    assert info.key == UnknownKey(key_bits=b"\x01\x02", unused_bits=0)
    assert info.algorithm.dotted == "1.2.3"


def test_structure_errors_are_named() -> None:
    with pytest.raises(PublicKeyError):
        parse_spki(tlv(0x30, tlv(0x30, RSA_OID)))  # one element only
    with pytest.raises(PublicKeyError):
        parse_spki(spki(RSA_OID + NULL, b"") + b"\x00")


@pytest.mark.parametrize("name", ["root-rsa.der", "root-ecdsa.der"])
def test_fixture_certificates_agree_with_cryptography(name: str) -> None:
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    der = (FIXTURES / name).read_bytes()
    info = parse_spki(parse_certificate(der).subject_public_key_info)
    theirs = x509.load_der_x509_certificate(der).public_key()
    if isinstance(theirs, rsa.RSAPublicKey):
        numbers = theirs.public_numbers()
        assert info.key == RsaPublicKey(modulus=numbers.n, public_exponent=numbers.e)
    else:
        assert isinstance(theirs, ec.EllipticCurvePublicKey)
        assert isinstance(info.key, EcPublicKey)
        point = theirs.public_numbers()
        assert info.key.point[0] == 4
        size = (len(info.key.point) - 1) // 2
        assert int.from_bytes(info.key.point[1 : 1 + size], "big") == point.x
        assert int.from_bytes(info.key.point[1 + size :], "big") == point.y


# ---- dk.spki-dsa: RFC 3279 section 2.3.2 ----------------------------------------------------


def long_tlv(tag: int, content: bytes) -> bytes:
    """A TLV of any length, for the DSA vectors (definite long form, X.690 8.1.3.5)."""
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(octets)]) + octets + content


DSA_OID = oid("2a8648ce380401")

# RFC 5280 Appendix C.3, "End Entity Certificate Using DSA": the annotated dump at offsets 227
# (p), 359 (q), 382 (g) and 518 (y), copied from the specification's text.
C3_P = bytes.fromhex(
    "00B68B0F942B9ACEA525C6F2EDFCFB9532AC011233B9E01CAD909BBC48549EF394773C2C713555E6FE4F22CBD5D83E89"
    "93334DFCBD4F41643EA29870EC31B450DEEBF198280AC93E44B3FD22979683D018A3E3BD355BFFEEA321726A7B96DAB9"
    "3F1E5A90AF24D620F00D21A7D402B91AFCAC21FB9E949E4B42459E6AB24863FE43"
)
C3_Q = bytes.fromhex("00B20DB0B101DF0C6624FC1392BA55F77D577481E5")
C3_G = bytes.fromhex(
    "009ABF46B1F53F443DC9A565FB91C08E47F10AC30147C2444236A99281DE57C5E0688658007B1FF99B77A1C510A58091"
    "7851513CF6FCFCCC46C68178928434F4933D0C387E1A5B994EAB1464F60C21224E28089C92B9669F40E895F6D5312AEF"
    "39A262C7B26D9E58C43AA81181846DAFF8B419B4C211AED0223BAA207FEE1E5718"
)
C3_Y = bytes.fromhex(
    "30B675F77C2031AE38BB7E0D2BABA09C4BDF20D524133CCD98E55F6CB7C1BA4ABAA9958053F00D72DC3337F4010BF504"
    "1F9D2E1F62D8843A9B25095A2DC8468E2BD4F50D3BC72DC66CB998C1253A444E8ECA9561357CCE15315C23131EA205D1"
    "7A241CCBD3720990FF9B9D28C0A10AEC469F0DB8D0DCD018A62B5EF98FB595BE"
)


def dss_parms(p: bytes = C3_P, q: bytes = C3_Q, g: bytes = C3_G) -> bytes:
    return long_tlv(0x30, long_tlv(0x02, p) + long_tlv(0x02, q) + long_tlv(0x02, g))


def dsa_spki(parameters: bytes, y: bytes = C3_Y, unused: int = 0) -> bytes:
    key = long_tlv(0x02, y)
    return long_tlv(
        0x30, long_tlv(0x30, DSA_OID + parameters) + long_tlv(0x03, bytes([unused]) + key)
    )


def test_rfc_5280_appendix_c3_dsa_key_reads_p_q_g_and_y() -> None:
    der = dsa_spki(dss_parms())
    # The dump gives the SubjectPublicKeyInfo as 439 content octets at offset 206: four of header.
    assert len(der) == 443
    info = parse_spki(der)
    assert info.algorithm.oid == ID_DSA
    assert info.key == DsaPublicKey(
        y=int.from_bytes(C3_Y, "big"),
        parameters=DsaParameters(
            p=int.from_bytes(C3_P, "big"),
            q=int.from_bytes(C3_Q, "big"),
            g=int.from_bytes(C3_G, "big"),
        ),
    )
    assert isinstance(info.key, DsaPublicKey)
    assert info.key.parameters is not None
    assert info.key.parameters.p.bit_length() == 1024  # "a 1024-bit DSA public key"
    assert info.key.parameters.q.bit_length() == 160


def test_dsa_parameters_omitted_are_reported_absent_for_the_issuer_to_supply() -> None:
    info = parse_spki(dsa_spki(b""))
    assert isinstance(info.key, DsaPublicKey)
    assert info.key.parameters is None
    assert not info.algorithm.parameters_present
    inherited = info.key.with_parameters(DsaParameters(p=23, q=11, g=4))
    assert inherited.parameters == DsaParameters(p=23, q=11, g=4)
    assert inherited.y == info.key.y


def test_dsa_null_parameters_are_refused_because_omitted_means_omitted_entirely() -> None:
    with pytest.raises(PublicKeyError, match="never NULL"):
        parse_spki(dsa_spki(NULL))


@pytest.mark.parametrize(
    ("parameters", "text"),
    [
        (long_tlv(0x30, long_tlv(0x02, C3_P) + long_tlv(0x02, C3_Q)), "p, q and g"),
        (dss_parms(g=b"\x00"), "g must be positive"),
        (dss_parms(q=b"\xff"), "q must be positive"),
        (long_tlv(0x31, b""), "p, q and g"),
    ],
)
def test_dss_parms_shape_is_checked(parameters: bytes, text: str) -> None:
    with pytest.raises(PublicKeyError, match=text):
        parse_spki(dsa_spki(parameters))


def test_dsa_public_key_is_one_der_integer_of_whole_octets() -> None:
    with pytest.raises(PublicKeyError, match="unused"):
        parse_spki(dsa_spki(b"", unused=1))
    bad_tail = long_tlv(
        0x30,
        long_tlv(0x30, DSA_OID) + long_tlv(0x03, b"\x00" + long_tlv(0x02, C3_Y) + b"\x00"),
    )
    with pytest.raises(PublicKeyError, match="follow the DSAPublicKey"):
        parse_spki(bad_tail)
    not_an_integer = long_tlv(
        0x30, long_tlv(0x30, DSA_OID) + long_tlv(0x03, b"\x00" + long_tlv(0x04, C3_Y))
    )
    with pytest.raises(PublicKeyError, match="INTEGER"):
        parse_spki(not_an_integer)


def test_parse_dsa_parameters_reads_a_node_on_its_own() -> None:
    node, _ = decode(dss_parms(), der=True)
    assert parse_dsa_parameters(node).q == int.from_bytes(C3_Q, "big")


def test_dsa_key_agrees_with_cryptography() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import dsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    # 1024 bits keeps parameter generation fast; the key is only ever parsed.
    public = dsa.generate_private_key(key_size=1024).public_key()  # noqa: S505
    der = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    numbers = public.public_numbers()
    info = parse_spki(der)
    assert info.key == DsaPublicKey(
        y=numbers.y,
        parameters=DsaParameters(
            p=numbers.parameter_numbers.p,
            q=numbers.parameter_numbers.q,
            g=numbers.parameter_numbers.g,
        ),
    )


def test_ecdsa_signature_reads_r_and_s_strictly() -> None:
    """RFC 3279 2.2.3: ``Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }``, read from DER.

    The independent reader is `cryptography`'s ``decode_dss_signature``; the refusals are DER's
    (X.690 8.3.2, 10.1) and the structure's, never a repair.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    from asn1core import DerViolation
    from asn1core.keys import SignatureValueError, parse_ecdsa_signature

    key = ec.generate_private_key(ec.SECP256R1())
    for message in (b"a", b"b", b"c", b"d"):
        signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
        assert parse_ecdsa_signature(signature) == decode_dss_signature(signature)

    assert parse_ecdsa_signature(bytes.fromhex("3006020101020102")) == (1, 2)
    refused_by_shape = [
        "300602010102010200",  # trailing octet after the SEQUENCE
        "3003020101",  # one INTEGER
        "3009020101020102020103",  # three INTEGERs
        "3006020100020102",  # r = 0
        "30060201010201ff",  # s = -1
        "3006040101020102",  # r is an OCTET STRING
    ]
    for hexed in refused_by_shape:
        with pytest.raises(SignatureValueError):
            parse_ecdsa_signature(bytes.fromhex(hexed))
    for hexed in ("300702020001020102", "30810602010102010 2".replace(" ", "")):
        with pytest.raises(DerViolation):  # padded INTEGER; long-form length for 6
            parse_ecdsa_signature(bytes.fromhex(hexed))
