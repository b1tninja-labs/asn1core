"""PKCS #10: `asn1core.build.csr` (the builder) and `asn1core.csr` (the reader), RFC 2986 §4.

The structural facts under test are the ones the ASN.1 of §4.1 states and a certificate habit gets wrong:
`version` is not a DEFAULT (``02 01 00`` is always written), `attributes [0]` is not OPTIONAL (an empty
request still has ``a0 00``), and each attribute carries `SET SIZE(1..MAX)` values. Requests are read
back by `parse_csr` and by `cryptography`, which also checks the signature over the
`certificationRequestInfo` bytes the builder returned (§4.2).
"""

from __future__ import annotations

import pytest
from build_support import ec_signer, ed_signer, rsa_signer
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from asn1core import (
    BuildError,
    CertificateError,
    decode,
    parse_csr,
    requested_extensions,
    validate_der,
)
from asn1core.build import (
    basic_constraints,
    certification_request,
    certification_request_info,
    csr_attribute,
    dns_name,
    extension_request,
    integer,
    ip_address,
    key_usage,
    name,
    printable_string,
    raw,
    rfc822_name,
    sequence,
    subject_alt_name,
    tlv,
    utf8_string,
)
from asn1core.pem import encode as pem_encode
from asn1core.pem import parse as pem_parse
from asn1core.tag import Tag, TagClass

SUBJECT = name(("C", "US"), ("O", "Example"), ("CN", "www.example.com"))
ATTRIBUTES_SLOT = Tag(0, True, TagClass.context)
PKCS9_EXTENSION_REQUEST = bytes.fromhex("06092a864886f70d01090e")


@pytest.mark.parametrize(
    "maker", [ec_signer, rsa_signer, ed_signer], ids=["ecdsa", "rsa", "ed25519"]
)
def test_a_request_is_read_and_its_signature_verified_independently(maker) -> None:  # type: ignore[no-untyped-def]
    signer = maker()
    info = certification_request_info(
        subject=SUBJECT,
        subject_public_key_info=signer.spki,
        attributes=[
            extension_request(
                [
                    subject_alt_name(dns_name("www.example.com"), rfc822_name("a@example.com")),
                    key_usage("digitalSignature"),
                    basic_constraints(False),
                ]
            )
        ],
    )
    der = certification_request(info, signer.algorithm, signer.sign(info))
    validate_der(der)
    parsed = parse_csr(der)
    assert parsed.version == 0
    assert parsed.certification_request_info == info
    assert parsed.subject.rfc4514() == "CN=www.example.com,O=Example,C=US"
    assert parsed.subject_public_key_info == signer.spki
    assert parsed.signature_algorithm_raw == signer.algorithm
    requested = requested_extensions(parsed)
    assert [e.dotted_oid for e in requested] == ["2.5.29.17", "2.5.29.15", "2.5.29.19"]
    assert [e.critical for e in requested] == [False, True, False]
    csr = x509.load_der_x509_csr(der)
    assert csr.is_signature_valid
    assert csr.tbs_certrequest_bytes == info
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["www.example.com"]
    assert (
        csr.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        == signer.spki
    )


def test_version_is_always_written_and_empty_attributes_are_a0_00() -> None:
    signer = ec_signer()
    info = certification_request_info(subject=SUBJECT, subject_public_key_info=signer.spki)
    children = decode(info, der=True)[0].children
    assert (
        children[0].raw == b"\x02\x01\x00"
    )  # v1(0) is not a DEFAULT: it is encoded (RFC 2986 4.1)
    assert children[3].raw == b"\xa0\x00"  # attributes [0] is mandatory-present even when empty
    der = certification_request(info, signer.algorithm, signer.sign(info))
    parsed = parse_csr(der)
    assert parsed.attributes == ()
    assert requested_extensions(parsed) == ()
    assert x509.load_der_x509_csr(der).is_signature_valid


def test_an_empty_subject_is_a_valid_request_name() -> None:
    signer = ec_signer()
    info = certification_request_info(subject=name(), subject_public_key_info=signer.spki)
    der = certification_request(info, signer.algorithm, signer.sign(info))
    assert len(x509.load_der_x509_csr(der).subject) == 0
    assert parse_csr(der).subject.rdnsets == ()


def test_attributes_are_a_set_and_are_written_in_der_order() -> None:
    signer = ec_signer()
    challenge = csr_attribute("1.2.840.113549.1.9.7", printable_string("secret"))
    unstructured = csr_attribute("1.2.840.113549.1.9.2", utf8_string("host"))
    forward = certification_request_info(
        subject=SUBJECT, subject_public_key_info=signer.spki, attributes=[challenge, unstructured]
    )
    backward = certification_request_info(
        subject=SUBJECT, subject_public_key_info=signer.spki, attributes=[unstructured, challenge]
    )
    assert forward == backward
    der = certification_request(forward, signer.algorithm, signer.sign(forward))
    assert [".".join(map(str, a.oid)) for a in parse_csr(der).attributes] == [
        "1.2.840.113549.1.9.2",  # pkcs-9 2 sorts before pkcs-9 7
        "1.2.840.113549.1.9.7",
    ]
    assert x509.load_der_x509_csr(der).is_signature_valid


def test_an_attribute_value_set_is_sorted_and_cannot_be_empty() -> None:
    # SEQUENCE { OID 1.2.3, SET { UTF8String "a", UTF8String "b" } } with the values sorted.
    attribute = csr_attribute("1.2.3", utf8_string("b"), utf8_string("a"))
    assert attribute.hex() == "300c" + "06022a03" + "3106" + "0c0161" + "0c0162"
    with pytest.raises(BuildError) as caught:
        csr_attribute("1.2.3")
    assert caught.value.rule == "attribute-empty"


def test_the_extension_request_is_one_extensions_value_with_no_duplicates() -> None:
    attribute = extension_request([subject_alt_name(ip_address("192.0.2.1"))])
    node, _ = decode(attribute, der=True)
    assert node.children[0].raw == PKCS9_EXTENSION_REQUEST
    assert len(node.children[1].children) == 1
    with pytest.raises(BuildError):
        extension_request([])
    with pytest.raises(BuildError) as caught:
        extension_request([basic_constraints(False), basic_constraints(True)])
    assert caught.value.rule == "extension-duplicate"
    with pytest.raises(TypeError):
        extension_request([b"raw"])  # type: ignore[list-item]


def test_pem_label_is_certificate_request() -> None:
    signer = ec_signer()
    info = certification_request_info(subject=SUBJECT, subject_public_key_info=signer.spki)
    der = certification_request(info, signer.algorithm, signer.sign(info))
    text = pem_encode(
        der, "CERTIFICATE REQUEST"
    )  # RFC 7468 section 7: the label generators MUST use
    assert text.startswith(b"-----BEGIN CERTIFICATE REQUEST-----\n")
    assert pem_parse(text)[0].der == der
    assert x509.load_pem_x509_csr(text).is_signature_valid


def test_builder_refuses_what_is_not_the_right_shape() -> None:
    signer = ec_signer()
    with pytest.raises(BuildError):
        certification_request_info(subject=b"\x31\x00", subject_public_key_info=signer.spki)
    with pytest.raises(BuildError):
        certification_request_info(subject=SUBJECT, subject_public_key_info=b"\x04\x00")
    with pytest.raises(BuildError):
        certification_request_info(
            subject=SUBJECT, subject_public_key_info=signer.spki, attributes=[b"\x04\x00"]
        )
    info = certification_request_info(subject=SUBJECT, subject_public_key_info=signer.spki)
    with pytest.raises(BuildError):
        certification_request(info, b"\x30\x00", b"\x01")
    with pytest.raises(BuildError) as caught:
        certification_request(b"\x30\x00", signer.algorithm, b"\x01")
    assert caught.value.rule == "info-shape"


# -- the reader's refusals ----------------------------------------------------------------------


ECDSA_SHA256 = bytes.fromhex("300a06082a8648ce3d040302")


def _request(*info_fields: bytes) -> bytes:
    """A CertificationRequest around hand-chosen CertificationRequestInfo fields."""
    return sequence(sequence(*info_fields), ECDSA_SHA256, raw(b"\x03\x02\x00\x00"))


def _slot(*attributes: bytes) -> bytes:
    """``[0]`` holding the given encoded Attributes, in the order given (not sorted, not validated)."""
    return tlv(ATTRIBUTES_SLOT, b"".join(attributes))


def test_parse_csr_refuses_a_request_without_the_attributes_slot() -> None:
    spki = ec_signer().spki
    with pytest.raises(CertificateError) as caught:
        parse_csr(_request(integer(0), SUBJECT, spki, raw(b"\x05\x00")))
    assert caught.value.rule == "csr-attributes-missing"
    with pytest.raises(CertificateError) as caught:
        parse_csr(_request(integer(0), SUBJECT, spki))
    assert caught.value.rule == "csr-shape"


@pytest.mark.parametrize("version", [1, 2, -1])
def test_parse_csr_refuses_a_version_other_than_v1(version: int) -> None:
    spki = ec_signer().spki
    with pytest.raises(CertificateError) as caught:
        parse_csr(_request(integer(version), SUBJECT, spki, _slot()))
    assert caught.value.rule == "csr-version"


def test_parse_csr_refuses_an_attribute_with_no_values_and_a_malformed_one() -> None:
    spki = ec_signer().spki
    empty_values = sequence(raw(b"\x06\x03\x2a\x03\x04"), raw(b"\x31\x00"))
    with pytest.raises(CertificateError) as caught:
        parse_csr(_request(integer(0), SUBJECT, spki, _slot(empty_values)))
    assert caught.value.rule == "csr-attribute-values"
    one_field = sequence(raw(b"\x06\x03\x2a\x03\x04"))
    with pytest.raises(CertificateError) as caught:
        parse_csr(_request(integer(0), SUBJECT, spki, _slot(one_field)))
    assert caught.value.rule == "csr-attribute-shape"


def test_the_extension_request_is_single_valued() -> None:
    spki = ec_signer().spki
    first = extension_request([basic_constraints(False)])
    second = extension_request([basic_constraints(True)])
    two_attributes = certification_request(
        certification_request_info(
            subject=SUBJECT, subject_public_key_info=spki, attributes=[first, second]
        ),
        ECDSA_SHA256,
        b"\x01",
    )
    with pytest.raises(CertificateError) as caught:
        requested_extensions(parse_csr(two_attributes))
    assert caught.value.rule == "csr-extension-request"
    # One attribute with two values: build the SET by hand, since csr_attribute would accept it too.
    two_values = csr_attribute(
        (1, 2, 840, 113549, 1, 9, 14),
        sequence(basic_constraints(False).encode()),
        sequence(basic_constraints(True).encode()),
    )
    one_attribute = certification_request(
        certification_request_info(
            subject=SUBJECT, subject_public_key_info=spki, attributes=[two_values]
        ),
        ECDSA_SHA256,
        b"\x01",
    )
    with pytest.raises(CertificateError):
        requested_extensions(parse_csr(one_attribute))


def test_parse_csr_refuses_trailing_bytes_and_a_non_sequence() -> None:
    signer = ec_signer()
    info = certification_request_info(subject=SUBJECT, subject_public_key_info=signer.spki)
    der = certification_request(info, signer.algorithm, signer.sign(info))
    with pytest.raises(CertificateError):
        parse_csr(der + b"\x00")
    with pytest.raises(CertificateError):
        parse_csr(b"\x31\x00")
