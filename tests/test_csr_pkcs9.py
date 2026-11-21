"""``unstructuredName`` and ``unstructuredAddress`` on a PKCS #10 request, RFC 2985 §5.2.2 and §5.2.3.

RFC 2985 §5.4 assigns three attribute types to certification requests: challengePassword (5.4.1),
extensionRequest (5.4.2), both already read, and extendedCertificateAttributes (5.4.3, deprecated).
unstructuredName and unstructuredAddress live in §5.2 (the naturalPerson attributes) and are
**multi-valued**: "An unstructured-name attribute can have multiple attribute values", and the same
sentence for the address. Neither declares ``SINGLE VALUE TRUE``. The name's syntax is
``PKCS9String {255}``, a CHOICE of IA5String and DirectoryString; the address's is
``DirectoryString {255}``. Both bounds are ``pkcs-9-ub-pkcs9String`` = 255 (Appendix A), and
``SIZE(1..255)`` refuses the empty string.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from build_support import ec_signer
from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier

from asn1core import CertificateError, parse_csr
from asn1core.build import (
    bmp_string,
    certification_request,
    certification_request_info,
    csr_attribute,
    ia5_string,
    integer,
    name,
    octet_string,
    printable_string,
    tlv,
    utf8_string,
)
from asn1core.csr import (
    ID_PKCS9_UNSTRUCTURED_ADDRESS,
    ID_PKCS9_UNSTRUCTURED_NAME,
    CertificationRequest,
    RequestAttribute,
    unstructured_address,
    unstructured_name,
)
from asn1core.tag import Tag, TagClass

SUBJECT = name(("CN", "www.example.com"))
# RFC 2985 Appendix A: pkcs-9-at-unstructuredName ::= {pkcs-9 2}, unstructuredAddress ::= {pkcs-9 8}.
NAME = "1.2.840.113549.1.9.2"
ADDRESS = "1.2.840.113549.1.9.8"


def _der(oid: str, *values: bytes) -> bytes:
    signer = ec_signer()
    info = certification_request_info(
        subject=SUBJECT,
        subject_public_key_info=signer.spki,
        attributes=[csr_attribute(oid, *values)],
    )
    return certification_request(info, signer.algorithm, b"\x01")


def _parsed(*attributes: bytes) -> CertificationRequest:
    signer = ec_signer()
    info = certification_request_info(
        subject=SUBJECT, subject_public_key_info=signer.spki, attributes=attributes
    )
    return parse_csr(certification_request(info, signer.algorithm, b"\x01"))


def _universal(text: str) -> bytes:
    return tlv(Tag(28, False, TagClass.universal), text.encode("utf-32-be"))


def _teletex(text: str) -> bytes:
    return tlv(Tag(20, False, TagClass.universal), text.encode("ascii"))


DIRECTORY_STRINGS = (
    printable_string("Example"),
    utf8_string("Example"),
    bmp_string("Example"),
    _universal("Example"),
    _teletex("Example"),
)


def test_unstructured_name_and_address_are_read_as_directory_strings() -> None:
    assert ID_PKCS9_UNSTRUCTURED_NAME == (1, 2, 840, 113549, 1, 9, 2)
    assert ID_PKCS9_UNSTRUCTURED_ADDRESS == (1, 2, 840, 113549, 1, 9, 8)
    bare = _parsed()
    assert unstructured_name(bare) == ()
    assert unstructured_address(bare) == ()

    for encoded in DIRECTORY_STRINGS:
        assert unstructured_name(_parsed(csr_attribute(NAME, encoded))) == ("Example",)
        assert unstructured_address(_parsed(csr_attribute(ADDRESS, encoded))) == ("Example",)

    # 5.2.2: PKCS9String also admits IA5String, and says applications SHOULD generate it.
    assert unstructured_name(_parsed(csr_attribute(NAME, ia5_string("host.example")))) == (
        "host.example",
    )

    # 5.2.2 and 5.2.3: "can have multiple attribute values", so both are returned.
    several = _parsed(
        csr_attribute(NAME, ia5_string("first"), utf8_string("second")),
        csr_attribute(ADDRESS, printable_string("1 Main St"), utf8_string("Zurich")),
    )
    assert sorted(unstructured_name(several)) == ["first", "second"]
    assert sorted(unstructured_address(several)) == ["1 Main St", "Zurich"]

    # The two types do not read each other's attribute.
    only_name = _parsed(csr_attribute(NAME, ia5_string("n")))
    assert unstructured_address(only_name) == ()
    assert unstructured_name(_parsed(csr_attribute(ADDRESS, utf8_string("a")))) == ()

    # The bound is SIZE(1..255) counted in characters, and 255 is accepted.
    assert unstructured_name(_parsed(csr_attribute(NAME, ia5_string("a" * 255)))) == ("a" * 255,)
    assert unstructured_address(_parsed(csr_attribute(ADDRESS, utf8_string("é" * 255)))) == (
        "é" * 255,
    )

    # Cross-check: cryptography reads the same attributes from the same octets.
    parsed = x509.load_der_x509_csr(_der(NAME, ia5_string("host.example")))
    got = parsed.attributes.get_attribute_for_oid(ObjectIdentifier(NAME)).value
    assert got == b"host.example"
    parsed = x509.load_der_x509_csr(_der(ADDRESS, utf8_string("Zurich")))
    assert parsed.attributes.get_attribute_for_oid(ObjectIdentifier(ADDRESS)).value == b"Zurich"


def test_a_value_outside_the_directory_string_alternatives_or_over_the_bound_is_refused() -> None:
    cases = (
        ("csr-unstructured-name", unstructured_name, NAME),
        ("csr-unstructured-address", unstructured_address, ADDRESS),
    )
    for rule, reader, oid in cases:
        # Not a string alternative at all, or a string type outside the CHOICE.
        wrong = [octet_string(b"x"), integer(7), tlv(Tag(18, False, TagClass.universal), b"12")]
        wrong.append(tlv(Tag(26, False, TagClass.universal), b"visible"))
        wrong.append(tlv(Tag(12, False, TagClass.context), b"x"))
        if oid == ADDRESS:
            wrong.append(ia5_string("not-a-directory-string"))  # 5.2.3 has no IA5String
        for bad in wrong:
            with pytest.raises(CertificateError) as caught:
                reader(_parsed(csr_attribute(oid, bad)))
            assert caught.value.rule == rule

        # A bad value among good ones refuses the whole attribute.
        with pytest.raises(CertificateError) as mixed:
            reader(_parsed(csr_attribute(oid, utf8_string("fine"), integer(1))))
        assert mixed.value.rule == rule

        # SIZE(1..255): empty and 256 characters are out.
        for text in ("", "a" * 256):
            with pytest.raises(CertificateError) as sized:
                reader(_parsed(csr_attribute(oid, utf8_string(text))))
            assert sized.value.rule == rule

        # Trailing octets after the value's TLV.
        with pytest.raises(CertificateError) as trailing:
            reader(
                replace(_parsed(), attributes=(RequestAttribute(_oid(oid), (b"\x0c\x01a\x00",)),))
            )
        assert trailing.value.rule == rule

        # An empty value set (SET SIZE(1..MAX)) cannot be parsed, but a hand-built one is refused.
        with pytest.raises(CertificateError) as empty:
            reader(replace(_parsed(), attributes=(RequestAttribute(_oid(oid), ()),)))
        assert empty.value.rule == rule

        # Two Attribute entries of one type: the RFC allows many values in one SET and defines no
        # merge of two entries, so it is refused.
        with pytest.raises(CertificateError) as twice:
            reader(
                _parsed(
                    csr_attribute(oid, utf8_string("one")),
                    csr_attribute(oid, utf8_string("two")),
                )
            )
        assert twice.value.rule == rule

    # BMPString counts characters, not octets: 255 characters is 510 octets and is accepted.
    assert unstructured_name(_parsed(csr_attribute(NAME, bmp_string("a" * 255)))) == ("a" * 255,)


def _oid(dotted: str) -> tuple[int, ...]:
    return tuple(int(part) for part in dotted.split("."))
