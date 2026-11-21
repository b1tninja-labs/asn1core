"""``challengePassword`` on a PKCS #10 request, RFC 2985 §5.4.1.

The attribute is ``SINGLE VALUE`` with syntax ``DirectoryString {pkcs-9-ub-challengePassword}``.
``DirectoryString`` is the X.520 CHOICE of TeletexString, PrintableString, BMPString,
UniversalString and UTF8String. An absent attribute is ``None``; a second copy, an empty value
set, and any other type are refused.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from build_support import ec_signer

from asn1core import CertificateError, challenge_password, parse_csr, requested_extensions
from asn1core.build import (
    basic_constraints,
    bmp_string,
    certification_request,
    certification_request_info,
    csr_attribute,
    extension_request,
    ia5_string,
    integer,
    name,
    octet_string,
    printable_string,
    tlv,
    utf8_string,
)
from asn1core.csr import ID_PKCS9_CHALLENGE_PASSWORD, CertificationRequest, RequestAttribute
from asn1core.tag import Tag, TagClass

SUBJECT = name(("CN", "www.example.com"))
# RFC 2985 Appendix A: pkcs-9-at-challengePassword ::= {pkcs-9 7},
# pkcs-9 ::= {iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 9}.
CHALLENGE = "1.2.840.113549.1.9.7"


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


def test_challenge_password_is_the_directory_string() -> None:
    assert ID_PKCS9_CHALLENGE_PASSWORD == (1, 2, 840, 113549, 1, 9, 7)
    assert challenge_password(_parsed()) is None

    password = _parsed(csr_attribute(CHALLENGE, printable_string("secret")))
    assert challenge_password(password) == "secret"
    assert requested_extensions(password) == ()

    both = _parsed(
        csr_attribute(CHALLENGE, utf8_string("秘密")),
        extension_request([basic_constraints(False)]),
    )
    assert challenge_password(both) == "秘密"
    assert [item.dotted_oid for item in requested_extensions(both)] == ["2.5.29.19"]
    assert challenge_password(_parsed(extension_request([basic_constraints(False)]))) is None

    for encoded in (
        printable_string("secret"),
        utf8_string("secret"),
        bmp_string("secret"),
        _universal("secret"),
        _teletex("secret"),
    ):
        assert challenge_password(_parsed(csr_attribute(CHALLENGE, encoded))) == "secret"

    assert (
        challenge_password(_parsed(csr_attribute(CHALLENGE, printable_string("a" * 255))))
        == "a" * 255
    )

    with pytest.raises(CertificateError) as two_attributes:
        challenge_password(
            _parsed(
                csr_attribute(CHALLENGE, printable_string("one")),
                csr_attribute(CHALLENGE, printable_string("two")),
            )
        )
    assert two_attributes.value.rule == "csr-challenge-password"

    with pytest.raises(CertificateError) as two_values:
        challenge_password(
            _parsed(csr_attribute(CHALLENGE, printable_string("one"), printable_string("two")))
        )
    assert two_values.value.rule == "csr-challenge-password"

    empty = replace(
        _parsed(),
        attributes=(RequestAttribute(oid=ID_PKCS9_CHALLENGE_PASSWORD, values=()),),
    )
    with pytest.raises(CertificateError) as empty_set:
        challenge_password(empty)
    assert empty_set.value.rule == "csr-challenge-password"

    for wrong in (ia5_string("secret"), octet_string(b"secret"), integer(7), printable_string("")):
        with pytest.raises(CertificateError) as caught:
            challenge_password(_parsed(csr_attribute(CHALLENGE, wrong)))
        assert caught.value.rule == "csr-challenge-password"

    with pytest.raises(CertificateError) as too_long:
        challenge_password(_parsed(csr_attribute(CHALLENGE, printable_string("a" * 256))))
    assert too_long.value.rule == "csr-challenge-password"
