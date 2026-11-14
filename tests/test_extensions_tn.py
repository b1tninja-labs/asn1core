"""TNAuthorizationList (RFC 8226 section 9 and Appendix A): hand-built DER, expectations from the RFC.

The module is DEFINITIONS EXPLICIT TAGS (Appendix A), so each TNEntry alternative is a constructed
[n] wrapper around the universal IA5String or SEQUENCE. The DER here is assembled octet by octet
with `_tlv`, independent of the codec's own encoder.
"""

from __future__ import annotations

import pytest

from asn1core import Extension, parse_oid_string
from asn1core.errors import DerViolation
from asn1core.extensions import (
    ID_PE_TN_AUTH_LIST,
    ExtensionError,
    ServiceProviderCode,
    TelephoneNumber,
    TelephoneNumberRange,
    decode_extension,
    parse_tn_auth_list,
)


def _tlv(tag: int, content: bytes) -> bytes:
    assert len(content) < 128
    return bytes([tag, len(content)]) + content


def _ia5(text: str) -> bytes:
    return _tlv(0x16, text.encode("ascii"))


def _int(n: int) -> bytes:
    return _tlv(0x02, n.to_bytes(1, "big"))


def _spc(text: str) -> bytes:
    return _tlv(0xA0, _ia5(text))


def _range(start: str, count: int) -> bytes:
    return _tlv(0xA1, _tlv(0x30, _ia5(start) + _int(count)))


def _one(text: str) -> bytes:
    return _tlv(0xA2, _ia5(text))


def _lst(*entries: bytes) -> bytes:
    return _tlv(0x30, b"".join(entries))


def _flag(entry: object) -> bool | None:
    assert isinstance(entry, TelephoneNumberRange)
    return entry.lengthens


def test_each_tn_entry_alternative_is_an_explicit_wrapper() -> None:
    der = _lst(_spc("1234"), _range("5551000", 100), _one("5551234#"))
    assert parse_tn_auth_list(der) == (
        ServiceProviderCode("1234"),
        TelephoneNumberRange("5551000", 100, lengthens=False),
        TelephoneNumber("5551234#"),
    )
    # The literal bytes of the first entry: a0 06 16 04 "1234".
    assert _spc("1234") == bytes.fromhex("a006160431323334")
    # implicit-style (primitive [0]/[2] holding the characters directly) is refused
    for bad in (
        _lst(_tlv(0x80, b"1234")),
        _lst(_tlv(0x82, b"555")),
        _lst(_tlv(0xA1, _ia5("555") + _int(5))),  # [1] without the inner SEQUENCE
        _lst(_tlv(0xA3, _ia5("555"))),  # no such alternative
        _lst(_tlv(0xA0, _int(5))),  # wrong inner type
        _lst(_tlv(0xA0, _ia5("1") + _ia5("2"))),  # two elements in a wrapper
        _lst(_tlv(0x16, b"1234")),  # bare IA5String
    ):
        with pytest.raises(ExtensionError):
            parse_tn_auth_list(bad)


def test_range_count_below_two_and_telephone_number_alphabet_are_refused() -> None:
    for count in (0, 1):
        with pytest.raises(ExtensionError):
            parse_tn_auth_list(_lst(_range("5551000", count)))
    negative = _lst(_tlv(0xA1, _tlv(0x30, _ia5("5551000") + _tlv(0x02, b"\xff"))))
    with pytest.raises(ExtensionError):
        parse_tn_auth_list(negative)
    assert parse_tn_auth_list(_lst(_range("5551000", 2)))  # count 2 is the floor
    for bad in ("", "1" * 16, "12a4", "+1555", "12 34", "1.2"):
        with pytest.raises(ExtensionError):
            parse_tn_auth_list(_lst(_one(bad)))
        with pytest.raises(ExtensionError):
            parse_tn_auth_list(_lst(_range(bad, 5)))
    assert parse_tn_auth_list(_lst(_one("1" * 15))) == (TelephoneNumber("1" * 15),)
    assert parse_tn_auth_list(_lst(_one("0123456789#*"))) == (TelephoneNumber("0123456789#*"),)
    # ServiceProviderCode is a bare IA5String with no alphabet: letters are fine, non-ASCII is not
    assert parse_tn_auth_list(_lst(_spc("OCN-7A"))) == (ServiceProviderCode("OCN-7A"),)
    with pytest.raises(DerViolation):
        parse_tn_auth_list(_lst(_tlv(0xA0, _tlv(0x16, b"\xc3\xa9"))))


def test_range_that_increases_the_number_length_is_flagged() -> None:
    # RFC 8226 section 9 paragraph 14: TelephoneNumber 10 with count 91 is invalid (10 + 91 = 101 >= 100)
    (bad,) = parse_tn_auth_list(_lst(_range("10", 91)))
    assert _flag(bad) is True
    (edge,) = parse_tn_auth_list(_lst(_range("10", 90)))  # 100 is not < 100: still lengthens
    assert _flag(edge) is True
    (ok,) = parse_tn_auth_list(_lst(_range("10", 89)))  # 99 < 100
    assert _flag(ok) is False
    # the rule is not applicable when the start carries * or #
    (na,) = parse_tn_auth_list(_lst(_range("10*", 91)))
    assert _flag(na) is None
    # leading zeros: "0099" + 1 = 100 < 10^4
    (z,) = parse_tn_auth_list(_lst(_range("0099", 2)))
    assert _flag(z) is False


def test_structural_refusals() -> None:
    for bad in (
        _lst(),  # SIZE (1..MAX)
        _tlv(0x31, _spc("1")),  # SET, not SEQUENCE
        _lst(_spc("1")) + b"\x00",  # trailing content
        _lst(_tlv(0xA1, _tlv(0x30, _ia5("5551000")))),  # count missing
        _lst(_tlv(0xA1, _tlv(0x30, _int(5) + _ia5("5551000")))),  # swapped
        _lst(_tlv(0xA1, _tlv(0x31, _ia5("5551000") + _int(5)))),  # SET inside
        _lst(
            _tlv(0xA1, _tlv(0x30, _ia5("5551000") + _tlv(0x02, b"\x00\x05")))
        ),  # non-minimal INTEGER
    ):
        with pytest.raises((ExtensionError, DerViolation)):
            parse_tn_auth_list(bad)


def test_range_extension_additions_are_ignored_and_counted() -> None:
    # `...` in TelephoneNumberRange: a later-version addition is skipped, not an error (X.680 extensibility)
    extra = _tlv(0xA1, _tlv(0x30, _ia5("5551000") + _int(5) + _tlv(0x01, b"\xff")))
    (entry,) = parse_tn_auth_list(_lst(extra))
    assert isinstance(entry, TelephoneNumberRange)
    assert (entry.start, entry.count, entry.additions) == ("5551000", 5, 1)


def test_decode_extension_dispatches_on_the_oid() -> None:
    assert ID_PE_TN_AUTH_LIST == (1, 3, 6, 1, 5, 5, 7, 1, 26)
    der = _lst(_spc("1234"))
    ext = Extension(parse_oid_string("1.3.6.1.5.5.7.1.26"), False, der, b"")
    assert decode_extension(ext) == (ServiceProviderCode("1234"),)


def test_a_real_certificate_carrying_the_extension_parses() -> None:
    pytest.importorskip("cryptography")
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    from asn1core import parse_certificate

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "shaken")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    oid = ObjectIdentifier("1.3.6.1.5.5.7.1.26")
    der = _lst(_spc("1234"), _range("5551000", 100))
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.UnrecognizedExtension(oid, der), critical=False)
        .sign(key, hashes.SHA256())
    )
    parsed = parse_certificate(cert.public_bytes(Encoding.DER))
    (ext,) = [e for e in parsed.extensions if e.oid == parse_oid_string("1.3.6.1.5.5.7.1.26")]
    assert decode_extension(ext) == (
        ServiceProviderCode("1234"),
        TelephoneNumberRange("5551000", 100, lengthens=False),
    )
