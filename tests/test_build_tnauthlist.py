"""`asn1core.build.tnauthlist`: the TN Authorization List extension (RFC 8226 section 9, Appendix A).

Expected octets are assembled by hand from the ASN.1 of Appendix A, which is DEFINITIONS EXPLICIT TAGS:
every TNEntry alternative is a constructed context wrapper around its universal IA5String or SEQUENCE.
RFC 9118 updates RFC 8226 for the JWT claim constraints only and does not touch this syntax.
"""

from __future__ import annotations

import pytest
from build_support import NOW, YEAR, ec_signer
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from asn1core import BuildError, parse_certificate, parse_oid_string
from asn1core.build import (
    certificate,
    name,
    tbs_certificate,
)
from asn1core.build.tnauthlist import (
    ID_PE_TN_AUTH_LIST,
    tn_auth_list,
    tn_one,
    tn_range,
    tn_spc,
)
from asn1core.extensions import (
    ServiceProviderCode,
    TelephoneNumber,
    TelephoneNumberRange,
    decode_extension,
    parse_tn_auth_list,
)

OID_DOTTED = "1.3.6.1.5.5.7.1.26"
# 06 08 2b 06 01 05 05 07 01 1a is the OBJECT IDENTIFIER octets for id-pe 26
OID_TLV = bytes.fromhex("06082b0601050507011a")


def _rule(exc: pytest.ExceptionInfo[BuildError]) -> str | None:
    return exc.value.rule


def test_the_entry_builders_write_the_explicit_wrappers_octet_by_octet() -> None:
    # spc [0]: a0 06 | 16 04 "1234"
    assert tn_spc("1234") == bytes.fromhex("a006160431323334")
    # one [2]: a2 0a | 16 08 "5551234#"
    assert tn_one("5551234#") == bytes.fromhex("a20a16083535353132333423")
    # range [1]: a1 | len | 30 | len | 16 07 "5551000" | 02 01 64
    assert tn_range("5551000", 100) == bytes.fromhex("a10e300c160735353531303030020164")
    # count 128 needs a leading zero octet: 02 02 00 80
    assert tn_range("5551000", 128).endswith(bytes.fromhex("02020080"))


def test_the_extension_carries_the_oid_the_flag_and_the_list() -> None:
    spec = tn_auth_list(tn_spc("1234"))
    assert spec.dotted_oid == OID_DOTTED
    assert ID_PE_TN_AUTH_LIST == (1, 3, 6, 1, 5, 5, 7, 1, 26)
    assert spec.critical is False
    assert spec.mandate == "non-critical"  # RFC 8226 section 9 paragraph 1
    assert spec.mandate_problem() is None
    # 30 08 | a0 06 16 04 "1234" is the whole value; non-critical omits the BOOLEAN (X.690 11.5)
    assert spec.value == bytes.fromhex("3008a006160431323334")
    body = OID_TLV + bytes.fromhex("040a") + spec.value
    assert spec.encode() == bytes([0x30, len(body)]) + body
    # an explicit critical flag is honoured and written as 01 01 ff
    loud = tn_auth_list(tn_spc("1234"), critical=True)
    assert loud.critical is True
    assert bytes.fromhex("0101ff") in loud.encode()
    assert loud.mandate_problem() is not None


def test_every_tn_entry_alternative_round_trips_through_the_reader() -> None:
    spec = tn_auth_list(
        tn_spc("1234"),
        tn_range("5551000", 100),
        tn_one("5551234#"),
        tn_one("1" * 15),
        tn_range("10*", 91, profile="rfc5280"),  # rule n/a with a star: lengthens is None
        tn_range("0099", 2),
    )
    expected = (
        ServiceProviderCode("1234"),
        TelephoneNumberRange("5551000", 100, lengthens=False),
        TelephoneNumber("5551234#"),
        TelephoneNumber("1" * 15),
        TelephoneNumberRange("10*", 91, lengthens=None),
        TelephoneNumberRange("0099", 2, lengthens=False),
    )
    assert parse_tn_auth_list(spec.value) == expected
    from asn1core import Extension

    ext = Extension(parse_oid_string(OID_DOTTED), spec.critical, spec.value, b"")
    assert decode_extension(ext) == expected
    # the boundary the formula allows: 10 + 89 = 99 < 100
    (edge,) = parse_tn_auth_list(tn_auth_list(tn_range("10", 89)).value)
    assert isinstance(edge, TelephoneNumberRange)
    assert edge.lengthens is False


def test_the_builder_refuses_what_rfc_8226_forbids_and_der_profile_writes_it() -> None:
    # SIZE (1..MAX): an empty list
    with pytest.raises(BuildError) as empty:
        tn_auth_list()
    assert _rule(empty) == "tn-empty-list"
    # TelephoneNumber is IA5String (SIZE (1..15)) (FROM ("0123456789#*"))
    for bad in ("", "1" * 16, "12a4", "+1555", "12 34", "1.2", chr(0x663)):
        for build in (tn_one, lambda n: tn_range(n, 5)):
            with pytest.raises(BuildError) as number:
                build(bad)
            assert _rule(number) == "tn-number"
    assert tn_one("0123456789#*")
    assert tn_one("1" * 15)
    # count INTEGER (2..MAX)
    for count in (-1, 0, 1):
        with pytest.raises(BuildError) as small:
            tn_range("5551000", count)
        assert _rule(small) == "tn-count"
    with pytest.raises(TypeError):
        tn_range("5551000", True)
    with pytest.raises(TypeError):
        tn_one(5551234)  # type: ignore[arg-type]
    # paragraph 14: TelephoneNumber 10 with count 91 is invalid; 10 + 90 = 100 is not < 100 either
    for start, count in (("10", 91), ("10", 90), ("999", 2), ("0099", 2 + 9900)):
        with pytest.raises(BuildError) as grows:
            tn_range(start, count)
        assert _rule(grows) == "tn-range-lengthens"
    # an entry made elsewhere is checked again by the list, under the list's profile
    written = tn_range("10", 91, profile="der")
    with pytest.raises(BuildError) as listed:
        tn_auth_list(written)
    assert _rule(listed) == "tn-range-lengthens"
    # profile="der" writes it, and the reader reports the flag instead of refusing
    (entry,) = parse_tn_auth_list(tn_auth_list(written, profile="der").value)
    assert entry == TelephoneNumberRange("10", 91, lengthens=True)
    assert written == bytes.fromhex("a10930071602313002015b")
    # but count below 2 and a bad alphabet are syntax, refused under both profiles
    with pytest.raises(BuildError):
        tn_range("5551000", 1, profile="der")
    with pytest.raises(BuildError):
        tn_range("12a4", 5, profile="der")
    # a "*" or "#" start is outside the formula, so no profile refuses it
    assert tn_range("9*", 500)
    # bytes that are not one TNEntry are refused whatever the profile
    for junk in (b"", b"\x16\x01a", bytes.fromhex("800431323334"), tn_spc("1") + b"\x00"):
        with pytest.raises(BuildError) as odd:
            tn_auth_list(junk, profile="der")
        assert _rule(odd) == "tn-entry"
    with pytest.raises(ValueError, match="profile"):
        tn_auth_list(tn_spc("1"), profile="strict")  # type: ignore[arg-type]


def test_the_extension_sits_in_a_certificate_and_cryptography_keeps_it_opaque() -> None:
    signer = ec_signer()
    subject = name(("C", "US"), ("CN", "SHAKEN Example"))
    spec = tn_auth_list(tn_spc("1234"), tn_range("5551000", 100), tn_one("5551234"))
    tbs = tbs_certificate(
        serial=7,
        signature_algorithm=signer.algorithm,
        issuer=subject,
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=subject,
        subject_public_key_info=signer.spki,
        extensions=[spec],
    )
    der = certificate(tbs, signer.algorithm, signer.sign(tbs))
    parsed = parse_certificate(der)
    ext = parsed.extension(OID_DOTTED)
    assert ext is not None
    assert ext.critical is False
    assert ext.value == spec.value
    assert decode_extension(ext) == (
        ServiceProviderCode("1234"),
        TelephoneNumberRange("5551000", 100, lengthens=False),
        TelephoneNumber("5551234"),
    )
    cert = x509.load_der_x509_certificate(der)
    assert cert.public_bytes(Encoding.DER) == der
    held = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(OID_DOTTED))
    assert held.critical is False
    assert isinstance(held.value, x509.UnrecognizedExtension)
    assert held.value.value == spec.value
    assert held.value.oid.dotted_string == OID_DOTTED


def test_the_der_profile_certificate_carries_the_out_of_profile_range() -> None:
    signer = ec_signer()
    subject = name(("CN", "bad range"))
    spec = tn_auth_list(tn_range("10", 91, profile="der"), profile="der")
    tbs = tbs_certificate(
        serial=8,
        signature_algorithm=signer.algorithm,
        issuer=subject,
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=subject,
        subject_public_key_info=signer.spki,
        extensions=[spec],
    )
    ext = parse_certificate(certificate(tbs, signer.algorithm, signer.sign(tbs))).extension(
        OID_DOTTED
    )
    assert ext is not None
    assert decode_extension(ext) == (TelephoneNumberRange("10", 91, lengthens=True),)
