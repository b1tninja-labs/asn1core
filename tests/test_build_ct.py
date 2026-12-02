"""Builders for the two Certificate Transparency extensions (row ``dk.build-ct``).

Expectations are RFC 6962 sections 3.1 (the poison: critical, extnValue ASN.1 NULL, ``05 00``) and
3.3 paragraphs 4-8 (the TLS ``SignedCertificateTimestampList`` of ``SerializedSCT<1..2^16-1>`` in an
OCTET STRING inside extnValue), written out by hand, never taken from the builder's own output.
"""

from __future__ import annotations

import pytest
from build_support import NOW, YEAR, Signer, ec_signer
from cryptography import x509 as cx509

from asn1core import BuildError, decode, parse_certificate
from asn1core.build import (
    ExtensionSpec,
    Profile,
    basic_constraints,
    certificate,
    extension,
    key_usage,
    name,
    null,
    octet_string,
    tbs_certificate,
)
from asn1core.build.ct import ct_poison, sct_list
from asn1core.extensions import decode_extension, parse_ct_poison, parse_sct_list
from asn1core.x509 import tbs_without_extension

SCT_OID = "1.3.6.1.4.1.11129.2.4.2"
POISON_OID = "1.3.6.1.4.1.11129.2.4.3"
SIGNER = ec_signer()
USAGE = key_usage("digitalSignature", critical=True)
CONSTRAINTS = basic_constraints(ca=False, critical=True)


def _tbs(
    *extensions: ExtensionSpec, profile: Profile = "rfc5280", signer: Signer = SIGNER
) -> bytes:
    return tbs_certificate(
        serial=0x1234,
        signature_algorithm=signer.algorithm,
        issuer=name(("CN", "Example CA")),
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=name(("CN", "www.example.com")),
        subject_public_key_info=signer.spki,
        extensions=list(extensions),
        profile=profile,
    )


def _signed(tbs: bytes) -> bytes:
    return certificate(tbs, SIGNER.algorithm, SIGNER.sign(tbs))


def _fake_sct(seed: int) -> bytes:
    """A well-formed version 1 SCT (RFC 6962 3.2): the layer under test does not read it."""
    return (
        b"\x00"  # sct_version v1
        + bytes([seed]) * 32  # LogID
        + (1700000000000 + seed).to_bytes(8, "big")  # timestamp
        + b"\x00\x00"  # no extensions
        + b"\x04\x03"  # sha256, ecdsa
        + b"\x00\x04"
        + b"\xde\xad\xbe\xef"
    )


def test_a_poison_and_an_sct_list_round_trip_through_the_readers() -> None:
    poison = ct_poison()
    assert poison.dotted_oid == POISON_OID
    assert poison.value == bytes.fromhex("0500")
    assert poison.critical is True
    assert parse_ct_poison(poison.value) is True

    spec = sct_list(b"\xab\xcd", b"\x01")
    assert spec.dotted_oid == SCT_OID
    # 0002 abcd | 0001 01 is 7 octets, so the list is 0007 + that (9 octets) in an OCTET STRING
    inner = bytes.fromhex("00070002abcd000101")
    assert spec.value == bytes.fromhex("0409") + inner
    assert parse_sct_list(spec.value) == inner
    assert spec.critical is False

    cert = parse_certificate(_signed(_tbs(CONSTRAINTS, poison, spec, USAGE)))
    found_poison = cert.extension(POISON_OID)
    found_list = cert.extension(SCT_OID)
    assert found_poison is not None
    assert found_list is not None
    assert decode_extension(found_poison) is True
    assert decode_extension(found_list) == inner
    assert found_poison.critical is True
    assert found_list.critical is False


def test_a_precertificate_built_here_is_read_back_and_its_tbs_without_the_poison_matches() -> None:
    precert = _signed(_tbs(CONSTRAINTS, ct_poison(), USAGE))
    expected = _tbs(CONSTRAINTS, USAGE)  # an independent build, without the poison
    stripped = tbs_without_extension(precert, POISON_OID)
    assert stripped == expected
    assert decode(stripped, der=True)[1] == len(stripped)
    cert = parse_certificate(precert)
    assert [ext.dotted_oid for ext in cert.unrecognised_critical] == [POISON_OID]

    # and the final certificate: removing the SCT list yields the same TBS as without it
    final = _signed(_tbs(CONSTRAINTS, sct_list(_fake_sct(1), _fake_sct(2)), USAGE))
    assert tbs_without_extension(final, SCT_OID) == expected


def test_the_poison_is_critical_by_mandate_and_a_non_critical_one_is_refused_under_rfc5280() -> (
    None
):
    assert ct_poison().mandate == "critical"
    assert ct_poison(critical=True).critical is True
    assert ct_poison(critical=False).critical is False  # the caller's choice, recorded as a problem
    assert ct_poison(critical=False).mandate_problem() is not None
    assert ct_poison().mandate_problem() is None
    with pytest.raises(BuildError):
        _tbs(ct_poison(critical=False), USAGE)
    # the "der" profile leaves the flag to the caller, as for every other mandate
    _tbs(ct_poison(critical=False), USAGE, profile="der")


def test_the_sct_list_has_no_mandate_and_defaults_to_non_critical() -> None:
    """RFC 6962 3.3 states no criticality for the SCT list; a CA's choice is not the RFC's to forbid."""
    assert sct_list(b"x").mandate is None
    assert sct_list(b"x").critical is False
    assert sct_list(b"x", critical=True).critical is True
    assert _tbs(sct_list(b"x", critical=True), USAGE)


def test_each_serialized_sct_gets_its_own_two_octet_length() -> None:
    first, second = _fake_sct(1), _fake_sct(2)
    body = len(first).to_bytes(2, "big") + first + len(second).to_bytes(2, "big") + second
    spec = sct_list(first, second)
    assert parse_sct_list(spec.value) == len(body).to_bytes(2, "big") + body
    assert (
        spec.encode()
        == extension(SCT_OID, octet_string(parse_sct_list(spec.value)), critical=False).encode()
    )


def test_an_sct_list_extension_is_an_octet_string_in_extn_value_not_a_bare_list() -> None:
    """3.3 paragraph 4: the TLS structure is encoded as an OCTET STRING, itself the DER in extnValue."""
    value = sct_list(b"\x01").value
    node, used = decode(value, der=True)
    assert used == len(value)
    assert node.tag.number == 4  # OCTET STRING
    assert node.payload == bytes.fromhex("0003000101")


def test_the_poison_value_is_null_and_nothing_else() -> None:
    assert ct_poison().value == null() == b"\x05\x00"
    assert ct_poison().encode() == bytes.fromhex(
        "30 13 06 0a 2b06010401d679020403 01 01 ff 04 02 0500".replace(" ", "")
    )


def test_an_empty_list_an_empty_sct_and_oversize_are_refused_with_named_rules() -> None:
    cases: list[tuple[tuple[bytes, ...], str]] = [
        ((), "sct-list-empty"),  # SignedCertificateTimestampList is <1..2^16-1>, at least one SCT
        ((b"",), "sct-empty"),  # SerializedSCT is <1..2^16-1>
        ((b"\x00" * 65536,), "sct-length"),
        ((b"\x00" * 65534,), "sct-list-length"),  # 2 + 65534 = 65536 octets of list
        ((b"\x00" * 32768, b"\x00" * 32768), "sct-list-length"),
        ((b"a", b""), "sct-empty"),
    ]
    for scts, rule in cases:
        with pytest.raises(BuildError) as caught:
            sct_list(*scts)
        assert caught.value.rule == rule, (len(scts), rule)


def test_the_largest_accepted_list_is_exactly_65535_octets() -> None:
    biggest = sct_list(b"\x00" * 65533)  # 2 + 65533 = 65535
    inner = parse_sct_list(biggest.value)
    assert len(inner) == 2 + 65535
    assert inner[:4] == bytes.fromhex("fffffffd")
    with pytest.raises(BuildError) as caught:
        sct_list(b"\x00" * 65535)  # a maximal SCT fits its own prefix but not the list's
    assert caught.value.rule == "sct-list-length"


def test_a_non_bytes_argument_is_a_type_error() -> None:
    with pytest.raises(TypeError):
        sct_list("abcd")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        sct_list(b"ok", 7)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ct_poison(critical="yes")  # type: ignore[arg-type]


def test_cryptography_reads_the_poison_and_the_sct_list() -> None:
    sct_a, sct_b = _fake_sct(1), _fake_sct(2)
    der = _signed(_tbs(CONSTRAINTS, ct_poison(), sct_list(sct_a, sct_b), USAGE))
    cert = cx509.load_der_x509_certificate(der)
    poison = cert.extensions.get_extension_for_class(cx509.PrecertPoison)
    assert poison.critical is True
    listed = cert.extensions.get_extension_for_class(
        cx509.PrecertificateSignedCertificateTimestamps
    )
    assert listed.critical is False
    assert [bytes(s.log_id) for s in listed.value] == [bytes([1]) * 32, bytes([2]) * 32]
