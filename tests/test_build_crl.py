"""`asn1core.build.crl`: `TBSCertList`, entries, and the `CertificateList` wrapper (RFC 5280 §5.1).

Read back through asn1core's strict `parse_crl`, `encode_der`, and `cryptography` (which verifies the signature
over the builder's TBS octets and reads every entry). The structural expectations are the ASN.1 of
§5.1: version is an optional bare INTEGER (so *present* for v2), revokedCertificates is absent when empty,
crlExtensions is `[0] EXPLICIT`, and an entry's extensions are a bare SEQUENCE.
"""

from __future__ import annotations

import datetime

import pytest
from build_support import NOW, Signer, ec_signer
from cryptography import x509
from cryptography.x509.oid import CRLEntryExtensionOID

from asn1core import BuildError, decode, encode_der, parse_crl, validate_der
from asn1core.build import (
    algorithm_identifier,
    authority_key_identifier,
    certificate_issuer,
    certificate_list,
    crl_number,
    delta_crl_indicator,
    directory_name,
    general_names,
    invalidity_date,
    issuing_distribution_point,
    key_identifier_sha1,
    name,
    reason_code,
    revoked_entry,
    tbs_cert_list,
    uri,
)

ISSUER = name(("C", "US"), ("O", "Example"), ("CN", "Example CA"))
LATER = NOW + datetime.timedelta(days=7)


def _crl(signer: Signer, **overrides):  # type: ignore[no-untyped-def]
    fields = {
        "signature_algorithm": signer.algorithm,
        "issuer": ISSUER,
        "this_update": NOW,
        "next_update": LATER,
        "extensions": [
            crl_number(4),
            authority_key_identifier(key_identifier_sha1(signer.key_bits)),
        ],
    }
    fields.update(overrides)
    tbs = tbs_cert_list(**fields)  # type: ignore[arg-type]
    return tbs, certificate_list(tbs, fields["signature_algorithm"], signer.sign(tbs))  # type: ignore[arg-type]


def test_a_v2_crl_with_entries_is_read_and_verified_independently() -> None:
    signer = ec_signer()
    entries = [
        revoked_entry(
            0x1234,
            NOW,
            [reason_code("keyCompromise"), invalidity_date(NOW - datetime.timedelta(days=3))],
        ),
        revoked_entry(2**159 - 1, NOW),
        revoked_entry(7, NOW, [reason_code("certificateHold")]),
    ]
    tbs, der = _crl(signer, revoked=entries)
    node = validate_der(der)
    assert encode_der(node) == der
    parsed = parse_crl(der)
    assert parsed.version == 1  # the encoded value; 1 means v2
    assert parsed.tbs_cert_list == tbs
    assert parsed.revoked_serials == (0x1234, 2**159 - 1, 7)  # the order given: a CRL is not sorted
    assert parsed.revoked[0].reason_name == "keyCompromise"
    assert parsed.revoked[1].reason is None
    assert parsed.next_update == LATER
    crl = x509.load_der_x509_crl(der)
    assert crl.is_signature_valid(signer.key.public_key())
    assert crl.tbs_certlist_bytes == tbs
    assert [r.serial_number for r in crl] == [0x1234, 2**159 - 1, 7]
    first = crl[0]
    assert first.extensions.get_extension_for_class(x509.CRLReason).value.reason == (
        x509.ReasonFlags.key_compromise
    )
    assert first.extensions.get_extension_for_oid(CRLEntryExtensionOID.CRL_REASON).critical is False
    assert first.extensions.get_extension_for_class(
        x509.InvalidityDate
    ).value.invalidity_date_utc == (NOW - datetime.timedelta(days=3))
    assert crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 4
    assert crl.extensions.get_extension_for_class(x509.CRLNumber).critical is False


def test_the_extension_slots_are_the_two_different_shapes_of_5_1() -> None:
    signer = ec_signer()
    tbs, _ = _crl(signer, revoked=[revoked_entry(5, NOW, [reason_code("superseded")])])
    children = decode(tbs, der=True)[0].children
    # version INTEGER, signature, issuer, thisUpdate, nextUpdate, revokedCertificates, [0] crlExtensions
    assert [c.tag.number for c in children] == [2, 16, 16, 23, 23, 16, 0]
    assert children[-1].tag.constructed
    entry = children[5].children[0]
    assert [c.tag.number for c in entry.children] == [
        2,
        23,
        16,
    ]  # the entry extensions: a bare SEQUENCE


def test_no_revoked_certificates_means_the_field_is_absent() -> None:
    signer = ec_signer()
    tbs, der = _crl(signer)
    assert [c.tag.number for c in decode(tbs, der=True)[0].children] == [2, 16, 16, 23, 23, 0]
    assert parse_crl(der).revoked == ()
    assert len(x509.load_der_x509_crl(der)) == 0


def test_a_v1_crl_has_no_version_and_needs_the_der_profile() -> None:
    signer = ec_signer()
    tbs, der = _crl(
        signer, extensions=[], revoked=[revoked_entry(9, NOW, profile="der")], profile="der"
    )
    assert (
        decode(tbs, der=True)[0].children[0].tag.number == 16
    )  # no version INTEGER: the field is OPTIONAL
    assert parse_crl(der).version == 0
    assert x509.load_der_x509_crl(der).next_update_utc == LATER
    with pytest.raises(BuildError):
        _crl(signer, extensions=[], version=2, revoked=[revoked_entry(9, NOW)], profile="rfc5280")


def test_an_entry_with_extensions_makes_the_crl_v2() -> None:
    signer = ec_signer()
    tbs, _ = _crl(
        signer,
        extensions=[],
        revoked=[revoked_entry(9, NOW, [reason_code("superseded")])],
        profile="der",
    )
    assert decode(tbs, der=True)[0].children[0].raw == b"\x02\x01\x01"
    with pytest.raises(BuildError) as caught:
        _crl(
            signer,
            extensions=[],
            revoked=[revoked_entry(9, NOW, [reason_code("superseded")])],
            version=1,
            profile="der",
        )
    assert caught.value.rule == "version-extensions"


def test_times_follow_the_2049_2050_rule_for_every_date_in_the_crl() -> None:
    signer = ec_signer()
    far = datetime.datetime(2050, 6, 1, tzinfo=datetime.UTC)
    tbs, _ = _crl(signer, next_update=far, revoked=[revoked_entry(3, far)])
    children = decode(tbs, der=True)[0].children
    assert [children[3].tag.number, children[4].tag.number] == [23, 24]
    assert children[5].children[0].children[1].tag.number == 24


@pytest.mark.parametrize(
    ("overrides", "rule"),
    [
        ({"next_update": None}, "next-update"),
        ({"extensions": [authority_key_identifier(b"k")]}, "crl-extension-required"),
        ({"extensions": [crl_number(1)]}, "crl-extension-required"),
        ({"issuer": name()}, "issuer-empty"),
        (
            {"extensions": [crl_number(1, critical=True), authority_key_identifier(b"k")]},
            "extension-criticality",
        ),
        (
            {"extensions": [crl_number(1), crl_number(2), authority_key_identifier(b"k")]},
            "extension-duplicate",
        ),
        ({"version": 3}, "version"),
    ],
)
def test_profile_refusals(overrides: dict, rule: str) -> None:  # type: ignore[type-arg]
    with pytest.raises(BuildError) as caught:
        _crl(ec_signer(), **overrides)
    assert caught.value.rule == rule


@pytest.mark.parametrize(
    ("serial", "rule"),
    [(0, "serial-not-positive"), (-3, "serial-not-positive"), (2**159, "serial-too-long")],
)
def test_entry_serial_numbers_follow_the_certificate_rule(serial: int, rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        revoked_entry(serial, NOW)
    assert caught.value.rule == rule
    revoked_entry(serial, NOW, profile="der")


def test_an_entry_refuses_a_must_non_critical_flag_and_a_duplicate() -> None:
    with pytest.raises(BuildError) as caught:
        revoked_entry(5, NOW, [reason_code("superseded", critical=True)])
    assert caught.value.rule == "extension-criticality"
    with pytest.raises(BuildError):
        revoked_entry(5, NOW, [reason_code("superseded"), reason_code("keyCompromise")])


def test_an_indirect_crl_with_certificate_issuer_entries() -> None:
    signer = ec_signer()
    other = name(("CN", "Other CA"))
    entries = [
        revoked_entry(11, NOW, [certificate_issuer(directory_name(other))]),
        revoked_entry(12, NOW),
    ]
    idp = issuing_distribution_point(
        full_name=general_names(uri("http://crl.example/indirect.crl")), indirect_crl=True
    )
    _, der = _crl(
        signer,
        revoked=entries,
        extensions=[crl_number(1), authority_key_identifier(b"k"), idp],
    )
    parsed = parse_crl(der)
    assert parsed.revoked[0].extensions[0].critical is True  # 5.3.3: MUST be critical
    crl = x509.load_der_x509_crl(der)
    assert crl[0].extensions.get_extension_for_class(x509.CertificateIssuer).critical is True
    ext = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint)
    assert (ext.critical, ext.value.indirect_crl) == (True, True)


def test_a_delta_crl_carries_a_critical_indicator_and_the_remove_from_crl_reason() -> None:
    signer = ec_signer()
    _, der = _crl(
        signer,
        revoked=[revoked_entry(5, NOW, [reason_code("removeFromCRL")])],
        extensions=[crl_number(5), delta_crl_indicator(4), authority_key_identifier(b"k")],
    )
    crl = x509.load_der_x509_crl(der)
    delta = crl.extensions.get_extension_for_class(x509.DeltaCRLIndicator)
    assert (delta.critical, delta.value.crl_number) == (True, 4)
    assert (
        crl[0].extensions.get_extension_for_class(x509.CRLReason).value.reason
        == x509.ReasonFlags.remove_from_crl
    )


def test_the_signature_algorithm_must_match_the_tbs_field() -> None:
    signer = ec_signer()
    tbs, _ = _crl(signer)
    with pytest.raises(BuildError) as caught:
        certificate_list(tbs, algorithm_identifier((1, 2, 840, 10045, 4, 3, 3)), b"\x01")
    assert caught.value.rule == "signature-algorithm-mismatch"
    # The check skips the optional version INTEGER that precedes the signature field.
    certificate_list(tbs, signer.algorithm, b"\x01")


def test_bad_arguments_are_refused() -> None:
    signer = ec_signer()
    with pytest.raises(BuildError):
        _crl(signer, revoked=[b"\x02\x01\x01"])
    with pytest.raises(BuildError):
        _crl(signer, issuer=b"\x04\x00")
    with pytest.raises(TypeError):
        _crl(signer, extensions=[b"raw"])
    with pytest.raises(ValueError, match="profile"):
        _crl(signer, profile="x")
