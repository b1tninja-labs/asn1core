"""`asn1core.build.certificate`: `TBSCertificate`, `Certificate` and the RFC 9925 unsigned certificate.

Each certificate is signed by the test (the builder never signs), then read back three ways: through
asn1core's strict reader (`validate_der`, `parse_certificate`), through `cryptography` as an independent
implementation (which also verifies the signature over the bytes the builder returned), and through
`encode_der` to prove the tree re-serialises to the stored octets. The rules each test names come from RFC
5280 §4.1, §4.2 and RFC 9925; the profile refusals are checked one by one against the sentence they
implement.
"""

from __future__ import annotations

import datetime
from typing import Any

import pytest
from build_support import (
    ECDSA_SHA256,
    NOW,
    SECP256R1,
    YEAR,
    Signer,
    ec_signer,
    ed_signer,
    rsa_signer,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from asn1core import (
    BuildError,
    decode,
    encode_der,
    parse_certificate,
    signed_document_parts,
    validate_der,
)
from asn1core.build import (
    ANY_POLICY,
    ID_AD_CA_ISSUERS,
    ID_AD_OCSP,
    ID_ALG_UNSIGNED,
    ExtensionSpec,
    access_description,
    algorithm_identifier,
    authority_info_access,
    authority_key_identifier,
    basic_constraints,
    certificate,
    certificate_policies,
    crl_distribution_points,
    directory_name,
    distribution_point,
    dns_name,
    extended_key_usage,
    extension,
    freshest_crl,
    general_names,
    inhibit_any_policy,
    ip_address,
    issuer_alt_name,
    key_identifier_sha1,
    key_usage,
    name,
    name_constraints,
    no_rev_avail,
    null,
    policy_constraints,
    policy_information,
    policy_mappings,
    rfc822_name,
    subject_alt_name,
    subject_key_identifier,
    tbs_certificate,
    unsigned_certificate,
    unsigned_issuer,
    unsigned_tbs_certificate,
    uri,
)

CA_NAME = name(("C", "US"), ("O", "Example"), ("CN", "Example Root CA"))
EE_NAME = name(("C", "US"), ("CN", "www.example.com"))
SERVER_AUTH = (1, 3, 6, 1, 5, 5, 7, 3, 1)


def _ca(signer: Signer, **overrides):  # type: ignore[no-untyped-def]
    fields = {
        "serial": 1,
        "signature_algorithm": signer.algorithm,
        "issuer": CA_NAME,
        "not_before": NOW,
        "not_after": NOW + 10 * YEAR,
        "subject": CA_NAME,
        "subject_public_key_info": signer.spki,
        "extensions": [
            basic_constraints(True, 1),
            key_usage("keyCertSign", "cRLSign"),
            subject_key_identifier(key_identifier_sha1(signer.key_bits)),
        ],
    }
    fields.update(overrides)
    tbs = tbs_certificate(**fields)  # type: ignore[arg-type]
    return tbs, certificate(tbs, fields["signature_algorithm"], signer.sign(tbs))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "maker", [ec_signer, rsa_signer, ed_signer], ids=["ecdsa", "rsa", "ed25519"]
)
def test_a_self_signed_ca_is_read_and_verified_by_an_independent_implementation(maker) -> None:  # type: ignore[no-untyped-def]
    signer = maker()
    tbs, der = _ca(signer)
    # asn1core's own strict reader.
    node = validate_der(der)
    parsed = parse_certificate(der)
    assert parsed.defects == ()
    assert parsed.version == 2
    assert parsed.serial == 1
    assert parsed.tbs_certificate == tbs
    assert parsed.signature_algorithm_raw == signer.algorithm
    assert encode_der(node) == der
    parts = signed_document_parts(der)
    assert parts.to_be_signed == tbs
    # cryptography: parses it and verifies the signature over the very octets the builder returned.
    cert = x509.load_der_x509_certificate(der)
    cert.verify_directly_issued_by(cert)
    assert cert.version == x509.Version.v3
    assert cert.serial_number == 1
    assert cert.subject.rfc4514_string() == "CN=Example Root CA,O=Example,C=US"
    assert cert.not_valid_before_utc == NOW
    assert cert.tbs_certificate_bytes == tbs
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert (bc.critical, bc.value.ca, bc.value.path_length) == (True, True, 1)
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert (ku.critical, ku.value.key_cert_sign, ku.value.crl_sign) == (True, True, True)
    assert ku.value.digital_signature is False


def test_a_leaf_with_every_common_extension_loads_in_cryptography() -> None:
    ca, leaf = ec_signer(), rsa_signer()
    ca_ski = key_identifier_sha1(ca.key_bits)
    tbs = tbs_certificate(
        serial=2**159 - 1,  # 20 octets: the largest a conforming CA may use
        signature_algorithm=ca.algorithm,
        issuer=CA_NAME,
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=EE_NAME,
        subject_public_key_info=leaf.spki,
        extensions=[
            basic_constraints(False),
            key_usage("digitalSignature", "keyEncipherment"),
            extended_key_usage(SERVER_AUTH, (1, 3, 6, 1, 5, 5, 7, 3, 2)),
            subject_key_identifier(key_identifier_sha1(leaf.key_bits)),
            authority_key_identifier(ca_ski),
            subject_alt_name(
                dns_name("www.example.com"),
                dns_name("*.example.net"),
                rfc822_name("admin@example.com"),
                ip_address("192.0.2.7"),
                ip_address("2001:db8::7"),
                uri("https://www.example.com/"),
                directory_name(name(("CN", "alt"))),
            ),
            issuer_alt_name(dns_name("ca.example.com")),
            crl_distribution_points(
                distribution_point(full_name=general_names(uri("http://crl.example.com/ca.crl")))
            ),
            authority_info_access(
                access_description((1, 3, 6, 1, 5, 5, 7, 48, 1), uri("http://ocsp.example.com/")),
                access_description(
                    (1, 3, 6, 1, 5, 5, 7, 48, 2), uri("http://ca.example.com/ca.cer")
                ),
            ),
            certificate_policies(
                policy_information("2.23.140.1.2.1", cps_uri="https://example.com/cps")
            ),
        ],
    )
    der = certificate(tbs, ca.algorithm, ca.sign(tbs))
    validate_der(der)
    assert parse_certificate(der).defects == ()
    cert = x509.load_der_x509_certificate(der)
    assert cert.serial_number == 2**159 - 1
    # The issuer is not a certificate in this test, so check the signature against its key directly.
    assert isinstance(ca.key, ec.EllipticCurvePrivateKey)
    ca.key.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256())
    )
    exts = cert.extensions
    san = exts.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["www.example.com", "*.example.net"]
    assert san.get_values_for_type(x509.RFC822Name) == ["admin@example.com"]
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["192.0.2.7", "2001:db8::7"]
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == ["https://www.example.com/"]
    assert (
        exts.get_extension_for_class(x509.ExtendedKeyUsage).value._usages[0]
        == ExtendedKeyUsageOID.SERVER_AUTH
    )
    assert exts.get_extension_for_class(x509.BasicConstraints).critical is False
    assert exts.get_extension_for_class(x509.KeyUsage).value.key_encipherment is True
    assert exts.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier == ca_ski
    assert exts.get_extension_for_class(x509.IssuerAlternativeName).critical is False
    dp = exts.get_extension_for_class(x509.CRLDistributionPoints).value[0]
    assert dp.full_name is not None
    assert dp.full_name[0].value == "http://crl.example.com/ca.crl"
    aia = exts.get_extension_for_class(x509.AuthorityInformationAccess).value
    assert [d.access_location.value for d in aia] == [
        "http://ocsp.example.com/",
        "http://ca.example.com/ca.cer",
    ]
    policy = exts.get_extension_for_class(x509.CertificatePolicies).value[0]
    assert policy.policy_identifier.dotted_string == "2.23.140.1.2.1"


def test_a_ca_with_the_constraint_extensions_loads_in_cryptography() -> None:
    signer = ec_signer()
    _, der = _ca(
        signer,
        extensions=[
            basic_constraints(True),
            key_usage("keyCertSign"),
            subject_key_identifier(b"\x01" * 20),
            name_constraints(
                [dns_name("example.com", constraint=True)],
                [rfc822_name(".bad.example", constraint=True)],
            ),
            policy_mappings(("1.2.3", "1.2.4")),
            policy_constraints(0, 1),
            inhibit_any_policy(2),
            certificate_policies(policy_information(ANY_POLICY)),
        ],
    )
    cert = x509.load_der_x509_certificate(der)
    exts = cert.extensions
    nc = exts.get_extension_for_class(x509.NameConstraints)
    assert nc.critical is True
    assert nc.value.permitted_subtrees is not None
    assert [n.value for n in nc.value.permitted_subtrees] == ["example.com"]
    assert exts.get_extension_for_class(x509.PolicyConstraints).value.require_explicit_policy == 0
    assert exts.get_extension_for_class(x509.InhibitAnyPolicy).value.skip_certs == 2
    assert exts.get_extension_for_oid(x509.ObjectIdentifier("2.5.29.33")).critical is True
    parse_certificate(der)


# -- version, serial, validity ------------------------------------------------------------------


def test_version_1_is_absent_and_versions_2_and_3_are_explicit() -> None:
    signer = ec_signer()
    common = {
        "serial": 5,
        "signature_algorithm": signer.algorithm,
        "issuer": CA_NAME,
        "not_before": NOW,
        "not_after": NOW + YEAR,
        "subject": EE_NAME,
        "subject_public_key_info": signer.spki,
    }
    v1 = tbs_certificate(**common)  # type: ignore[arg-type]
    v2 = tbs_certificate(**common, version=2, profile="der")  # type: ignore[arg-type]
    v3 = tbs_certificate(**common, version=3)  # type: ignore[arg-type]
    first = [decode(t, der=True)[0].children[0].raw for t in (v1, v2, v3)]
    assert (
        first[0] == b"\x02\x01\x05"
    )  # serialNumber first: X.690 11.5, the DEFAULT version is omitted
    assert first[1].hex() == "a003020101"
    assert first[2].hex() == "a003020102"
    parsed = [parse_certificate(certificate(t, signer.algorithm, b"\x01")) for t in (v1, v2, v3)]
    assert [p.version for p in parsed] == [0, 1, 2]
    assert (
        x509.load_der_x509_certificate(certificate(v1, signer.algorithm, b"\x01")).version
        == x509.Version.v1
    )


def test_the_version_follows_the_extensions_and_unique_ids_when_unspecified() -> None:
    signer = ec_signer()
    base = {
        "serial": 5,
        "signature_algorithm": signer.algorithm,
        "issuer": CA_NAME,
        "not_before": NOW,
        "not_after": NOW + YEAR,
        "subject": EE_NAME,
        "subject_public_key_info": signer.spki,
    }

    def version_of(**more) -> int:  # type: ignore[no-untyped-def]
        tbs = tbs_certificate(**base, **more, profile="der")  # type: ignore[arg-type]
        return parse_certificate(certificate(tbs, signer.algorithm, b"\x01")).version

    assert version_of() == 0
    assert version_of(extensions=[basic_constraints(False)]) == 2
    assert version_of(issuer_unique_id=(b"\xa5", 0)) == 1


def test_unique_ids_are_implicit_bit_strings_after_the_key() -> None:
    signer = ec_signer()
    tbs = tbs_certificate(
        serial=5,
        signature_algorithm=signer.algorithm,
        issuer=CA_NAME,
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=EE_NAME,
        subject_public_key_info=signer.spki,
        issuer_unique_id=(b"\xa5\x80", 3),
        subject_unique_id=(b"\x01", 0),
        extensions=[basic_constraints(False)],
        profile="der",
    )
    tags = [(c.tag.tag_class.name, c.tag.number) for c in decode(tbs, der=True)[0].children]
    assert tags[-3:] == [("context", 1), ("context", 2), ("context", 3)]
    assert parse_certificate(certificate(tbs, signer.algorithm, b"\x01")).version == 2


@pytest.mark.parametrize(
    ("serial", "rule"),
    [(0, "serial-not-positive"), (-1, "serial-not-positive"), (2**159, "serial-too-long")],
)
def test_serial_numbers_rfc_5280_4_1_2_2(serial: int, rule: str) -> None:
    signer = ec_signer()
    with pytest.raises(BuildError) as caught:
        _ca(signer, serial=serial)
    assert caught.value.rule == rule


def test_the_largest_serial_is_20_octets_and_the_der_profile_lifts_the_limit() -> None:
    signer = ec_signer()
    _ca(signer, serial=2**159 - 1)
    _ca(signer, serial=2**200, profile="der")
    _ca(signer, serial=-5, profile="der")


def test_validity_uses_utctime_through_2049_and_generalizedtime_after() -> None:
    signer = ec_signer()
    far = datetime.datetime(2050, 1, 1, tzinfo=datetime.UTC)
    tbs, der = _ca(signer, not_after=far)
    validity = decode(tbs, der=True)[0].children[4]  # version, serial, signature, issuer, validity
    assert [c.tag.number for c in validity.children] == [23, 24]
    cert = x509.load_der_x509_certificate(der)
    assert cert.not_valid_after_utc == far
    _, der = _ca(signer, not_after=datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=datetime.UTC))
    assert parse_certificate(der).validity.not_after.year == 9999


def test_a_pre_encoded_time_must_make_the_same_choice_under_the_profile() -> None:
    signer = ec_signer()
    wrong = b"\x18\x0f20261113120000Z"  # GeneralizedTime for a 2026 date
    with pytest.raises(BuildError) as caught:
        _ca(signer, not_before=wrong)
    assert caught.value.rule == "time-choice"
    _ca(signer, not_before=wrong, profile="der")
    with pytest.raises(BuildError):
        _ca(signer, not_before=b"\x04\x01x", profile="der")  # not a Time


# -- profile rules ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "rule"),
    [
        ({"issuer": name()}, "issuer-empty"),
        ({"issuer_unique_id": (b"\x01", 0), "version": 3}, "unique-id-forbidden"),
        ({"version": 2}, "version-extensions"),
        ({"version": 4}, "version"),
        (
            {"extensions": [basic_constraints(True), basic_constraints(False)]},
            "extension-duplicate",
        ),
        ({"extensions": [subject_key_identifier(b"k", critical=True)]}, "extension-criticality"),
        (
            {"extensions": [basic_constraints(False), key_usage("keyCertSign")]},
            "key-cert-sign-without-ca",
        ),
        (
            {
                "extensions": [
                    basic_constraints(True, 1),
                    key_usage("digitalSignature"),
                    subject_key_identifier(b"k"),
                ]
            },
            "path-len-without-key-cert-sign",
        ),
        (
            {"extensions": [basic_constraints(True), key_usage("keyCertSign")]},
            "ca-needs-ski",
        ),
        (
            {"extensions": [basic_constraints(True), subject_key_identifier(b"k")]},
            "ca-needs-key-usage",
        ),
        (
            {
                "extensions": [
                    basic_constraints(True, critical=False),
                    key_usage("keyCertSign"),
                    subject_key_identifier(b"k"),
                ]
            },
            "ca-bc-critical",
        ),
        ({"subject": name()}, "empty-subject"),
        (
            {"subject": name(), "extensions": [subject_alt_name(dns_name("a.example"))]},
            "empty-subject-san-critical",
        ),
    ],
)
def test_profile_refusals_name_the_sentence_they_implement(overrides: dict, rule: str) -> None:  # type: ignore[type-arg]
    signer = ec_signer()
    with pytest.raises(BuildError) as caught:
        _ca(signer, **overrides)
    assert caught.value.rule == rule


def test_an_empty_subject_is_fine_with_a_critical_san() -> None:
    signer = ec_signer()
    _, der = _ca(
        signer,
        subject=name(),
        extensions=[subject_alt_name(rfc822_name("device@example.com"), critical=True)],
    )
    cert = x509.load_der_x509_certificate(der)
    assert len(cert.subject) == 0
    assert cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).critical is True
    parse_certificate(der)


def test_the_der_profile_builds_every_one_of_those_certificates() -> None:
    signer = ec_signer()
    for overrides in (
        {"issuer": name()},
        {"extensions": [basic_constraints(True), basic_constraints(False)]},
        {"extensions": [basic_constraints(False), key_usage("keyCertSign")]},
        {"subject": name()},
        {"extensions": [subject_key_identifier(b"k", critical=True)]},
    ):
        _ca(signer, profile="der", **overrides)


def test_the_signature_algorithm_must_match_the_tbs_field() -> None:
    signer = ec_signer()
    tbs, _ = _ca(signer)
    other = algorithm_identifier((1, 2, 840, 10045, 4, 3, 3))  # ecdsa-with-SHA384
    with pytest.raises(BuildError) as caught:
        certificate(tbs, other, b"\x01")
    assert caught.value.rule == "signature-algorithm-mismatch"  # RFC 5280 4.1.2.3
    # Parameters count: NULL where the TBS has none is a different AlgorithmIdentifier.
    with pytest.raises(BuildError):
        certificate(tbs, algorithm_identifier((1, 2, 840, 10045, 4, 3, 2), null()), b"\x01")


def test_bad_fields_are_refused_where_they_enter() -> None:
    signer = ec_signer()
    for field, bad in (
        ("signature_algorithm", b"\x30\x00"),
        ("signature_algorithm", b"\x02\x01\x01"),
        ("issuer", b"\x31\x00"),
        ("subject", b"\x30\x01"),
        ("subject_public_key_info", b"\x04\x00"),
    ):
        with pytest.raises(BuildError):
            _ca(signer, **{field: bad})
    with pytest.raises(TypeError):
        _ca(signer, extensions=[b"raw"])
    with pytest.raises(ValueError, match="profile"):
        _ca(signer, profile="lax")


def test_an_extension_the_builder_has_no_type_for_goes_through_extension() -> None:
    signer = ec_signer()
    poison = extension("1.3.6.1.4.1.11129.2.4.3", b"\x05\x00", critical=True)
    _, der = _ca(
        signer,
        extensions=[
            basic_constraints(True),
            key_usage("keyCertSign"),
            subject_key_identifier(b"k"),
            poison,
        ],
    )
    parsed = parse_certificate(der)
    assert [e.critical for e in parsed.extensions][-1] is True
    assert parsed.unrecognised_critical[0].dotted_oid == "1.3.6.1.4.1.11129.2.4.3"
    x509.load_der_x509_certificate(der)


def test_key_helpers_agree_with_cryptography() -> None:
    for maker in (ec_signer, rsa_signer, ed_signer):
        signer = maker()
        assert signer.spki == signer.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )


def test_the_ec_key_helper_names_the_curve_by_oid() -> None:
    assert SECP256R1 == (1, 2, 840, 10045, 3, 1, 7)
    assert ECDSA_SHA256.hex() == "300a06082a8648ce3d040302"


# -- RFC 9925: unsigned certificates ------------------------------------------------------------


def _unsigned(**overrides: Any) -> tuple[bytes, bytes]:
    signer = ec_signer()
    fields = {
        "serial": 7,
        "not_before": NOW,
        "not_after": NOW + YEAR,
        "subject": name(("CN", "device")),
        "subject_public_key_info": signer.spki,
    }
    fields.update(overrides)
    tbs = unsigned_tbs_certificate(**fields)  # type: ignore[arg-type]
    return tbs, unsigned_certificate(tbs)


def test_the_unsigned_certificate_has_the_exact_structure_of_rfc_9925_3_1() -> None:
    _, der = _unsigned()
    # id-alg-unsigned = 1.3.6.1.5.5.7.6.36, parameters absent; signatureValue a BIT STRING of length zero.
    assert ID_ALG_UNSIGNED == (1, 3, 6, 1, 5, 5, 7, 6, 36)
    assert der.endswith(bytes.fromhex("300a06082b0601050507062403" + "0100"))
    top = decode(der, der=True)[0]
    assert top.children[1].raw == top.children[0].children[1].raw  # signature == signatureAlgorithm
    assert top.children[2].payload == b"\x00"


def test_the_unsigned_certificate_is_read_by_asn1core_and_by_cryptography() -> None:
    tbs, der = _unsigned()
    validate_der(der)
    parts = signed_document_parts(der)
    assert parts.signature_value == b""  # a zero-length signature does not crash the splitter
    assert parts.to_be_signed == tbs
    parsed = parse_certificate(der)
    assert parsed.signature_algorithm == ID_ALG_UNSIGNED
    assert parsed.signature_value == b""
    assert parsed.issuer.rfc4514() == "1.3.6.1.5.5.7.25.1="
    cert = x509.load_der_x509_certificate(der)
    assert cert.signature_algorithm_oid.dotted_string == "1.3.6.1.5.5.7.6.36"
    assert cert.signature == b""
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "device"


def test_the_placeholder_issuer_is_the_default_and_the_subject_may_stand_in() -> None:
    subject = name(("CN", "device"))
    tbs_default, _ = _unsigned()
    tbs_self, _ = _unsigned(issuer=subject)
    assert unsigned_issuer() in tbs_default
    assert unsigned_issuer() not in tbs_self


def test_an_unsigned_certificate_refuses_the_issuer_describing_extensions() -> None:
    for spec in (authority_key_identifier(b"k"), issuer_alt_name(dns_name("ca.example"))):
        with pytest.raises(BuildError) as caught:
            _unsigned(extensions=[spec])
        assert caught.value.rule == "unsigned-issuer-extension"


def test_an_unsigned_end_entity_may_carry_the_subject_extensions() -> None:
    _, der = _unsigned(extensions=[basic_constraints(False), key_usage("digitalSignature")])
    assert len(parse_certificate(der).extensions) == 2
    _, der = _unsigned(
        extensions=[basic_constraints(True), key_usage("keyCertSign"), subject_key_identifier(b"k")]
    )
    x509.load_der_x509_certificate(der)


def test_unsigned_certificate_wraps_only_an_unsigned_tbs() -> None:
    tbs, _ = _ca(ec_signer())
    with pytest.raises(BuildError) as caught:
        unsigned_certificate(tbs)
    assert caught.value.rule == "not-unsigned"
    with pytest.raises(BuildError):
        unsigned_certificate(b"\x30\x00")


def test_a_signed_certificate_cannot_pass_for_unsigned_and_the_reverse() -> None:
    signer = ec_signer()
    tbs, _ = _ca(signer)
    with pytest.raises(BuildError):
        certificate(tbs, algorithm_identifier(ID_ALG_UNSIGNED), b"")
    utbs, _ = _unsigned()
    assert certificate(utbs, algorithm_identifier(ID_ALG_UNSIGNED), b"") == unsigned_certificate(
        utbs
    )


# -- RFC 9608: noRevAvail -----------------------------------------------------------------------


def test_no_rev_avail_is_a_null_value_under_oid_2_5_29_56_and_never_critical() -> None:
    spec = no_rev_avail()
    # RFC 9608 2: "syntax NULL (i.e. '0500'H is the DER encoding)", "criticality MUST be FALSE".
    assert spec.value == b"\x05\x00"
    assert spec.oid == (2, 5, 29, 56)
    assert spec.encode().hex() == "30090603551d3804" + "0205" + "00"
    assert no_rev_avail(critical=True).mandate_problem() is not None


def test_a_leaf_with_no_rev_avail_loads_in_cryptography() -> None:
    _, der = _ca(
        ec_signer(),
        subject=EE_NAME,
        extensions=[basic_constraints(False), no_rev_avail()],
    )
    cert = x509.load_der_x509_certificate(der)
    assert (
        cert.extensions.get_extension_for_oid(x509.ObjectIdentifier("2.5.29.56")).critical is False
    )
    assert [e.dotted_oid for e in parse_certificate(der).extensions] == ["2.5.29.19", "2.5.29.56"]


@pytest.mark.parametrize(
    ("extensions", "rule"),
    [
        (
            [basic_constraints(True), key_usage("keyCertSign"), subject_key_identifier(b"k")],
            "no-rev-avail-ca",
        ),
        (
            [
                crl_distribution_points(
                    distribution_point(full_name=general_names(uri("http://c.example/c")))
                )
            ],
            "no-rev-avail-with-revocation-source",
        ),
        (
            [freshest_crl(distribution_point(full_name=general_names(uri("http://c.example/d"))))],
            "no-rev-avail-with-revocation-source",
        ),
        (
            [authority_info_access(access_description(ID_AD_OCSP, uri("http://o.example/")))],
            "no-rev-avail-with-revocation-source",
        ),
    ],
)
def test_no_rev_avail_excludes_what_points_at_revocation_information(
    extensions: list[ExtensionSpec], rule: str
) -> None:
    with pytest.raises(BuildError) as caught:
        _ca(ec_signer(), subject=EE_NAME, extensions=[*extensions, no_rev_avail()])
    assert caught.value.rule == rule
    _ca(ec_signer(), subject=EE_NAME, extensions=[*extensions, no_rev_avail()], profile="der")


def test_no_rev_avail_allows_an_authority_info_access_without_ocsp() -> None:
    aia = authority_info_access(
        access_description(ID_AD_CA_ISSUERS, uri("http://a.example/ca.cer"))
    )
    _ca(ec_signer(), subject=EE_NAME, extensions=[aia, no_rev_avail()])
