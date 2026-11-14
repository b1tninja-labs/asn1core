"""`asn1core.build.extensions`: the `critical` DEFAULT, the RFC 5280 extension values, the mandates.

Byte vectors are written out from the ASN.1 of RFC 5280 A.2 and the encoding rules; the typed readers in
`asn1core.extensions` (written separately, from the same RFC) read each value back, which is what makes
the pair a check and not a mirror.
"""

from __future__ import annotations

import datetime

import pytest

from asn1core import BuildError, Extension, decode, parse_extensions
from asn1core.build import (
    ANY_POLICY,
    ID_AD_CA_ISSUERS,
    ID_AD_OCSP,
    ExtensionSpec,
    access_description,
    attribute,
    authority_info_access,
    authority_key_identifier,
    basic_constraints,
    certificate_issuer,
    certificate_policies,
    crl_distribution_points,
    crl_number,
    delta_crl_indicator,
    directory_name,
    distribution_point,
    dns_name,
    extended_key_usage,
    extension,
    freshest_crl,
    general_names,
    inhibit_any_policy,
    invalidity_date,
    issuer_alt_name,
    issuing_distribution_point,
    key_identifier_sha1,
    key_usage,
    name,
    name_constraints,
    policy_constraints,
    policy_information,
    policy_mappings,
    rdn,
    reason_code,
    rfc822_name,
    sequence,
    subject_alt_name,
    subject_info_access,
    subject_key_identifier,
    uri,
)
from asn1core.extensions import (
    decode_extension,
    parse_access_descriptions,
    parse_authority_key_identifier,
    parse_basic_constraints,
    parse_certificate_issuer,
    parse_crl_distribution_points,
    parse_crl_number,
    parse_delta_crl_indicator,
    parse_extended_key_usage,
    parse_inhibit_any_policy,
    parse_issuing_distribution_point,
    parse_key_usage,
    parse_name_constraints,
    parse_policy_constraints,
    parse_policy_mappings,
)

SERVER_AUTH = (1, 3, 6, 1, 5, 5, 7, 3, 1)


def _read(*specs: ExtensionSpec) -> tuple[Extension, ...]:
    node, _ = decode(sequence(*(spec.encode() for spec in specs)), der=True)
    return parse_extensions(node)


# -- the critical field -------------------------------------------------------------------------


def test_a_non_critical_extension_has_two_fields_and_a_critical_one_has_three() -> None:
    plain = extension("2.5.29.19", sequence(), critical=False).encode()
    flagged = extension("2.5.29.19", sequence(), critical=True).encode()
    assert plain.hex() == "30090603551d1304023000"
    assert flagged.hex() == "300c0603551d130101ff04023000"
    assert len(decode(plain, der=True)[0].children) == 2
    assert len(decode(flagged, der=True)[0].children) == 3


def test_critical_is_required_and_has_no_default() -> None:
    with pytest.raises(TypeError):
        extension("2.5.29.19", sequence())  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        extension("2.5.29.19", sequence(), critical=1)  # type: ignore[arg-type]


def test_the_extension_value_must_be_one_canonical_element() -> None:
    for bad in (b"", b"\x30\x00\x00", bytes.fromhex("3106020105020101"), b"\x02\x02\x00\x05"):
        with pytest.raises(BuildError) as caught:
            extension("1.2.3", bad, critical=False)
        assert caught.value.rule == "extension-value"


def test_every_typed_builder_writes_only_the_canonical_critical_spelling() -> None:
    specs = [
        basic_constraints(True),
        basic_constraints(False),
        key_usage("digitalSignature"),
        key_usage("digitalSignature", critical=False),
        subject_key_identifier(b"\x01"),
        name_constraints([dns_name("example.com", constraint=True)]),
        crl_number(1),
    ]
    for read in _read(*specs):
        assert read.critical in (True, False)
    for spec in specs:
        node, _ = decode(spec.encode(), der=True)
        flag = [c for c in node.children if c.tag.number == 1 and not c.tag.constructed]
        assert all(c.payload == b"\xff" for c in flag)  # an explicit FALSE is never written


# -- byte vectors, by hand ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "encoded"),
    [
        (basic_constraints(True), "300f0603551d130101ff040530030101ff"),
        (basic_constraints(False), "30090603551d1304023000"),
        (basic_constraints(True, 0), "30120603551d130101ff04083006" + "0101ff020100"),
        (key_usage("keyCertSign", "cRLSign"), "300e0603551d0f0101ff040403020106"),
        (key_usage("digitalSignature", critical=False), "300b0603551d0f040403020780"),
        (extended_key_usage(SERVER_AUTH), "30130603551d25040c300a06082b06010505070301"),
        (subject_key_identifier(bytes.fromhex("01020304")), "300d0603551d0e0406040401020304"),
        (
            authority_key_identifier(bytes.fromhex("01020304")),
            "300f0603551d230408" + "30068004" + "01020304",
        ),
        (
            # GeneralSubtree { dNSName } inside [0] permittedSubtrees inside NameConstraints.
            name_constraints([dns_name("example.com", constraint=True)]),
            "301d" + "0603551d1e" + "0101ff" + "0413" + "3011a00f300d820b6578616d706c652e636f6d",
        ),
        (policy_constraints(0), "300f0603551d240101ff04053003800100"),
        (policy_constraints(None, 2), "300f0603551d240101ff04053003810102"),
        (inhibit_any_policy(0), "300d0603551d360101ff0403020100"),
        (crl_number(3), "300a0603551d140403020103"),
        (delta_crl_indicator(2), "300d0603551d1b0101ff0403020102"),
        (reason_code("keyCompromise"), "300a0603551d150403" + "0a0101"),
        (reason_code(0), "300a0603551d150403" + "0a0100"),
        (
            certificate_issuer(rfc822_name("a@b.cc")),
            "3014" + "0603551d1d" + "0101ff" + "040a" + "3008" + "81066140622e6363",
        ),
    ],
)
def test_extension_vectors(spec: ExtensionSpec, encoded: str) -> None:
    assert spec.encode().hex() == encoded


def test_certificate_policies_any_policy_vector() -> None:
    spec = certificate_policies(policy_information(ANY_POLICY))
    # PolicyInformation { OID 2.5.29.32.0 } inside CertificatePolicies.
    assert spec.value.hex() == "3008" + "3006" + "0604" + "551d2000"
    assert _read(spec)[0].critical is False


def test_policy_information_with_a_cps_pointer() -> None:
    value = policy_information("1.2.3.4", cps_uri="https://example.com/cps")
    node, _ = decode(value, der=True)
    assert len(node.children) == 2  # identifier and the qualifiers SEQUENCE
    qualifiers = node.children[1].children[0]
    assert qualifiers.children[0].payload == bytes.fromhex("2b06010505070201")  # id-qt-cps
    assert qualifiers.children[1].payload == b"https://example.com/cps"


def test_key_identifier_method_1_is_sha1_of_the_key_bits() -> None:
    # RFC 5280 4.2.1.2 (1): SHA-1 of the BIT STRING value without tag, length and unused-bits octet.
    import hashlib

    assert key_identifier_sha1(b"abc") == hashlib.sha1(b"abc").digest()  # noqa: S324


# -- reader round trips -------------------------------------------------------------------------


def test_the_readers_agree_with_the_builders() -> None:
    cert_issuer = name(("CN", "ca"))
    read = _read(
        basic_constraints(True, 3),
        key_usage("digitalSignature", "keyCertSign", "decipherOnly"),
        extended_key_usage(SERVER_AUTH, (1, 3, 6, 1, 5, 5, 7, 3, 2)),
        authority_key_identifier(
            b"\x0a\x0b", issuer=general_names(directory_name(cert_issuer)), serial=0x1234
        ),
        name_constraints(
            [dns_name("example.com", constraint=True)],
            [rfc822_name(".bad.example", constraint=True)],
        ),
        policy_constraints(1, 2),
        inhibit_any_policy(3),
        policy_mappings(("1.2.3", "1.2.4")),
    )
    values = {e.dotted_oid: e.value for e in read}
    bc = parse_basic_constraints(values["2.5.29.19"])
    assert (bc.ca, bc.path_len) == (True, 3)
    assert parse_key_usage(values["2.5.29.15"]).names == (
        "digitalSignature",
        "keyCertSign",
        "decipherOnly",
    )
    assert parse_extended_key_usage(values["2.5.29.37"]) == (
        SERVER_AUTH,
        (1, 3, 6, 1, 5, 5, 7, 3, 2),
    )
    aki = parse_authority_key_identifier(values["2.5.29.35"])
    assert aki.key_identifier == b"\x0a\x0b"
    assert aki.authority_cert_serial == 0x1234
    assert aki.issuer_and_serial_agree
    nc = parse_name_constraints(values["2.5.29.30"])
    assert nc.permitted is not None
    assert nc.excluded is not None
    assert [g.base.value for g in nc.permitted] == ["example.com"]
    assert [g.base.value for g in nc.excluded] == [".bad.example"]
    pc = parse_policy_constraints(values["2.5.29.36"])
    assert (pc.require_explicit_policy, pc.inhibit_policy_mapping) == (1, 2)
    assert parse_inhibit_any_policy(values["2.5.29.54"]) == 3
    mapping = parse_policy_mappings(values["2.5.29.33"])
    assert (mapping[0].issuer_domain_policy, mapping[0].subject_domain_policy) == (
        (1, 2, 3),
        (1, 2, 4),
    )
    for entry in read:
        assert decode_extension(entry) is not None


def test_crl_distribution_points_and_freshest_crl_read_back() -> None:
    full = distribution_point(full_name=general_names(uri("http://crl.example/ca.crl")))
    relative = distribution_point(
        relative_name=rdn(attribute("CN", "partition")),
        crl_issuer=general_names(directory_name(name(("CN", "ca")))),
        reasons=["keyCompromise", "cACompromise"],
    )
    spec = crl_distribution_points(full, relative)
    points = parse_crl_distribution_points(spec.value)
    assert points[0].full_name is not None
    assert points[0].full_name[0].value == "http://crl.example/ca.crl"
    assert points[1].relative_name is not None
    assert points[1].reasons == frozenset({"keyCompromise", "cACompromise"})
    assert points[1].crl_issuer is not None
    delta = freshest_crl(full)
    assert parse_crl_distribution_points(delta.value)[0].full_name is not None


def test_distribution_point_shapes_are_the_rfc_5280_4_2_1_13_ones() -> None:
    # distributionPoint [0] is EXPLICIT around the CHOICE; fullName [0] is an implicit GeneralNames.
    dp = distribution_point(full_name=general_names(uri("http://a.example/x")))
    link = b"http://a.example/x"  # 18 octets
    assert dp == (
        b"\x30\x18"  # DistributionPoint
        + b"\xa0\x16"  # distributionPoint [0] EXPLICIT
        + b"\xa0\x14"  # fullName [0] IMPLICIT GeneralNames
        + b"\x86\x12"  # uniformResourceIdentifier [6]
        + link
    )
    node, _ = decode(dp, der=True)
    assert node.children[0].tag.number == 0
    assert node.children[0].tag.constructed
    assert node.children[0].children[0].tag.number == 0  # fullName
    for bad in (
        {},  # neither distributionPoint nor cRLIssuer
        {"reasons": ["keyCompromise"]},  # "MUST NOT consist of only the reasons field"
        {
            "full_name": general_names(uri("http://a.example/x")),
            "relative_name": rdn(attribute("CN", "x")),
        },
    ):
        with pytest.raises(BuildError):
            distribution_point(**bad)


def test_issuing_distribution_point_flags_are_implicit_defaults() -> None:
    spec = issuing_distribution_point(indirect_crl=True)
    assert spec.value.hex() == "3003" + "8401ff"  # [4] BOOLEAN TRUE; the FALSE defaults are absent
    assert spec.critical is True
    idp = parse_issuing_distribution_point(
        issuing_distribution_point(
            full_name=general_names(uri("http://c.example/x")),
            only_contains_user_certs=True,
            only_some_reasons=["superseded"],
        ).value
    )
    assert idp.only_contains_user_certs is True
    assert idp.indirect_crl is False
    assert idp.only_some_reasons == frozenset({"superseded"})
    assert issuing_distribution_point(profile="der").value.hex() == "3000"
    for bad, rule in (
        ({"only_contains_user_certs": True, "only_contains_ca_certs": True}, "idp-only-contains"),
        ({}, "idp-empty"),  # RFC 5280 5.2.5: an empty IDP MUST NOT be issued
        ({"only_contains_attribute_certs": True}, "idp-attribute-certs"),
    ):
        with pytest.raises(BuildError) as caught:
            issuing_distribution_point(**bad)  # type: ignore[arg-type]
        assert caught.value.rule == rule


def test_crl_number_and_entry_extensions_read_back() -> None:
    assert (
        parse_crl_number(crl_number(2**159 - 1).value) == 2**159 - 1
    )  # 20 octets, the most allowed
    assert parse_delta_crl_indicator(delta_crl_indicator(7).value) == 7
    names = parse_certificate_issuer(certificate_issuer(directory_name(name(("CN", "ca")))).value)
    assert names[0].kind == "directoryName"
    assert invalidity_date(datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.UTC)).value == (
        b"\x18\x0f20260102030405Z"
    )


def test_access_descriptions() -> None:
    aia = authority_info_access(
        access_description(ID_AD_OCSP, uri("http://ocsp.example/")),
        access_description(ID_AD_CA_ISSUERS, uri("http://ca.example/ca.cer")),
    )
    sia = subject_info_access(
        access_description((1, 3, 6, 1, 5, 5, 7, 48, 5), uri("rsync://x.example/"))
    )
    assert aia.dotted_oid == "1.3.6.1.5.5.7.1.1"
    assert sia.dotted_oid == "1.3.6.1.5.5.7.1.11"
    assert aia.critical is False
    assert [e.dotted_oid for e in _read(aia, sia)] == ["1.3.6.1.5.5.7.1.1", "1.3.6.1.5.5.7.1.11"]
    descriptions = parse_access_descriptions(aia.value)
    assert [d.method for d in descriptions] == [ID_AD_OCSP, ID_AD_CA_ISSUERS]


# -- refusals -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("make", "rule"),
    [
        (lambda: key_usage(), "key-usage-empty"),
        (lambda: key_usage("bogus"), "key-usage"),
        (lambda: key_usage(9), "key-usage"),
        (lambda: basic_constraints(False, 1), "path-len"),
        (lambda: basic_constraints(True, -1), "path-len"),
        (lambda: authority_key_identifier(), "aki-empty"),
        (
            lambda: authority_key_identifier(b"x", issuer=general_names(dns_name("a"))),
            "aki-issuer-serial",
        ),
        (lambda: authority_key_identifier(b"x", serial=3), "aki-issuer-serial"),
        (lambda: name_constraints(), "name-constraints-empty"),
        (lambda: policy_constraints(), "policy-constraints-empty"),
        (lambda: policy_constraints(-1), "skip-certs"),
        (lambda: inhibit_any_policy(-1), "skip-certs"),
        (lambda: policy_mappings(), "policy-mappings-empty"),
        (lambda: policy_mappings((ANY_POLICY, (1, 2, 3))), "policy-mapping-any-policy"),
        (lambda: policy_mappings(((1, 2, 3), ANY_POLICY)), "policy-mapping-any-policy"),
        (lambda: certificate_policies(), "policies-empty"),
        (lambda: extended_key_usage(), "eku-empty"),
        (lambda: crl_distribution_points(), "crldp-empty"),
        (lambda: authority_info_access(), "aia-empty"),
        (lambda: crl_number(-1), "crl-number"),
        (lambda: crl_number(2**160), "crl-number-length"),  # 21 octets
        (lambda: reason_code(7), "reason-code"),
        (lambda: reason_code("bogus"), "reason-code"),
        (lambda: reason_code(11), "reason-code"),
        (lambda: subject_alt_name(), "general-names-empty"),
        (lambda: issuer_alt_name(), "general-names-empty"),
    ],
)
def test_builders_refuse_what_the_rfc_forbids(make, rule: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BuildError) as caught:
        make()
    assert caught.value.rule == rule


def test_a_20_octet_crl_number_is_the_largest_allowed() -> None:
    crl_number(
        2**159 - 1
    )  # RFC 5280 appendix B: "MUST NOT use cRLNumber values longer than 20 octets"


# -- mandates -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "problem"),
    [
        (subject_key_identifier(b"k", critical=True), "non-critical"),
        (authority_key_identifier(b"k", critical=True), "non-critical"),
        (freshest_crl(distribution_point(crl_issuer=general_names(dns_name("a")))), None),
        (name_constraints([dns_name("a.example", constraint=True)], critical=False), "critical"),
        (policy_constraints(0, critical=False), "critical"),
        (inhibit_any_policy(0, critical=False), "critical"),
        (
            authority_info_access(
                access_description(ID_AD_OCSP, uri("http://o.example/")), critical=True
            ),
            "non-critical",
        ),
        (certificate_issuer(dns_name("a.example"), critical=False), "critical"),
        (delta_crl_indicator(1, critical=False), "critical"),
        (crl_number(1, critical=True), "non-critical"),
    ],
)
def test_a_must_in_rfc_5280_is_recorded_on_the_extension(
    spec: ExtensionSpec, problem: str | None
) -> None:
    message = spec.mandate_problem()
    assert (message is None) == (problem is None)
    if problem is not None:
        assert message is not None
        assert f"MUST be marked {problem}" in message


def test_a_should_is_a_default_and_not_a_mandate() -> None:
    assert key_usage("digitalSignature").critical is True
    assert key_usage("digitalSignature", critical=False).mandate_problem() is None
    assert subject_alt_name(dns_name("a.example"), critical=True).mandate_problem() is None
    assert (
        crl_distribution_points(
            distribution_point(crl_issuer=general_names(dns_name("a.example"))), critical=True
        ).mandate_problem()
        is None
    )
    assert basic_constraints(True).critical is True
    assert basic_constraints(False).critical is False
