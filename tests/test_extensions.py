"""dk.ext-structure and dk.named-bits: typed extension decoders.

Vectors are assembled by hand from RFC 5280 Appendix A.2 and X.690 11.2 (the helpers below do not
use asn1core). One test builds a certificate with `cryptography` and asserts the decoders agree; it
is skipped when `cryptography` is not installed.
"""

from __future__ import annotations

from typing import Any

import pytest

from asn1core.extensions import (
    ExtensionError,
    GeneralName,
    distribution_point_names,
    parse_access_descriptions,
    parse_authority_key_identifier,
    parse_basic_constraints,
    parse_certificate_issuer,
    parse_certificate_policies,
    parse_crl_distribution_points,
    parse_crl_number,
    parse_delta_crl_indicator,
    parse_extended_key_usage,
    parse_freshest_crl,
    parse_general_names,
    parse_inhibit_any_policy,
    parse_issuing_distribution_point,
    parse_key_usage,
    parse_name_constraints,
    parse_policy_constraints,
    parse_policy_mappings,
    parse_subject_key_identifier,
)
from asn1core.name import Name, names_equal, parse_name
from asn1core.node import decode


def tlv(tag: int, content: bytes) -> bytes:
    assert len(content) < 0x80
    return bytes([tag, len(content)]) + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def oid(body: str) -> bytes:
    return tlv(0x06, bytes.fromhex(body))


def h(text: str) -> bytes:
    return bytes.fromhex(text)


def general_names(der: bytes, *, constraint: bool = False) -> tuple[GeneralName, ...]:
    return parse_general_names(decode(der, der=True)[0], constraint=constraint)


# ---- named bits ---------------------------------------------------------------------------


def test_key_usage_reads_bit_zero_as_the_most_significant_bit() -> None:
    # digitalSignature (0) and keyEncipherment (2): 1010 0000, five unused bits
    usage = parse_key_usage(h("030205a0"))
    assert usage.bits == {0, 2}
    assert usage.digital_signature
    assert not usage.key_cert_sign
    assert usage.names == ("digitalSignature", "keyEncipherment")


def test_key_usage_decipher_only_needs_a_second_octet() -> None:
    # bit 8 only: 0000 0000 1000 0000, seven unused bits
    usage = parse_key_usage(h("0303070080"))
    assert usage.bits == {8}
    assert usage.has("decipherOnly")


def test_key_usage_with_a_trailing_zero_bit_is_refused_by_x690_11_2_2() -> None:
    # keyCertSign and cRLSign are bits 5 and 6: 0000 0110, one unused bit, is minimal. With no
    # unused bits the final bit 7 is an explicit trailing zero.
    assert parse_key_usage(h("03020106")).bits == {5, 6}
    with pytest.raises(ExtensionError, match=r"11\.2\.2"):
        parse_key_usage(h("03020006"))


def test_key_usage_with_no_bit_set_is_refused_by_rfc_5280_not_by_der() -> None:
    # 03 01 00 is the DER spelling of an empty named bit string (X.690 11.2.2 NOTE 2)
    node, _ = decode(h("030100"), der=True)
    assert node.payload == b"\x00"
    with pytest.raises(ExtensionError, match=r"4\.2\.1\.3"):
        parse_key_usage(h("030100"))


def test_key_usage_of_the_wrong_type_is_refused() -> None:
    with pytest.raises(ExtensionError):
        parse_key_usage(h("0401a0"))


# ---- basicConstraints ---------------------------------------------------------------------


def test_basic_constraints_variants() -> None:
    assert parse_basic_constraints(h("3000")).ca is False
    ca = parse_basic_constraints(h("30030101ff"))
    assert (ca.ca, ca.path_len) == (True, None)
    limited = parse_basic_constraints(h("3006" + "0101ff" + "020100"))
    assert (limited.ca, limited.path_len) == (True, 0)
    assert parse_basic_constraints(h("3003020105")).path_len == 5  # decodes; policy refuses it


def test_basic_constraints_false_is_the_default_and_der_omits_it() -> None:
    with pytest.raises(ExtensionError, match="DEFAULT"):
        parse_basic_constraints(h("3003010100"))


def test_basic_constraints_negative_path_length_and_junk_are_refused() -> None:
    with pytest.raises(ExtensionError, match=r"0\.\.MAX"):
        parse_basic_constraints(h("3003020180"))
    with pytest.raises(ExtensionError):
        parse_basic_constraints(h("30020500"))
    with pytest.raises(ExtensionError, match="follow"):
        parse_basic_constraints(h("300000"))


# ---- identifiers --------------------------------------------------------------------------


def test_subject_key_identifier() -> None:
    assert parse_subject_key_identifier(h("0403aabbcc")) == h("aabbcc")
    with pytest.raises(ExtensionError):
        parse_subject_key_identifier(h("0203010203"))


def test_authority_key_identifier_all_three_fields() -> None:
    dn = seq(tlv(0x31, seq(oid("550403"), tlv(0x13, b"CA"))))
    value = seq(h("8002aabb"), tlv(0xA1, tlv(0xA4, dn)), h("82010a"))
    aki = parse_authority_key_identifier(value)
    assert aki.key_identifier == h("aabb")
    assert aki.authority_cert_serial == 10
    assert aki.authority_cert_issuer is not None
    assert aki.authority_cert_issuer[0].kind == "directoryName"
    assert aki.issuer_and_serial_agree


def test_authority_key_identifier_half_pair_decodes_and_is_reported() -> None:
    aki = parse_authority_key_identifier(seq(h("82010a")))
    assert aki.key_identifier is None
    assert not aki.issuer_and_serial_agree


# ---- GeneralName --------------------------------------------------------------------------


def test_general_names_each_alternative() -> None:
    names = general_names(
        seq(
            tlv(0x82, b"a.test"),
            tlv(0x81, b"u@a.te"),
            tlv(0x86, b"x:y:z"),
            tlv(0x87, h("c0000201")),
            tlv(0x88, h("2a0304")),
            tlv(0xA0, oid("2b06010401") + tlv(0xA0, tlv(0x0C, b"hi"))),
        )
    )
    assert [n.kind for n in names] == [
        "dNSName",
        "rfc822Name",
        "uniformResourceIdentifier",
        "iPAddress",
        "registeredID",
        "otherName",
    ]
    assert names[0].value == "a.test"
    assert names[3].value == h("c0000201")
    assert names[4].value == (1, 2, 3, 4)
    assert names[5].value == ((1, 3, 6, 1, 4, 1), h("0c026869"))


def test_general_name_ip_length_depends_on_san_or_constraint_use() -> None:
    eight = seq(tlv(0x87, bytes(8)))
    with pytest.raises(ExtensionError, match="4 or 16"):
        general_names(eight)
    assert general_names(eight, constraint=True)[0].kind == "iPAddress"


def test_general_name_ia5_must_be_ascii_and_empty_list_is_refused() -> None:
    with pytest.raises(ExtensionError, match="IA5"):
        general_names(seq(h("8202c3a9")))
    with pytest.raises(ExtensionError, match=r"1\.\.MAX"):
        general_names(h("3000"))
    with pytest.raises(ExtensionError, match="not a GeneralName"):
        general_names(seq(h("0500")))


# ---- name constraints ---------------------------------------------------------------------


def test_name_constraints_permitted_and_excluded() -> None:
    permitted = tlv(0xA0, seq(tlv(0x82, b"example.com")))
    excluded = tlv(0xA1, seq(tlv(0x87, bytes(8)), h("800102"), h("810105")))
    nc = parse_name_constraints(seq(permitted, excluded))
    assert nc.permitted is not None
    assert nc.permitted[0].base.value == "example.com"
    assert nc.permitted[0].minimum == 0
    assert nc.permitted[0].maximum is None
    assert nc.excluded is not None
    assert (nc.excluded[0].minimum, nc.excluded[0].maximum) == (2, 5)


def test_name_constraints_absent_is_not_empty_and_minimum_zero_is_refused() -> None:
    nc = parse_name_constraints(seq(tlv(0xA1, seq(tlv(0x82, b"x.test")))))
    assert nc.permitted is None
    assert nc.excluded is not None
    with pytest.raises(ExtensionError, match="DEFAULT"):
        parse_name_constraints(seq(tlv(0xA0, seq(tlv(0x82, b"x.test"), h("800100")))))
    with pytest.raises(ExtensionError, match=r"1\.\.MAX"):
        parse_name_constraints(seq(tlv(0xA0, b"")))


# ---- policies -----------------------------------------------------------------------------


def test_certificate_policies_with_a_qualifier() -> None:
    qualifier = seq(oid("2b06010505070201"), tlv(0x16, b"http://cps"))
    value = seq(seq(oid("6086480186f8450701")), seq(oid("550520"), seq(qualifier)))
    policies = parse_certificate_policies(value)
    assert len(policies) == 2
    assert policies[0].qualifiers == ()
    assert policies[1].policy == (2, 5, 5, 32)
    assert policies[1].qualifiers[0][0] == (1, 3, 6, 1, 5, 5, 7, 2, 1)
    assert policies[1].qualifiers[0][1] == tlv(0x16, b"http://cps")


def test_certificate_policies_empty_qualifier_list_is_refused() -> None:
    with pytest.raises(ExtensionError, match=r"1\.\.MAX"):
        parse_certificate_policies(seq(seq(oid("550520"), seq())))


def test_policy_mappings_constraints_and_inhibit_any() -> None:
    mappings = parse_policy_mappings(seq(seq(oid("550520"), oid("550521"))))
    assert (mappings[0].issuer_domain_policy, mappings[0].subject_domain_policy) == (
        (2, 5, 5, 32),
        (2, 5, 5, 33),
    )
    pc = parse_policy_constraints(seq(h("800100"), h("810103")))
    assert (pc.require_explicit_policy, pc.inhibit_policy_mapping) == (0, 3)
    assert parse_policy_constraints(seq(h("810103"))).require_explicit_policy is None
    assert parse_inhibit_any_policy(h("020102")) == 2
    with pytest.raises(ExtensionError):
        parse_inhibit_any_policy(h("020180"))
    with pytest.raises(ExtensionError):
        parse_policy_mappings(seq(seq(oid("550520"))))


# ---- EKU, AIA, CRLDP ----------------------------------------------------------------------


def test_extended_key_usage() -> None:
    assert parse_extended_key_usage(seq(oid("2b06010505070301"))) == ((1, 3, 6, 1, 5, 5, 7, 3, 1),)
    with pytest.raises(ExtensionError, match=r"1\.\.MAX"):
        parse_extended_key_usage(h("3000"))
    with pytest.raises(ExtensionError):
        parse_extended_key_usage(seq(h("0500")))


def test_authority_info_access() -> None:
    value = seq(seq(oid("2b06010505073001"), tlv(0x86, b"http://ocsp.test")))
    (access,) = parse_access_descriptions(value)
    assert access.method == (1, 3, 6, 1, 5, 5, 7, 48, 1)
    assert access.location.value == "http://ocsp.test"


def test_crl_distribution_points_full_name_and_reasons() -> None:
    full = tlv(0xA0, tlv(0xA0, tlv(0x86, b"http://crl.test/a.crl")))
    reasons = h("81020640")  # six unused bits, bit 1 (keyCompromise): 0100 0000
    dp = parse_crl_distribution_points(seq(seq(full, reasons)))[0]
    assert dp.full_name is not None
    assert dp.full_name[0].value == "http://crl.test/a.crl"
    assert dp.reasons == frozenset({"keyCompromise"})
    assert dp.crl_issuer is None
    assert dp.relative_name is None


def test_crl_distribution_point_reasons_trailing_zero_is_refused() -> None:
    with pytest.raises(ExtensionError, match=r"11\.2\.2"):
        parse_crl_distribution_points(seq(seq(h("81020040"))))


def test_crl_distribution_point_relative_name_is_kept_as_a_set() -> None:
    rdn = tlv(0xA1, seq(oid("550403"), tlv(0x0C, b"x")))
    dp = parse_crl_distribution_points(seq(seq(tlv(0xA0, rdn))))[0]
    assert dp.relative_name == tlv(0x31, seq(oid("550403"), tlv(0x0C, b"x")))


# ---- CRL extensions: RFC 5280 sections 5.2.3 to 5.2.6 and 5.3.3 ----------------------------

CN_X = seq(oid("550403"), tlv(0x13, b"x"))  # AttributeTypeAndValue cn=x, PrintableString


def test_issuing_distribution_point_every_field() -> None:
    full = tlv(0xA0, tlv(0xA0, tlv(0x86, b"http://crl.test/a.crl")))
    value = seq(full, h("8101ff"), h("83020640"), h("8401ff"))
    idp = parse_issuing_distribution_point(value)
    assert idp.full_name is not None
    assert idp.full_name[0].value == "http://crl.test/a.crl"
    assert idp.only_contains_user_certs
    assert not idp.only_contains_ca_certs
    assert idp.only_some_reasons == frozenset({"keyCompromise"})
    assert idp.indirect_crl
    assert not idp.only_contains_attribute_certs
    assert idp.distribution_point_present
    assert not idp.empty
    assert idp.raw == value


def test_issuing_distribution_point_absent_fields_take_their_defaults_and_empty_is_data() -> None:
    idp = parse_issuing_distribution_point(seq())
    assert idp.empty
    assert idp.only_some_reasons is None  # absent: all reason codes (section 5.2.5)
    assert not idp.indirect_crl
    assert not idp.only_contains_ca_certs
    assert not idp.only_contains_user_certs


def test_issuing_distribution_point_encoded_default_false_is_refused() -> None:
    with pytest.raises(ExtensionError, match=r"X\.690 11\.5"):
        parse_issuing_distribution_point(seq(h("820100")))


def test_issuing_distribution_point_two_only_contains_flags_are_refused() -> None:
    with pytest.raises(ExtensionError, match="at most one"):
        parse_issuing_distribution_point(seq(h("8101ff"), h("8201ff")))
    with pytest.raises(ExtensionError, match="at most one"):
        parse_issuing_distribution_point(seq(h("8201ff"), h("8501ff")))


def test_issuing_distribution_point_fields_out_of_order_are_refused() -> None:
    with pytest.raises(ExtensionError, match="unexpected element"):
        parse_issuing_distribution_point(seq(h("8401ff"), h("8101ff")))
    with pytest.raises(ExtensionError, match=r"11\.2\.2"):
        parse_issuing_distribution_point(seq(h("83020040")))


def test_relative_distribution_point_name_is_appended_to_the_crl_issuer() -> None:
    idp = parse_issuing_distribution_point(seq(tlv(0xA0, tlv(0xA1, CN_X))))
    assert idp.relative_name == tlv(0x31, CN_X)
    issuer = parse_name(decode(seq(tlv(0x31, seq(oid("550406"), tlv(0x13, b"US")))))[0])
    (name,) = distribution_point_names(idp.full_name, idp.relative_name, issuer)
    assert name.kind == "directoryName"
    expected = parse_name(
        decode(seq(tlv(0x31, seq(oid("550406"), tlv(0x13, b"US"))), tlv(0x31, CN_X)))[0]
    )
    assert isinstance(name.value, type(expected))
    assert names_equal(name.value, expected)
    assert distribution_point_names(None, None, issuer) == ()


def test_crl_number_and_base_crl_number() -> None:
    assert parse_crl_number(h("020101")) == 1
    assert parse_crl_number(h("0215" + "7f" + "ff" * 20)) == int("7f" + "ff" * 20, 16)
    assert parse_delta_crl_indicator(h("02020100")) == 256
    with pytest.raises(ExtensionError, match=r"\(0\.\.MAX\)"):
        parse_crl_number(h("0201ff"))
    with pytest.raises(ExtensionError, match="INTEGER"):
        parse_delta_crl_indicator(h("0500"))


def test_certificate_issuer_and_freshest_crl() -> None:
    (name,) = parse_certificate_issuer(seq(tlv(0xA4, seq(tlv(0x31, CN_X)))))
    assert name.kind == "directoryName"
    (point,) = parse_freshest_crl(seq(seq(tlv(0xA0, tlv(0xA0, tlv(0x86, b"http://d.test"))))))
    assert point.full_name is not None
    assert point.full_name[0].value == "http://d.test"


def test_crl_extension_decoders_agree_with_cryptography() -> None:
    pytest.importorskip("cryptography")
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    from asn1core import parse_crl
    from asn1core.extensions import decode_extension

    key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca")])
    now = datetime.datetime(2026, 1, 1)
    other = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "other")])
    entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(9)
        .revocation_date(now)
        .add_extension(x509.CertificateIssuer([x509.DirectoryName(other)]), critical=True)
        .build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=1))
        .add_extension(x509.CRLNumber(42), critical=False)
        .add_extension(x509.DeltaCRLIndicator(40), critical=True)
        .add_extension(
            x509.IssuingDistributionPoint(
                full_name=[x509.UniformResourceIdentifier("http://crl.test/d.crl")],
                relative_name=None,
                only_contains_user_certs=False,
                only_contains_ca_certs=True,
                only_some_reasons=frozenset({x509.ReasonFlags.key_compromise}),
                indirect_crl=True,
                only_contains_attribute_certs=False,
            ),
            critical=True,
        )
        .add_revoked_certificate(entry)
        .sign(key, hashes.SHA256())
    )
    parsed = parse_crl(crl.public_bytes(Encoding.DER))
    decoded: dict[tuple[int, ...], Any] = {e.oid: decode_extension(e) for e in parsed.extensions}
    assert decoded[(2, 5, 29, 20)] == 42
    assert decoded[(2, 5, 29, 27)] == 40
    idp = decoded[(2, 5, 29, 28)]
    assert idp.full_name[0].value == "http://crl.test/d.crl"
    assert idp.only_contains_ca_certs
    assert idp.indirect_crl
    assert idp.only_some_reasons == frozenset({"keyCompromise"})
    (revoked,) = parsed.revoked
    (entry_extension,) = revoked.extensions
    names = parse_certificate_issuer(entry_extension.value)
    assert isinstance(names[0].value, Name)
    assert names[0].value.common_name == "other"


# ---- agreement with cryptography ----------------------------------------------------------


def test_decoders_agree_with_cryptography() -> None:
    pytest.importorskip("cryptography")
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

    from asn1core import parse_certificate
    from asn1core.extensions import decode_extension

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 1, 1)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("a.test"), x509.RFC822Name("u@a.test")]),
            critical=False,
        )
        .add_extension(
            x509.NameConstraints([x509.DNSName("a.test")], [x509.DNSName("b.a.test")]),
            critical=True,
        )
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier("http://o.test"),
                    )
                ]
            ),
            critical=False,
        )
        .add_extension(x509.InhibitAnyPolicy(3), critical=True)
        .add_extension(ski, critical=False)
        .sign(key, hashes.SHA256())
    )
    parsed = parse_certificate(cert.public_bytes(Encoding.DER))
    decoded: dict[tuple[int, ...], Any] = {e.oid: decode_extension(e) for e in parsed.extensions}
    assert decoded[(2, 5, 29, 19)].path_len == 2
    assert decoded[(2, 5, 29, 15)].names == (
        "digitalSignature",
        "keyCertSign",
        "cRLSign",
    )
    assert [n.value for n in decoded[(2, 5, 29, 17)]] == ["a.test", "u@a.test"]
    assert decoded[(2, 5, 29, 30)].excluded[0].base.value == "b.a.test"
    assert decoded[(1, 3, 6, 1, 5, 5, 7, 1, 1)][0].location.value == "http://o.test"
    assert decoded[(2, 5, 29, 54)] == 3
    assert decoded[(2, 5, 29, 14)] == ski.digest
