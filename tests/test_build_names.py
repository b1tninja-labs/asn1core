"""`asn1core.build` names and GeneralNames: RFC 5280 4.1.2.4 / A.1, RFC 9549, RFC 9598, RFC 9925.

Expected bytes come from the specifications' own examples where they have one (RFC 9598 Appendix B's
SmtpUTF8Mailbox, RFC 9925 3.2's ``1.3.6.1.5.5.7.25.1=#0C00``, RFC 5280 4.2.1.10's ``C0 00 02 00 FF
FF FF 00``) and from the encoding rule otherwise. Each output is read back through the strict
decoder and the typed readers, and names are compared with `cryptography`'s encoder as an independent
implementation.
"""

from __future__ import annotations

import ipaddress

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

from asn1core import BuildError, decode, parse_name, validate_der
from asn1core.build import (
    ATTRIBUTE_TYPES,
    attribute,
    directory_name,
    dns_name,
    general_names,
    ip_address,
    ip_constraint,
    name,
    other_name,
    rdn,
    registered_id,
    rfc822_name,
    smtp_utf8_mailbox,
    unsigned_issuer,
    uri,
    utf8_string,
)
from asn1core.extensions import parse_general_names

# -- Name ---------------------------------------------------------------------------------------


def test_one_attribute_name_is_the_encoding_rule_written_out() -> None:
    # SEQUENCE { SET { SEQUENCE { OID 2.5.4.6, PrintableString "US" } } }
    assert name(("C", "US")).hex() == "300d310b3009060355040613025553"
    assert name().hex() == "3000"


def test_a_name_agrees_with_cryptographys_encoder() -> None:
    mine = name(
        ("C", "US"), ("O", "Example Corp"), ("OU", "R&D"), ("CN", "Example CA"), profile="rfc5280"
    )
    # `&` is outside Table 10, so OU is a UTF8String; Example Corp and Example CA are PrintableStrings.
    theirs = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(
                NameOID.ORGANIZATION_NAME, "Example Corp", _type=x509.name._ASN1Type.PrintableString
            ),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "R&D"),
            x509.NameAttribute(
                NameOID.COMMON_NAME, "Example CA", _type=x509.name._ASN1Type.PrintableString
            ),
        ]
    ).public_bytes()
    assert mine == theirs
    assert (
        parse_name(decode(mine, der=True)[0]).rfc4514()
        == "CN=Example CA,OU=R&D,O=Example Corp,C=US"
    )


def test_the_string_type_is_printable_when_it_can_be_and_utf8_otherwise() -> None:
    assert attribute("CN", "plain").hex().endswith("1305706c61696e")
    assert attribute("CN", "snake_case").hex().endswith("0c0a736e616b655f63617365")
    assert attribute("O", "Café").hex().endswith("0c05436166c3a9")


def test_fixed_syntax_attributes_ignore_the_choice() -> None:
    assert attribute("C", "DE").hex().endswith("13024445")  # PrintableString
    assert attribute("serialNumber", "42").hex().endswith("13023432")
    assert attribute("DC", "example").hex().endswith("1607" + "6578616d706c65")  # IA5String
    assert (
        attribute("emailAddress", "a@b.example")
        .hex()
        .endswith("16" + "0b" + "6140622e6578616d706c65")
    )


def test_an_rdn_is_a_set_and_is_written_in_der_order_whatever_the_input_order() -> None:
    one = name([("CN", "b"), ("O", "a")])
    two = name([("O", "a"), ("CN", "b")])
    assert one == two
    # 2.5.4.3 (CN) sorts before 2.5.4.10 (O): the third content octet of the OID decides.
    assert decode(one, der=True)[0].children[0].children[0].raw.hex().startswith("30080603550403")
    validate_der(one)
    assert parse_name(decode(one, der=True)[0]).rdnsets[0][0].short_name == "CN"


def test_a_multi_valued_rdn_agrees_with_cryptography() -> None:
    mine = name([("CN", "b"), ("O", "a")], ("C", "US"))
    theirs = x509.Name(
        [
            x509.RelativeDistinguishedName(
                [
                    x509.NameAttribute(
                        NameOID.COMMON_NAME, "b", _type=x509.name._ASN1Type.PrintableString
                    ),
                    x509.NameAttribute(
                        NameOID.ORGANIZATION_NAME, "a", _type=x509.name._ASN1Type.PrintableString
                    ),
                ]
            ),
            x509.RelativeDistinguishedName([x509.NameAttribute(NameOID.COUNTRY_NAME, "US")]),
        ]
    ).public_bytes()
    assert mine == theirs


def test_attribute_types_can_be_given_by_oid() -> None:
    assert attribute("2.5.4.3", "x") == attribute("CN", "x")
    assert attribute((2, 5, 4, 3), "x") == attribute("CN", "x")
    assert attribute("1.2.3.4", "unknown type").hex().endswith("130c756e6b6e6f776e2074797065")


@pytest.mark.parametrize(
    ("kind", "value", "rule"),
    [
        ("C", "USA", "attribute-size"),  # X520countryName is SIZE (2)
        ("C", "U", "attribute-size"),
        ("CN", "x" * 65, "attribute-size"),  # ub-common-name 64
        ("O", "x" * 65, "attribute-size"),
        ("L", "x" * 129, "attribute-size"),  # ub-locality-name 128
        ("serialNumber", "x" * 65, "attribute-size"),  # ub-serial-number 64
        ("emailAddress", "a" * 251 + "@b.cc", "attribute-size"),  # 256 > ub-emailaddress-length 255
        ("CN", "", "string-empty"),
        ("DC", "a.b", "dc-single-label"),  # RFC 9549 2.4: each domainComponent is one label
        ("DC", "-bad", "dns-syntax"),
        ("DC", "münchen", "idn-u-label"),  # RFC 9549 2.4
        ("nope", "x", "attribute-type"),
    ],
)
def test_attribute_rules_of_rfc_5280_a1_and_rfc_9549(kind: str, value: str, rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        attribute(kind, value)
    assert caught.value.rule == rule


def test_the_limits_are_exact_not_off_by_one() -> None:
    attribute("CN", "x" * 64)
    attribute("L", "x" * 128)
    attribute("emailAddress", "a" * 250 + "@b.cc")  # 255 characters
    attribute("name", "x" * 32768)


def test_the_string_type_override_is_checked_against_the_attribute() -> None:
    attribute("CN", "x", string="utf8")
    attribute("CN", "x", string="bmp")
    for kind, string in (
        ("C", "utf8"),
        ("DC", "utf8"),
        ("CN", "ia5"),
        ("CN", "numeric"),
        ("CN", "bogus"),
    ):
        with pytest.raises(BuildError):
            attribute(kind, "AB", string=string)


def test_the_der_profile_leaves_only_the_encoding_rules() -> None:
    attribute("CN", "x" * 100, profile="der")
    attribute("C", "USA", profile="der")
    attribute("CN", "", profile="der")
    with pytest.raises(BuildError):
        attribute("C", "éé", profile="der")  # not PrintableString: still no encoding


def test_every_known_attribute_type_has_a_distinct_oid() -> None:
    oids = [entry.oid for entry in ATTRIBUTE_TYPES.values()]
    assert len(set(oids)) == len(oids)


def test_rdn_needs_an_attribute() -> None:
    with pytest.raises(BuildError):
        rdn()


def test_rfc_9925_placeholder_issuer_is_the_documented_name() -> None:
    # RFC 9925 3.2: "1.3.6.1.5.5.7.25.1=#0C00" - one RDN, one attribute, a zero-length UTF8String.
    assert unsigned_issuer().hex() == "3010310e300c06082b060105050719010c00"
    assert parse_name(decode(unsigned_issuer(), der=True)[0]).rdnsets[0][0].value == ""


# -- GeneralName --------------------------------------------------------------------------------


def _read(*names: bytes) -> list[tuple[str, object]]:
    node, _ = decode(general_names(*names), der=True)
    return [(g.kind, g.value) for g in parse_general_names(node)]


def test_dns_name_vectors_and_read_back() -> None:
    assert dns_name("example.com").hex() == "820b6578616d706c652e636f6d"
    assert dns_name("*.example.com").hex().startswith("820d2a2e")
    assert dns_name("EXAMPLE.com").hex() == "820b4558414d504c452e636f6d"  # case is not normalised
    assert _read(dns_name("a.example")) == [("dNSName", "a.example")]


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("münchen.example", "idn-u-label"),  # RFC 9549 2.3: IDNs are A-labels
        ("", "name-empty"),
        (" ", "dns-space"),  # RFC 5280 4.2.1.6
        ("a..b", "dns-syntax"),
        ("example.com.", "dns-syntax"),
        ("-a.example", "dns-syntax"),
        ("a_b.example", "dns-syntax"),
        ("x" * 64 + ".example", "dns-syntax"),
        ("foo.*.example", "dns-syntax"),
    ],
)
def test_dns_name_refusals(text: str, rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        dns_name(text)
    assert caught.value.rule == rule


def test_dns_name_constraint_forms() -> None:
    assert dns_name("example.com", constraint=True).hex() == "820b6578616d706c652e636f6d"
    assert dns_name("", constraint=True).hex() == "8200"
    with pytest.raises(BuildError) as caught:
        dns_name(".example.com", constraint=True)  # erratum 5997 (held): only the RFC text's form
    assert caught.value.rule == "dns-constraint-leading-period"
    with pytest.raises(BuildError):
        dns_name("*.example.com", constraint=True)


def test_an_a_label_is_handed_to_the_callers_idna_check() -> None:
    seen: list[str] = []

    def check(label: str) -> None:
        seen.append(label)
        if label == "xn--bad":
            raise BuildError("not a valid A-label", rule="a-label")

    dns_name("xn--pss25c.example", a_label_check=check)
    assert seen == ["xn--pss25c"]
    with pytest.raises(BuildError) as caught:
        dns_name("www.xn--bad.example", a_label_check=check)
    assert caught.value.rule == "a-label"


def test_rfc822_name_has_an_ascii_local_part() -> None:
    assert rfc822_name("user@example.com") == b"\x81\x10user@example.com"
    assert _read(rfc822_name("a.b+c@example.com")) == [("rfc822Name", "a.b+c@example.com")]
    assert _read(rfc822_name('"a b"@example.com')) == [("rfc822Name", '"a b"@example.com')]
    # An IDN host is carried as A-labels (RFC 9549 2.5).
    assert _read(rfc822_name("user@xn--pss25c.example")) == [
        ("rfc822Name", "user@xn--pss25c.example")
    ]


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("医生@example.com", "rfc822-non-ascii-local"),  # RFC 9549 2.5.2 / RFC 9598 Table 1
        ("user@münchen.example", "idn-u-label"),
        ("user", "rfc822-syntax"),
        ("@example.com", "rfc822-syntax"),
        ("user@", "rfc822-syntax"),
        ("<user@example.com>", "mailbox-syntax"),
        ("a..b@example.com", "mailbox-syntax"),
        ('""@example.com', "mailbox-syntax"),  # RFC 5321 erratum 5414 (held): 1*QcontentSMTP
        ("", "name-empty"),
    ],
)
def test_rfc822_name_refusals(text: str, rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        rfc822_name(text)
    assert caught.value.rule == rule


def test_rfc822_constraint_is_a_host_or_a_domain_never_a_mailbox() -> None:
    assert rfc822_name("example.com", constraint=True)[:2] == b"\x81\x0b"
    assert rfc822_name(".example.com", constraint=True)[:2] == b"\x81\x0c"
    with pytest.raises(BuildError) as caught:
        rfc822_name("root@example.com", constraint=True)  # RFC 9549 2.2
    assert caught.value.rule == "rfc822-constraint-mailbox"


def test_smtp_utf8_mailbox_is_rfc_9598_appendix_b_byte_for_byte() -> None:
    # "u+533Bu+751F@xn--pss25c.example.com": the hexadecimal DER of RFC 9598 Appendix B.
    expected = bytes.fromhex(
        "a02b0608 2b060105 05070809 a01f0c1d e58cbbe7 949f4078 6e2d2d70"
        " 73733235 632e6578 616d706c 652e636f 6d".replace(" ", "")
    )
    assert smtp_utf8_mailbox("医生@xn--pss25c.example.com") == expected
    assert _read(smtp_utf8_mailbox("医生@xn--pss25c.example.com")) == [
        ("otherName", ((1, 3, 6, 1, 5, 5, 7, 8, 9), utf8_string("医生@xn--pss25c.example.com")))
    ]


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("user@example.com", "smtp-utf8-ascii-local"),  # RFC 9598 3: MUST NOT unless non-ASCII
        ("医@Example.com", "smtp-utf8-domain-case"),  # lowercase for octet comparison
        ("医@münchen.example", "idn-u-label"),  # A-labels only
        ("﻿医@example.com", "bom"),
        ("医@ab--c.example", "smtp-utf8-reserved-label"),  # not NR-LDH, not an A-label
        ("医", "mailbox-syntax"),
        ("医..x@example.com", "mailbox-syntax"),
    ],
)
def test_smtp_utf8_mailbox_refusals(text: str, rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        smtp_utf8_mailbox(text)
    assert caught.value.rule == rule


def test_smtp_utf8_mailbox_accepts_a_quoted_non_ascii_local_part() -> None:
    smtp_utf8_mailbox('"医 generation"@example.com')


def test_uri_forms() -> None:
    assert uri("http://example.com/crl.crl")[:2] == b"\x86\x1a"
    assert _read(uri("ldap://ldap.example.com/cn=CA?crl;binary")) == [
        ("uniformResourceIdentifier", "ldap://ldap.example.com/cn=CA?crl;binary")
    ]
    for bad, rule in (
        ("example.com/crl", "uri-syntax"),  # no scheme
        ("http:", "uri-syntax"),  # no scheme-specific-part
        ("http://ex ample.com", "uri-syntax"),
        ("http://münchen.example/", "uri-non-ascii"),  # map the IRI first (5280 7.4)
    ):
        with pytest.raises(BuildError) as caught:
            uri(bad)
        assert caught.value.rule == rule
    uri(".example.com", constraint=True)


def test_ip_address_is_four_or_sixteen_octets() -> None:
    assert ip_address("192.0.2.1").hex() == "8704c0000201"
    assert (
        ip_address(ipaddress.ip_address("2001:db8::1")).hex()
        == "8710" + "20010db8" + "0" * 23 + "1"
    )
    assert ip_address(bytes(4)).hex() == "870400000000"
    for bad in (b"\x00" * 5, "not an address", "192.0.2.256"):
        with pytest.raises(BuildError):
            ip_address(bad)


def test_ip_constraint_is_rfc_5280_4_2_1_10s_own_example() -> None:
    # "C0 00 02 00 FF FF FF 00, representing the CIDR notation 192.0.2.0/24".
    assert ip_constraint("192.0.2.0/24").hex() == "8708c0000200ffffff00"
    assert len(ip_constraint("2001:db8::/32")) == 2 + 32
    node, _ = decode(general_names(ip_constraint("192.0.2.0/24")), der=True)
    assert parse_general_names(node, constraint=True)[0].value == bytes.fromhex("c0000200ffffff00")
    with pytest.raises(BuildError) as caught:
        ip_constraint("192.0.2.1/24")  # host bits set
    assert caught.value.rule == "ip-host-bits"


def test_directory_name_registered_id_and_other_name() -> None:
    dn = name(("CN", "x"))
    assert (
        directory_name(dn).hex() == "a4" + f"{len(dn):02x}" + dn.hex()
    )  # [4] EXPLICIT: a4 wraps the Name
    assert registered_id("1.2.3").hex() == "8802" + "2a03"
    # [0] IMPLICIT SEQUENCE { OID 1.2.3.4, [0] EXPLICIT UTF8String "v" }
    assert other_name("1.2.3.4", utf8_string("v")).hex() == "a00a06032a0304a0030c0176"
    parsed = _read(
        directory_name(dn), registered_id("1.2.3"), other_name("1.2.3.4", utf8_string("v"))
    )
    assert [kind for kind, _ in parsed] == ["directoryName", "registeredID", "otherName"]
    assert parsed[1][1] == (1, 2, 3)
    assert parsed[2][1] == ((1, 2, 3, 4), utf8_string("v"))


def test_general_names_is_size_one_or_more() -> None:
    with pytest.raises(BuildError):
        general_names()
    assert general_names(dns_name("a.example")).hex() == "300b8209612e6578616d706c65"


def test_the_der_profile_builds_the_names_the_rfc_forbids() -> None:
    assert dns_name("a_b.example", profile="der")[:2] == b"\x82\x0b"
    assert dns_name(" ", profile="der")
    assert rfc822_name("no-at-sign", profile="der")
    assert smtp_utf8_mailbox("plain@example.com", profile="der")
    with pytest.raises(BuildError):
        dns_name("münchen", profile="der")  # IA5String has no such character in any profile
