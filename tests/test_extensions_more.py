"""dk.ext-structure, second half: policy qualifiers, privateKeyUsagePeriod, subjectDirectoryAttributes.

Vectors are assembled by hand from the ASN.1 of RFC 5280 section 4.2.1.4 and Appendix A.2 (the
qualifiers, PrivateKeyUsagePeriod) and section 4.2.1.8 with Appendix A.1 (Attribute); the helpers
below do not use asn1core. Two tests build certificates with `cryptography` and assert that the
decoders read what it wrote; they are skipped when `cryptography` is not installed.
"""

from __future__ import annotations

import datetime

import pytest

from asn1core.errors import DerViolation
from asn1core.extensions import (
    ID_QT_CPS,
    ID_QT_UNOTICE,
    DirectoryAttribute,
    DisplayText,
    ExtensionError,
    NoticeReference,
    PrivateKeyUsagePeriod,
    UserNotice,
    parse_certificate_policies,
    parse_policy_qualifier,
    parse_private_key_usage_period,
    parse_subject_directory_attributes,
    parse_user_notice,
)


def tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    if len(content) < 0x100:
        return bytes([tag, 0x81, len(content)]) + content
    return bytes([tag, 0x82]) + len(content).to_bytes(2, "big") + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def oid(body: str) -> bytes:
    return tlv(0x06, bytes.fromhex(body))


UTC = datetime.UTC
CPS = (1, 3, 6, 1, 5, 5, 7, 2, 1)  # id-qt 1, id-qt = id-pkix 2 (RFC 5280 4.2.1.4, A.1)
UNOTICE = (1, 3, 6, 1, 5, 5, 7, 2, 2)


def ia5(text: str) -> bytes:
    return tlv(0x16, text.encode("ascii"))


def utf8(text: str) -> bytes:
    return tlv(0x0C, text.encode("utf-8"))


def visible(text: str) -> bytes:
    return tlv(0x1A, text.encode("ascii"))


def bmp(text: str) -> bytes:
    return tlv(0x1E, text.encode("utf-16-be"))


# ---- policy qualifiers (RFC 5280 4.2.1.4) ----------------------------------------------------


def test_qualifier_ids_are_id_qt_1_and_2() -> None:
    assert ID_QT_CPS == CPS
    assert ID_QT_UNOTICE == UNOTICE


def test_cps_qualifier_reads_as_the_ia5string_uri() -> None:
    assert parse_policy_qualifier(CPS, ia5("http://cps.test/")) == "http://cps.test/"


def test_cps_qualifier_of_another_string_type_is_refused() -> None:
    with pytest.raises(ExtensionError):
        parse_policy_qualifier(CPS, utf8("http://cps.test/"))
    with pytest.raises(ExtensionError):
        parse_policy_qualifier(CPS, ia5("a") + ia5("b"))


def test_unknown_qualifier_id_is_not_interpreted() -> None:
    assert parse_policy_qualifier((1, 2, 3), ia5("x")) is None


def test_user_notice_with_both_fields() -> None:
    der = seq(seq(utf8("CertsRUs"), seq(tlv(0x02, b"\x01"), tlv(0x02, b"\x02"))), utf8("hi"))
    notice = parse_policy_qualifier(UNOTICE, der)
    assert notice == UserNotice(
        notice_ref=NoticeReference(DisplayText("utf8String", "CertsRUs"), (1, 2)),
        explicit_text=DisplayText("utf8String", "hi"),
    )
    assert parse_user_notice(der) == notice


def test_user_notice_fields_are_both_optional() -> None:
    assert parse_user_notice(seq()) == UserNotice(None, None)
    only_text = parse_user_notice(seq(ia5("t")))
    assert only_text.notice_ref is None
    assert only_text.explicit_text == DisplayText("ia5String", "t")
    only_ref = parse_user_notice(seq(seq(ia5("O"), seq())))
    assert only_ref.explicit_text is None
    assert only_ref.notice_ref == NoticeReference(DisplayText("ia5String", "O"), ())


def test_user_notice_out_of_order_or_extra_is_refused() -> None:
    with pytest.raises(ExtensionError):
        parse_user_notice(seq(utf8("t"), seq(utf8("O"), seq())))
    with pytest.raises(ExtensionError):
        parse_user_notice(seq(utf8("t"), utf8("u")))
    with pytest.raises(ExtensionError):
        parse_user_notice(seq(seq(utf8("O"))))  # noticeNumbers is not OPTIONAL
    with pytest.raises(ExtensionError):
        parse_user_notice(seq(seq(utf8("O"), seq(utf8("1")))))  # SEQUENCE OF INTEGER
    with pytest.raises(ExtensionError):
        parse_user_notice(seq() + b"\x00")


def test_display_text_reads_each_of_the_four_choices() -> None:
    cases = {
        "ia5String": ia5("abc"),
        "visibleString": visible("abc"),
        "bmpString": bmp("abé"),
        "utf8String": utf8("abé"),
    }
    for kind, der in cases.items():
        text = parse_user_notice(seq(der)).explicit_text
        assert text is not None
        assert text.kind == kind
        assert text.text == ("abc" if kind in ("ia5String", "visibleString") else "abé")


def test_display_text_profile_rules_are_data_not_refusals() -> None:
    # 4.2.1.4: CAs "MUST NOT encode explicitText as VisibleString or BMPString"; that binds CAs.
    vis = parse_user_notice(seq(visible("v"))).explicit_text
    bm = parse_user_notice(seq(bmp("b"))).explicit_text
    u = parse_user_notice(seq(utf8("u"))).explicit_text
    i = parse_user_notice(seq(ia5("i"))).explicit_text
    assert vis is not None
    assert not vis.conforming_kind
    assert bm is not None
    assert not bm.conforming_kind
    assert u is not None
    assert u.conforming_kind
    assert i is not None
    assert i.conforming_kind


def test_explicit_text_over_200_characters_is_kept_and_flagged() -> None:
    # 4.2.1.4: "certificate users SHOULD gracefully handle explicitText with more than 200
    # characters", so SIZE (1..200) is reported, not refused. The count is characters, not octets.
    long = parse_user_notice(seq(utf8("x" * 201))).explicit_text
    assert long is not None
    assert long.text == "x" * 201
    assert not long.within_size
    edge = parse_user_notice(seq(utf8("é" * 200))).explicit_text  # 400 octets
    assert edge is not None
    assert edge.within_size
    empty = parse_user_notice(seq(utf8(""))).explicit_text
    assert empty is not None
    assert not empty.within_size


def test_display_text_outside_the_choice_or_its_alphabet_is_refused() -> None:
    with pytest.raises(ExtensionError):
        parse_user_notice(seq(tlv(0x13, b"printable")))  # PrintableString is not a DisplayText
    with pytest.raises(ExtensionError):
        parse_user_notice(seq(tlv(0x1E, b"\x00a\x00")))  # BMPString of odd length
    with pytest.raises(ExtensionError):
        parse_user_notice(seq(tlv(0x0C, b"\xc3")))  # truncated UTF-8
    with pytest.raises(DerViolation):
        parse_user_notice(seq(tlv(0x1A, b"tab\x09")))  # VisibleString has no controls


def test_certificate_policies_qualifiers_feed_the_reader() -> None:
    value = seq(
        seq(
            oid("2a030405"),
            seq(
                seq(oid("2b06010505070201"), ia5("http://cps.test/")),
                seq(oid("2b06010505070202"), seq(utf8("n"))),
            ),
        )
    )
    (info,) = parse_certificate_policies(value)
    read = [parse_policy_qualifier(q, der) for q, der in info.qualifiers]
    assert read == ["http://cps.test/", UserNotice(None, DisplayText("utf8String", "n"))]


# ---- privateKeyUsagePeriod (RFC 5280 A.2, RFC 3280 4.2.1.4) ----------------------------------

T0 = b"20260101000000Z"
T1 = b"20270615123045Z"


def test_private_key_usage_period_both_bounds() -> None:
    period = parse_private_key_usage_period(seq(tlv(0x80, T0), tlv(0x81, T1)))
    assert period == PrivateKeyUsagePeriod(
        datetime.datetime(2026, 1, 1, tzinfo=UTC),
        datetime.datetime(2027, 6, 15, 12, 30, 45, tzinfo=UTC),
    )


def test_private_key_usage_period_each_bound_alone_and_neither() -> None:
    only_after = parse_private_key_usage_period(seq(tlv(0x81, T1)))
    assert only_after.not_before is None
    assert only_after.not_after is not None
    only_before = parse_private_key_usage_period(seq(tlv(0x80, T0)))
    assert only_before.not_after is None


def test_private_key_usage_period_tags_are_implicit_generalized_time() -> None:
    with pytest.raises(ExtensionError):
        parse_private_key_usage_period(seq(tlv(0x18, T0)))  # universal tag: not the [0] field
    with pytest.raises(ExtensionError):
        parse_private_key_usage_period(seq(tlv(0xA0, tlv(0x18, T0))))  # explicit wrapping
    with pytest.raises(ExtensionError):
        parse_private_key_usage_period(seq(tlv(0x81, T1), tlv(0x80, T0)))  # out of order
    with pytest.raises(ExtensionError):
        parse_private_key_usage_period(tlv(0x31, tlv(0x80, T0)))


def test_private_key_usage_period_times_follow_4_1_2_5_2() -> None:
    # RFC 3280 4.2.1.4: "MUST be specified and interpreted as defined in section 4.1.2.5.2".
    for bad in (b"20260101000000.5Z", b"202601010000Z", b"20260101000000+0100", b"20261301000000Z"):
        with pytest.raises(DerViolation):
            parse_private_key_usage_period(seq(tlv(0x80, bad)))


# ---- subjectDirectoryAttributes (RFC 5280 4.2.1.8, A.1) ---------------------------------------

DOB = (1, 3, 6, 1, 5, 5, 7, 9, 1)  # id-pda-dateOfBirth
DOB_DER = oid("2b06010505070901")
CITIZEN_DER = oid("2b06010505070904")


def test_subject_directory_attributes_types_and_raw_values() -> None:
    when = tlv(0x18, b"19700101120000Z")
    value = seq(
        seq(DOB_DER, tlv(0x31, when)),
        seq(CITIZEN_DER, tlv(0x31, tlv(0x13, b"DE") + tlv(0x13, b"FR"))),
    )
    attrs = parse_subject_directory_attributes(value)
    assert attrs == (
        DirectoryAttribute(DOB, (when,)),
        DirectoryAttribute((1, 3, 6, 1, 5, 5, 7, 9, 4), (tlv(0x13, b"DE"), tlv(0x13, b"FR"))),
    )


def test_subject_directory_attributes_refusals() -> None:
    with pytest.raises(ExtensionError):
        parse_subject_directory_attributes(seq())  # SIZE (1..MAX)
    with pytest.raises(ExtensionError):
        parse_subject_directory_attributes(seq(seq(DOB_DER, tlv(0x31, b""))))  # one value required
    with pytest.raises(ExtensionError):
        parse_subject_directory_attributes(seq(seq(DOB_DER, seq(tlv(0x13, b"DE")))))  # SET OF
    with pytest.raises(ExtensionError):
        parse_subject_directory_attributes(seq(seq(tlv(0x13, b"DE"), tlv(0x31, tlv(0x13, b"DE")))))
    with pytest.raises(ExtensionError):
        parse_subject_directory_attributes(seq(seq(DOB_DER)))
    with pytest.raises(DerViolation):  # DER orders SET OF by encoding
        parse_subject_directory_attributes(
            seq(seq(CITIZEN_DER, tlv(0x31, tlv(0x13, b"FR") + tlv(0x13, b"DE"))))
        )


# ---- dispatch and cross-checks -----------------------------------------------------------------


def _certificate(*extensions: object) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 1, 1)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(9)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
    )
    for ext in extensions:
        builder = builder.add_extension(ext, critical=False)  # type: ignore[arg-type]
    return builder.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)


def test_decode_extension_reads_16_and_9() -> None:
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.x509.oid import ObjectIdentifier

    from asn1core import parse_certificate
    from asn1core.extensions import decode_extension

    sda = seq(seq(DOB_DER, tlv(0x31, tlv(0x18, b"19700101120000Z"))))
    der = _certificate(
        x509.PrivateKeyUsagePeriod(
            datetime.datetime(2026, 1, 1, tzinfo=UTC), datetime.datetime(2027, 1, 1, tzinfo=UTC)
        ),
        x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.9"), sda),
    )
    decoded = {e.oid: decode_extension(e) for e in parse_certificate(der).extensions}
    assert decoded[(2, 5, 29, 16)] == PrivateKeyUsagePeriod(
        datetime.datetime(2026, 1, 1, tzinfo=UTC), datetime.datetime(2027, 1, 1, tzinfo=UTC)
    )
    assert decoded[(2, 5, 29, 9)] == (DirectoryAttribute(DOB, (tlv(0x18, b"19700101120000Z"),)),)


def test_qualifiers_agree_with_cryptography() -> None:
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.x509.oid import ObjectIdentifier

    from asn1core import parse_certificate
    from asn1core.extensions import decode_extension

    policies = x509.CertificatePolicies(
        [
            x509.PolicyInformation(
                ObjectIdentifier("1.2.3.4"),
                [
                    "http://cps.test/",
                    x509.UserNotice(x509.NoticeReference("CertsRUs", [1, 7]), "explicit é"),
                ],
            )
        ]
    )
    der = _certificate(policies)
    (ext,) = [e for e in parse_certificate(der).extensions if e.oid == (2, 5, 29, 32)]
    decoded = decode_extension(ext)
    assert decoded == parse_certificate_policies(ext.value)
    (info,) = parse_certificate_policies(ext.value)
    read = [parse_policy_qualifier(q, raw) for q, raw in info.qualifiers]
    theirs = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(
        x509.CertificatePolicies
    )
    cps, notice = theirs.value[0].policy_qualifiers
    assert read[0] == cps
    assert isinstance(read[1], UserNotice)
    assert read[1].explicit_text is not None
    assert read[1].notice_ref is not None
    assert read[1].explicit_text.text == notice.explicit_text
    assert read[1].notice_ref.organization.text == notice.notice_reference.organization
    assert list(read[1].notice_ref.notice_numbers) == notice.notice_reference.notice_numbers


def test_an_empty_private_key_usage_period_is_refused() -> None:
    """RFC 5280 A.2 paragraph 20, in the normative module: "either notBefore or notAfter MUST be present"
    (row ``dk.pkup-empty``). The same principle as `issuingDistributionPoint`: what the module forbids is
    refused, what binds only the CA is reported. An earlier reading reported the empty period as data."""
    with pytest.raises(ExtensionError) as caught:
        parse_private_key_usage_period(seq())
    assert caught.value.rule == "pkup-empty"
    assert parse_private_key_usage_period(seq(tlv(0x80, T0))).not_before is not None
    assert parse_private_key_usage_period(seq(tlv(0x81, T1))).not_after is not None
