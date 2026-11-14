"""Row `dk.build-gaps`: GeneralizedTime with a fraction, RSASSA-PSS parameters, policy qualifiers and
privateKeyUsagePeriod.

Every expected byte string here is derived by hand from the clause cited beside it, not from the
builder; the round trips then hand the builder's output to `cryptography`, an independent reader.
"""

from __future__ import annotations

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from asn1core import decode
from asn1core.build import (
    ID_QT_UNOTICE,
    ID_RSASSA_PSS,
    certificate,
    certificate_policies,
    cps_qualifier,
    generalized_time,
    generalized_time_fraction,
    name,
    policy_information,
    private_key_usage_period,
    rsa_public_key,
    rsassa_pss,
    rsassa_pss_params,
    tbs_certificate,
    user_notice_qualifier,
)
from asn1core.errors import BuildError

UTC = datetime.UTC
NOW = datetime.datetime(2026, 11, 13, 12, 0, 0, tzinfo=UTC)
YEAR = datetime.timedelta(days=365)

# --- (1) GeneralizedTime with a fraction of a second -------------------------------------------
# X.690 (02/2021) 11.7.1-11.7.4: "Z", seconds present, trailing zeros of the fraction omitted, and
# with a zero fraction both the fraction and the decimal point omitted; the point is ".".


def test_fraction_trailing_zeros_are_omitted() -> None:
    # X.690 11.7.3 example: "26.5200" shall be represented as "26.52".
    when = datetime.datetime(2026, 11, 13, 12, 0, 26, 520000, tzinfo=UTC)
    assert generalized_time_fraction(when) == b"\x18\x12" + b"20261113120026.52Z"


def test_rfc3161_example_with_one_fraction_digit() -> None:
    # RFC 3161 2.4.2: "19920722132100.3Z" is listed as a valid representation.
    when = datetime.datetime(1992, 7, 22, 13, 21, 0, 300000, tzinfo=UTC)
    assert generalized_time_fraction(when) == b"\x18\x11" + b"19920722132100.3Z"


def test_zero_fraction_drops_the_decimal_point() -> None:
    # X.690 11.7.3: "26.000" shall be represented as "26"; RFC 3161's "19920521000000Z" (11.7.5 midnight).
    when = datetime.datetime(1992, 5, 21, 0, 0, 0, 0, tzinfo=UTC)
    assert generalized_time_fraction(when) == b"\x18\x0f" + b"19920521000000Z"
    assert generalized_time_fraction(when) == generalized_time(when)


def test_fraction_keeps_leading_zeros() -> None:
    when = datetime.datetime(2026, 11, 13, 12, 0, 0, 1, tzinfo=UTC)
    assert generalized_time_fraction(when) == b"\x18\x16" + b"20261113120000.000001Z"


def test_fraction_is_converted_to_zulu() -> None:
    plus_one = datetime.timezone(datetime.timedelta(hours=1))
    when = datetime.datetime(2026, 1, 1, 1, 0, 0, 500000, tzinfo=plus_one)
    assert generalized_time_fraction(when) == b"\x18\x11" + b"20260101000000.5Z"


def test_fraction_refuses_a_naive_datetime() -> None:
    with pytest.raises(BuildError):
        generalized_time_fraction(datetime.datetime(2026, 1, 1, 0, 0, 0, 500000))


def test_generalized_time_still_refuses_a_fraction() -> None:
    # RFC 5280 4.1.2.5.2: certificate GeneralizedTime "MUST NOT include fractional seconds".
    with pytest.raises(BuildError):
        generalized_time(datetime.datetime(2026, 1, 1, 0, 0, 0, 500000, tzinfo=UTC))


def test_fraction_frames_as_one_ber_element() -> None:
    encoded = generalized_time_fraction(datetime.datetime(2026, 1, 1, 0, 0, 0, 250, tzinfo=UTC))
    node, end = decode(encoded)
    assert end == len(encoded)
    assert node.payload == b"20260101000000.00025Z"


# --- (3) RSASSA-PSS-params, RFC 4055 3.1 -------------------------------------------------------

PSS_OID = bytes.fromhex("06092a864886f70d01010a")  # pkcs-1 10
MGF1_OID = bytes.fromhex("06092a864886f70d010108")  # pkcs-1 8
SHA1_ID = bytes.fromhex("300906052b0e03021a0500")  # sha1Identifier, NULL (RFC 4055 2.1)
SHA256_ID = bytes.fromhex("300d06096086480165030402010500")  # sha256Identifier, NULL


def test_pss_sha1_defaults_elide_every_field() -> None:
    # 3.1: rSASSA-PSS-Default-Identifier; signers "MUST omit" hashAlgorithm for SHA-1,
    # maskGenAlgorithm for MGF1-SHA-1 and trailerField; saltLength DEFAULT 20 (X.690 11.5).
    assert rsassa_pss_params("sha1") == b"\x30\x00"
    assert rsassa_pss("sha1") == b"\x30\x0d" + PSS_OID + b"\x30\x00"


def test_pss_sha256_salt_32_encodes_all_three_non_default_fields() -> None:
    hash_field = b"\xa0\x0f" + SHA256_ID
    mgf = b"\x30\x1a" + MGF1_OID + SHA256_ID
    mgf_field = b"\xa1\x1c" + mgf
    salt_field = b"\xa2\x03\x02\x01\x20"
    params = b"\x30\x34" + hash_field + mgf_field + salt_field
    assert (
        rsassa_pss_params("sha256") == params
    )  # salt defaults to the hash length (3.1 saltLength)
    assert rsassa_pss_params("sha256", salt_length=32) == params
    assert rsassa_pss("sha256") == b"\x30\x41" + PSS_OID + params


def test_pss_salt_of_20_is_elided_with_a_sha256_hash() -> None:
    params = rsassa_pss_params("sha256", salt_length=20)
    assert (
        params == b"\x30\x2f" + b"\xa0\x0f" + SHA256_ID + b"\xa1\x1c\x30\x1a" + MGF1_OID + SHA256_ID
    )


def test_pss_sha1_with_another_salt_keeps_only_the_salt() -> None:
    assert rsassa_pss_params("sha1", salt_length=32) == b"\x30\x05\xa2\x03\x02\x01\x20"


def test_pss_mgf_hash_may_differ_from_the_message_hash() -> None:
    params = rsassa_pss_params("sha1", mgf_hash="sha256", salt_length=20)
    assert params == b"\x30\x1e" + b"\xa1\x1c\x30\x1a" + MGF1_OID + SHA256_ID
    assert SHA1_ID not in params


@pytest.mark.parametrize(
    ("kwargs", "rule"),
    [
        ({"hash_algorithm": "md5"}, "pss-hash"),
        ({"hash_algorithm": "sha256", "mgf_hash": "sha3-256"}, "pss-hash"),
        ({"hash_algorithm": "sha256", "salt_length": -1}, "pss-salt"),
    ],
)
def test_pss_refuses_what_rfc4055_does_not_define(kwargs: dict[str, object], rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        rsassa_pss_params(**kwargs)  # type: ignore[arg-type]
    assert caught.value.rule == rule


def test_pss_identifier_matches_cryptography_and_signs_a_certificate_it_verifies() -> None:
    key = rsa.generate_private_key(65537, 2048)
    numbers = key.public_key().public_numbers()
    algorithm = rsassa_pss("sha256", salt_length=32)
    subject = name(("CN", "PSS test"))
    tbs = tbs_certificate(
        serial=1,
        signature_algorithm=algorithm,
        issuer=subject,
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=subject,
        subject_public_key_info=rsa_public_key(numbers.n, numbers.e),
    )
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
    der = certificate(tbs, algorithm, key.sign(tbs, pss, hashes.SHA256()))
    loaded = x509.load_der_x509_certificate(der)
    assert loaded.signature_algorithm_oid == x509.SignatureAlgorithmOID.RSASSA_PSS
    params = loaded.signature_algorithm_parameters
    assert isinstance(params, padding.PSS)
    assert isinstance(loaded.signature_hash_algorithm, hashes.SHA256)
    loaded.verify_directly_issued_by(loaded)

    # cryptography's own builder writes the same AlgorithmIdentifier for the same choice.
    theirs = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + YEAR)
        .sign(key, hashes.SHA256(), rsa_padding=pss)
    )
    outer, _ = decode(theirs.public_bytes(serialization.Encoding.DER))
    assert outer.children[1].raw == algorithm
    assert ID_RSASSA_PSS == (1, 2, 840, 113549, 1, 1, 10)


# --- (4) policy qualifiers (RFC 5280 4.2.1.4) and privateKeyUsagePeriod ------------------------

UNOTICE_OID = bytes.fromhex("06082b06010505070202")  # id-qt 2
CPS_OID = bytes.fromhex("06082b06010505070201")  # id-qt 1


def test_cps_qualifier_is_an_ia5_uri() -> None:
    uri = "http://x/"
    assert cps_qualifier(uri) == b"\x30\x15" + CPS_OID + b"\x16\x09" + uri.encode()


def test_user_notice_with_explicit_text_only() -> None:
    # UserNotice ::= SEQUENCE { noticeRef OPTIONAL, explicitText DisplayText OPTIONAL }, UTF8String.
    assert user_notice_qualifier("Hi") == b"\x30\x10" + UNOTICE_OID + b"\x30\x04\x0c\x02Hi"
    assert ID_QT_UNOTICE == (1, 3, 6, 1, 5, 5, 7, 2, 2)


def test_user_notice_with_a_notice_reference() -> None:
    # NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers SEQUENCE OF INTEGER }
    notice_ref = b"\x30\x0d" + b"\x0c\x03Org" + b"\x30\x06\x02\x01\x01\x02\x01\x02"
    body = b"\x30\x13" + notice_ref + b"\x16\x02Hi"
    got = user_notice_qualifier("Hi", organization="Org", notice_numbers=(1, 2), encoding="ia5")
    assert got == b"\x30\x1f" + UNOTICE_OID + body


@pytest.mark.parametrize(
    ("args", "kwargs", "rule"),
    [
        (("",), {}, "display-text-size"),
        (("x" * 201,), {}, "display-text-size"),
        (("Hi",), {"encoding": "bmp"}, "explicit-text-encoding"),
        (("Hi",), {"encoding": "visible"}, "explicit-text-encoding"),
        (("Hi",), {"notice_numbers": (1,)}, "notice-reference"),
        (("é",), {"encoding": "ia5"}, "ia5string-alphabet"),
    ],
)
def test_user_notice_refusals(args: tuple[str], kwargs: dict[str, object], rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        user_notice_qualifier(*args, **kwargs)  # type: ignore[arg-type]
    assert caught.value.rule == rule


def test_explicit_text_of_200_characters_is_accepted() -> None:
    assert user_notice_qualifier("é" * 200).startswith(b"\x30")


def test_private_key_usage_period_vectors() -> None:
    # RFC 5280 A.2 (IMPLICIT TAGS): SEQUENCE { notBefore [0] GeneralizedTime OPTIONAL, notAfter [1] ... }
    stamp = b"20261113120000Z"
    only_before = private_key_usage_period(not_before=NOW)
    assert only_before.oid == (2, 5, 29, 16)
    assert only_before.critical is False
    assert only_before.value == b"\x30\x11\x80\x0f" + stamp
    both = private_key_usage_period(not_before=NOW, not_after=NOW)
    assert both.value == b"\x30\x22\x80\x0f" + stamp + b"\x81\x0f" + stamp
    assert private_key_usage_period(not_after=NOW).value == b"\x30\x11\x81\x0f" + stamp


def test_private_key_usage_period_refusals() -> None:
    # RFC 3280 4.2.1.4: "unless at least one of the two components is present"; GeneralizedTime as
    # 4.1.2.5.2 defines it, so no fraction.
    with pytest.raises(BuildError) as caught:
        private_key_usage_period()
    assert caught.value.rule == "private-key-usage-period-empty"
    with pytest.raises(BuildError):
        private_key_usage_period(not_before=NOW.replace(microsecond=5))


def test_qualifiers_and_private_key_usage_period_read_back_through_cryptography() -> None:
    key = rsa.generate_private_key(65537, 2048)
    numbers = key.public_key().public_numbers()
    subject = name(("CN", "policy test"))
    policy = (1, 3, 6, 1, 4, 1, 99999, 1)
    algorithm = rsassa_pss("sha256")
    tbs = tbs_certificate(
        serial=7,
        signature_algorithm=algorithm,
        issuer=subject,
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=subject,
        subject_public_key_info=rsa_public_key(numbers.n, numbers.e),
        extensions=[
            certificate_policies(
                policy_information(
                    policy,
                    qualifiers=(
                        cps_qualifier("https://example.com/cps"),
                        user_notice_qualifier(
                            "Relying parties beware", organization="Example", notice_numbers=(3, 1)
                        ),
                    ),
                )
            ),
            private_key_usage_period(not_before=NOW, not_after=NOW + YEAR),
        ],
    )
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
    loaded = x509.load_der_x509_certificate(
        certificate(tbs, algorithm, key.sign(tbs, pss, hashes.SHA256()))
    )
    loaded.verify_directly_issued_by(loaded)
    policies = loaded.extensions.get_extension_for_class(x509.CertificatePolicies).value
    (info,) = list(policies)
    assert info.policy_identifier.dotted_string == "1.3.6.1.4.1.99999.1"
    assert info.policy_qualifiers is not None
    cps, notice = info.policy_qualifiers
    assert cps == "https://example.com/cps"
    assert isinstance(notice, x509.UserNotice)
    assert notice.explicit_text == "Relying parties beware"
    assert notice.notice_reference is not None
    assert notice.notice_reference.organization == "Example"
    assert notice.notice_reference.notice_numbers == [3, 1]
    period = loaded.extensions.get_extension_for_class(x509.PrivateKeyUsagePeriod)
    assert period.critical is False
    assert period.value.not_before == NOW.replace(tzinfo=None)
    assert period.value.not_after == (NOW + YEAR).replace(tzinfo=None)


def test_policy_information_cps_uri_shortcut_still_works() -> None:
    assert policy_information((2, 5, 29, 32, 0), cps_uri="http://x/") == (
        b"\x30\x1f\x06\x04\x55\x1d\x20\x00" + b"\x30\x17" + cps_qualifier("http://x/")
    )
