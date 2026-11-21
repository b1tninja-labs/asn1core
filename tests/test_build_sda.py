"""Row `dk.build-gaps`, item 4 (subjectDirectoryAttributes).

Every expected byte string is derived by hand from RFC 5280 4.2.1.8 / A.1 and X.690 (02/2021) 11.6,
not from the builder. The round trips hand the builder's output to asn1core's reader and to
`cryptography`, which has no class for this extension and so carries the octets untouched.
"""

from __future__ import annotations

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID, ObjectIdentifier

from asn1core import parse_certificate
from asn1core.build import (
    SUBJECT_DIRECTORY_ATTRIBUTES_OID,
    csr_attribute,
    extension,
    subject_directory_attributes,
)
from asn1core.errors import BuildError
from asn1core.extensions import DirectoryAttribute, parse_subject_directory_attributes

# id-pda-dateOfBirth 1.3.6.1.5.5.7.9.1 and id-pda-gender 1.3.6.1.5.5.7.9.3 (RFC 3739 Appendix A.1, the 1988 ASN.1 module; 3.2.2 only names the attributes)
DOB = bytes.fromhex("06082b06010505070901")
GENDER = bytes.fromhex("06082b06010505070903")
GT = bytes.fromhex("180f") + b"19700101120000Z"
M = bytes.fromhex("130142")
# Attribute = 30 L { OID (10), SET 31 L { value } }
DOB_ATTR = bytes.fromhex("301d") + DOB + bytes.fromhex("3111") + GT
GENDER_ATTR = bytes.fromhex("300f") + GENDER + bytes.fromhex("3103") + M


def test_oid_is_id_ce_9() -> None:
    # RFC 5280 4.2.1.8: id-ce-subjectDirectoryAttributes ::= { id-ce 9 }, id-ce = 2.5.29
    assert SUBJECT_DIRECTORY_ATTRIBUTES_OID == (2, 5, 29, 9)


def test_one_attribute_vector() -> None:
    spec = subject_directory_attributes(csr_attribute("1.3.6.1.5.5.7.9.1", GT))
    assert spec.value == bytes.fromhex("301f") + DOB_ATTR
    # Extension: 30 28 { 06 03 55 1d 09, 04 21 value }; `critical FALSE` omitted (X.690 11.5)
    assert spec.encode() == bytes.fromhex("30280603551d090421") + spec.value


def test_attributes_keep_the_callers_order() -> None:
    # SEQUENCE OF is not sorted by DER; only SET OF is (X.690 11.6)
    gender = csr_attribute("1.3.6.1.5.5.7.9.3", M)
    assert gender == GENDER_ATTR
    spec = subject_directory_attributes(gender, csr_attribute("1.3.6.1.5.5.7.9.1", GT))
    assert spec.value == bytes.fromhex("3030") + GENDER_ATTR + DOB_ATTR


def test_values_of_one_attribute_are_in_set_of_order() -> None:
    # X.690 11.6: ascending as octet strings. 0c 01 41 sorts before 13 01 62 whatever the order given.
    attr = csr_attribute("1.3.6.1.5.5.7.9.3", bytes.fromhex("130162"), bytes.fromhex("0c0141"))
    assert attr.endswith(bytes.fromhex("31060c0141130162"))
    spec = subject_directory_attributes(attr)
    assert parse_subject_directory_attributes(spec.value)[0].values == (
        bytes.fromhex("0c0141"),
        bytes.fromhex("130162"),
    )


def test_a_hand_built_attribute_in_the_wrong_set_order_is_refused() -> None:
    # The same two values, in the order DER forbids
    wrong = bytes.fromhex("300e") + GENDER + bytes.fromhex("31061301620c0141")
    with pytest.raises(BuildError):
        subject_directory_attributes(wrong)


def test_non_critical_is_the_default_and_the_rfc_mandate() -> None:
    # RFC 5280 4.2.1.8: "Conforming CAs MUST mark this extension as non-critical."
    spec = subject_directory_attributes(DOB_ATTR)
    assert spec.critical is False
    assert spec.mandate == "non-critical"
    assert spec.mandate_problem() is None
    loud = subject_directory_attributes(DOB_ATTR, critical=True)
    assert loud.critical is True
    assert loud.mandate_problem() is not None


def test_an_empty_list_is_refused() -> None:
    # SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
    with pytest.raises(BuildError) as info:
        subject_directory_attributes()
    assert info.value.rule == "sda-empty"


def test_an_attribute_without_a_value_is_refused() -> None:
    # A.1: "at least one value is required". The SET is empty: 30 0c <oid> 31 00
    bare = bytes.fromhex("300c") + DOB + bytes.fromhex("3100")
    with pytest.raises(BuildError) as info:
        subject_directory_attributes(bare)
    assert info.value.rule == "sda-attribute-empty"


def test_csr_attribute_also_refuses_no_value() -> None:
    with pytest.raises(BuildError):
        csr_attribute("1.3.6.1.5.5.7.9.1")


@pytest.mark.parametrize(
    "bad",
    [
        bytes.fromhex("0500"),  # not a SEQUENCE
        bytes.fromhex("3000"),  # no type, no values
        bytes.fromhex("30050603551d09"),  # one component only
        bytes.fromhex("300c") + DOB + bytes.fromhex("0500"),  # values is not a SET
        bytes.fromhex("3003020101"),  # first component is not an OID
    ],
)
def test_a_malformed_attribute_is_refused(bad: bytes) -> None:
    with pytest.raises(BuildError):
        subject_directory_attributes(bad)


def test_reads_back_through_the_reader() -> None:
    spec = subject_directory_attributes(DOB_ATTR, GENDER_ATTR)
    assert parse_subject_directory_attributes(spec.value) == (
        DirectoryAttribute((1, 3, 6, 1, 5, 5, 7, 9, 1), (GT,)),
        DirectoryAttribute((1, 3, 6, 1, 5, 5, 7, 9, 3), (M,)),
    )


def test_agrees_with_the_generic_builder() -> None:
    spec = subject_directory_attributes(DOB_ATTR)
    assert spec == extension((2, 5, 29, 9), spec.value, critical=False, mandate="non-critical")


def test_embeds_in_a_certificate_cryptography_loads() -> None:
    spec = subject_directory_attributes(DOB_ATTR, GENDER_ATTR)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sda")])
    now = datetime.datetime(2026, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.9"), spec.value), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(Encoding.DER)
    ext = x509.load_der_x509_certificate(der).extensions.get_extension_for_oid(
        ObjectIdentifier("2.5.29.9")
    )
    assert isinstance(ext.value, x509.UnrecognizedExtension)
    assert ext.value.value == spec.value
    assert ext.critical is False
    ours = {e.oid: e for e in parse_certificate(der).extensions}
    types = [a.type for a in parse_subject_directory_attributes(ours[(2, 5, 29, 9)].value)]
    assert types == [(1, 3, 6, 1, 5, 5, 7, 9, 1), (1, 3, 6, 1, 5, 5, 7, 9, 3)]
