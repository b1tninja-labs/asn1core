"""Rebuilding a TBSCertificate from a parsed certificate (dk.cert-version-convention).

RFC 5280 A.1: ``Version ::= INTEGER { v1(0), v2(1), v3(2) }``. ``Certificate.version`` is the wire
INTEGER; ``x509_version`` is the certificate version 4.1.2.1 calls v1, v2, v3.
"""

from __future__ import annotations

import datetime
import pathlib

import pytest

from asn1core import parse_certificate
from asn1core.build import (
    algorithm_identifier,
    extension,
    name,
    raw,
    rsa_public_key,
    tbs_certificate,
)
from asn1core.build.primitives import sequence
from asn1core.build.roundtrip import tbs_certificate_from

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
CERTIFICATES = sorted(p for p in FIXTURES.glob("*.der") if not p.name.startswith("crl-"))

_SHA256_RSA = algorithm_identifier((1, 2, 840, 113549, 1, 1, 11))
_WHEN = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
_LATER = datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC)
_SIGNATURE = raw(bytes.fromhex("03020000"))


def _built(version: int, **extra: object) -> bytes:
    """A whole certificate document around a built TBS; the signature is a placeholder."""
    tbs = tbs_certificate(
        serial=7,
        version=version,
        signature_algorithm=_SHA256_RSA,
        issuer=name(("CN", "Issuer")),
        not_before=_WHEN,
        not_after=_LATER,
        subject=name(("CN", "Subject")),
        subject_public_key_info=rsa_public_key((1 << 2047) + 1, 65537),
        profile="der",
        **extra,  # type: ignore[arg-type]
    )
    return sequence(tbs, _SHA256_RSA, _SIGNATURE)


def test_the_version_a_parsed_certificate_reports_rebuilds_unchanged() -> None:
    ext = extension("2.5.29.19", b"\x30\x00", critical=True)
    cases = {
        1: _built(1),
        2: _built(2, issuer_unique_id=(b"\xaa\xbb", 0), subject_unique_id=(b"\xc8", 3)),
        3: _built(3, extensions=[ext]),
    }
    for number, document in cases.items():
        cert = parse_certificate(document)
        assert cert.version == number - 1  # the wire INTEGER, as before
        assert cert.x509_version == number
        assert tbs_certificate_from(cert) == cert.tbs_certificate


def test_x509_version_is_the_wire_integer_plus_one_for_every_vendored_certificate() -> None:
    for path in CERTIFICATES:
        cert = parse_certificate(path.read_bytes())
        assert cert.x509_version in (1, 2, 3)
        assert cert.x509_version == cert.version + 1


@pytest.mark.parametrize("path", CERTIFICATES, ids=lambda p: p.name)
def test_tbs_certificate_from_rebuilds_the_same_tbs(path: pathlib.Path) -> None:
    cert = parse_certificate(path.read_bytes())
    assert tbs_certificate_from(cert) == cert.tbs_certificate


def test_a_v1_certificate_has_no_version_field_and_a_v3_one_has_a0_03_02_01_02() -> None:
    v1 = parse_certificate(_built(1))
    assert bytes.fromhex("a003020100") not in tbs_certificate_from(v1)[:12]
    assert bytes.fromhex("a003") not in tbs_certificate_from(v1)[:8]
    ext = extension("2.5.29.19", b"\x30\x00", critical=False)
    v3 = parse_certificate(_built(3, extensions=[ext]))
    assert bytes.fromhex("a003020102") in tbs_certificate_from(v3)[:12]


def test_an_override_changes_only_that_field() -> None:
    cert = parse_certificate((FIXTURES / "root-rsa.der").read_bytes())
    edited = tbs_certificate_from(cert, serial=cert.serial + 1)
    assert edited != cert.tbs_certificate
    again = parse_certificate(
        sequence(edited, cert.signature_algorithm_raw, raw(bytes.fromhex("030100")))
    )
    assert again.serial == cert.serial + 1
    assert again.version == cert.version
    assert again.issuer == cert.issuer
    assert again.subject == cert.subject
    assert again.validity == cert.validity
    assert again.subject_public_key_info == cert.subject_public_key_info
    assert again.extensions == cert.extensions
    # and putting the serial back gives the original bytes again
    assert tbs_certificate_from(cert, serial=cert.serial) == cert.tbs_certificate


def test_an_override_of_the_version_uses_the_certificate_version() -> None:
    cert = parse_certificate(_built(1))
    upgraded = tbs_certificate_from(cert, version=2)
    again = parse_certificate(sequence(upgraded, _SHA256_RSA, _SIGNATURE))
    assert again.x509_version == 2
