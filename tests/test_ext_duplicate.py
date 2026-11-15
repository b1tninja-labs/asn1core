"""Row ``dk.ext-duplicate``: a certificate carries each extension at most once.

RFC 5280 4.2 paragraph 2: "A certificate MUST NOT include more than one instance of a particular
extension." The sentence binds the certificate (and so the issuer that generates it) and sits in
the certificate-extensions section. Sections 5.2 and 5.3, which profile CRL and CRL entry
extensions, carry no such sentence (read 2026-11-14), so `parse_crl` is deliberately unchanged
here. No update to RFC 5280 listed by `rfc_info` alters it.
"""

from __future__ import annotations

import datetime

import pytest

from asn1core import CertificateError, parse_certificate, parse_crl
from asn1core.build import (
    algorithm_identifier,
    boolean,
    explicit,
    integer,
    name,
    null,
    object_identifier,
    octet_string,
    raw,
    rsa_public_key,
    sequence,
    time,
)

BASIC_CONSTRAINTS = (2, 5, 29, 19)
KEY_USAGE = (2, 5, 29, 15)
SIGNATURE = algorithm_identifier((1, 2, 840, 113549, 1, 1, 11), null())
WHEN = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)


def _ext(oid: tuple[int, ...], critical: bool = False) -> bytes:
    return sequence(
        object_identifier(oid),
        boolean(True) if critical else None,
        octet_string(sequence()),
    )


def _certificate(*extensions: bytes) -> bytes:
    tbs = sequence(
        explicit(0, integer(2)),
        integer(1),
        SIGNATURE,
        name(("CN", "ca")),
        sequence(time(WHEN), time(WHEN + datetime.timedelta(days=1))),
        name(("CN", "ca")),
        rsa_public_key(0xC0FFEE * 2**64 + 1, 65537),
        explicit(3, sequence(*extensions)),
    )
    return sequence(tbs, SIGNATURE, raw(b"\x03\x02\x00\x00"))


def test_a_duplicated_extension_is_refused_strictly_and_reported_leniently() -> None:
    der = _certificate(_ext(BASIC_CONSTRAINTS, True), _ext(KEY_USAGE), _ext(BASIC_CONSTRAINTS))
    with pytest.raises(CertificateError) as caught:
        parse_certificate(der)
    assert caught.value.rule == "duplicate-extension"
    assert "2.5.29.19" in str(caught.value)

    parsed = parse_certificate(der, lenient_values=True)
    assert [d.rule for d in parsed.defects] == ["duplicate-extension"]
    assert len(parsed.extensions) == 3, "lenient reading keeps every copy"
    assert parsed.duplicate_extensions == (BASIC_CONSTRAINTS,)


def test_identical_or_differently_critical_copies_are_still_duplicates() -> None:
    for pair in ((_ext(KEY_USAGE), _ext(KEY_USAGE)), (_ext(KEY_USAGE), _ext(KEY_USAGE, True))):
        with pytest.raises(CertificateError) as caught:
            parse_certificate(_certificate(*pair))
        assert caught.value.rule == "duplicate-extension"


def test_extension_lookup_never_picks_one_of_several() -> None:
    parsed = parse_certificate(
        _certificate(_ext(BASIC_CONSTRAINTS), _ext(BASIC_CONSTRAINTS, True), _ext(KEY_USAGE)),
        lenient_values=True,
    )
    with pytest.raises(CertificateError) as caught:
        parsed.extension("2.5.29.19")
    assert caught.value.rule == "duplicate-extension"
    # A single, or an absent, OID still answers as before.
    found = parsed.extension("2.5.29.15")
    assert found is not None
    assert found.oid == KEY_USAGE
    assert parsed.extension("2.5.29.17") is None


def test_distinct_extensions_are_unaffected() -> None:
    parsed = parse_certificate(_certificate(_ext(BASIC_CONSTRAINTS), _ext(KEY_USAGE)))
    assert parsed.duplicate_extensions == ()
    assert parsed.defects == ()


def test_the_rule_does_not_depend_on_the_der_path() -> None:
    der = _certificate(_ext(KEY_USAGE), _ext(KEY_USAGE))
    with pytest.raises(CertificateError) as caught:
        parse_certificate(der, der=False)
    assert caught.value.rule == "duplicate-extension"


def test_crl_extensions_are_not_covered_by_the_certificate_rule() -> None:
    """RFC 5280 5.2 and 5.3 state no duplicate rule, so a CRL with two copies still parses."""
    tbs = sequence(
        integer(1),
        SIGNATURE,
        name(("CN", "ca")),
        time(WHEN),
        time(WHEN + datetime.timedelta(days=1)),
        None,
        explicit(0, sequence(_ext(KEY_USAGE), _ext(KEY_USAGE))),
    )
    parse_crl(sequence(tbs, SIGNATURE, raw(b"\x03\x02\x00\x00")))
