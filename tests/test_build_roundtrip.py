"""Property tests: whatever the builder accepts, two independent readers agree with it.

Hypothesis picks the values; the readers are asn1core's strict `parse_certificate` and `cryptography`,
neither of which shares code with the builder. A value the builder refuses is skipped, not failed: the
property is "accepted implies read back identically", and the refusal rules have their own tests.
"""

from __future__ import annotations

import datetime

from build_support import ECDSA_SHA256, SECP256R1, ec_signer
from cryptography import x509
from cryptography.x509.oid import NameOID
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from asn1core import BuildError, decode, parse_certificate, validate_der
from asn1core.build import (
    basic_constraints,
    certificate,
    dns_name,
    name,
    rfc822_name,
    subject_alt_name,
    tbs_certificate,
)

SIGNER = ec_signer()
ISSUER = name(("CN", "issuer"))

# Characters a DirectoryString can carry: no surrogates, no NUL (a C-string reader's terminator), and
# no other control characters, which UTF8String permits but which no CA issues.
TEXT = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs", "Cc"),
        blacklist_characters="￾￿",
    ),
    min_size=1,
    max_size=64,
)


def _certificate(**overrides: object) -> bytes:
    fields: dict[str, object] = {
        "serial": 1,
        "signature_algorithm": SIGNER.algorithm,
        "issuer": ISSUER,
        "not_before": datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        "not_after": datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC),
        "subject": name(("CN", "subject")),
        "subject_public_key_info": SIGNER.spki,
    }
    fields.update(overrides)
    tbs = tbs_certificate(**fields)  # type: ignore[arg-type]
    return certificate(tbs, SIGNER.algorithm, SIGNER.sign(tbs))


@settings(max_examples=75, deadline=None)
@given(TEXT)
def test_any_common_name_the_builder_accepts_is_read_back_unchanged(text: str) -> None:
    der = _certificate(subject=name(("CN", text)))
    validate_der(der)
    assert parse_certificate(der).subject.first("2.5.4.3") == text
    cert = x509.load_der_x509_certificate(der)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == text


@settings(max_examples=75, deadline=None)
@given(st.integers(min_value=1, max_value=2**159 - 1))
def test_any_conforming_serial_round_trips(serial: int) -> None:
    der = _certificate(serial=serial)
    assert parse_certificate(der).serial == serial
    assert x509.load_der_x509_certificate(der).serial_number == serial


@settings(max_examples=75, deadline=None)
@given(
    st.datetimes(
        min_value=datetime.datetime(1950, 1, 1),
        max_value=datetime.datetime(9999, 12, 31, 23, 59, 59),
    ).map(lambda moment: moment.replace(microsecond=0, tzinfo=datetime.UTC))
)
def test_any_validity_instant_round_trips_with_the_right_choice(moment: datetime.datetime) -> None:
    der = _certificate(not_after=moment)
    validity = parse_certificate(der).validity
    assert validity.not_after == moment
    tbs = decode(parse_certificate(der).tbs_certificate, der=True)[0]
    assert tbs.children[3].children[1].tag.number == (23 if moment.year < 2050 else 24)
    assert x509.load_der_x509_certificate(der).not_valid_after_utc == moment


LABEL = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?", fullmatch=True)


@settings(max_examples=75, deadline=None)
@given(st.lists(LABEL, min_size=1, max_size=4), st.booleans(), st.integers(0, 5))
def test_san_names_and_basic_constraints_round_trip(
    labels: list[str], ca: bool, path_len: int
) -> None:
    host = ".".join(labels)
    try:
        san = subject_alt_name(dns_name(host), rfc822_name(f"user@{host}"))
    except BuildError:
        assume(False)
    constraints = basic_constraints(ca, path_len if ca else None)
    der = _certificate(extensions=[san, constraints], profile="der")
    cert = x509.load_der_x509_certificate(der)
    found = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert found.get_values_for_type(x509.DNSName) == [host]
    assert found.get_values_for_type(x509.RFC822Name) == [f"user@{host}"]
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert (bc.ca, bc.path_length) == (ca, path_len if ca else None)
    assert [e.critical for e in parse_certificate(der).extensions] == [False, ca]


def test_the_module_constants_name_what_the_signer_uses() -> None:
    assert SECP256R1 == (1, 2, 840, 10045, 3, 1, 7)
    assert SIGNER.algorithm == ECDSA_SHA256
