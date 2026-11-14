"""Row ``dk.corpus``, negative-canonical half: real certificates, one DER rule broken, lengths re-derived.

Each case takes a vendored certificate, changes one object at a real object boundary so that it breaks
exactly one DER restriction, and re-serialises the document with every enclosing length derived again
(`tests/mutate.py`, which does not use asn1core). The result is well-framed BER that is not DER, so:

(a) asn1core's DER path refuses it with the named rule - ``DerViolation.rule`` from ``decode`` (or from
    ``decode_extension`` when the broken object sits inside an ``extnValue``), ``CertificateError.rule``
    from ``parse_certificate`` where only the certificate grammar can see the fault (an encoded DEFAULT);
(b) asn1core's BER path still frames it, to the last octet;
(c) ``cryptography`` (a second implementation, Rust ``asn1``) is asked the same question, and its answer
    is pinned in ``CRYPTOGRAPHY_VERDICT``. Where it accepts what X.690 forbids, the expectation for
    asn1core does not move: the clause decides, and the disagreement is recorded in ROADMAP.md.

Every expected rule comes from Rec. ITU-T X.690 (02/2021), read through the primarysource ``itu_*`` tools on
2026-11-14, never from asn1core's output (AGENTS.md invariant 7):

* §10.1 "The definite form of length encoding shall be used, encoded in the minimum number of octets."
  (§8.1.3.5 NOTE 2 makes extra length octets a sender's option in BER, so the mutant is legal BER.)
* §8.3.2 the first octet and bit 8 of the second "a) shall not all be ones; and b) shall not all be zero".
* §11.1 TRUE's "single contents octet shall have all eight bits set to one" (§8.2.2: any non-zero in BER).
* §11.2.1 "Each unused bit in the final octet ... shall be set to zero."
* §10.2 "For bitstring, octetstring and restricted character string types, the constructed form of
  encoding shall not be used."
* §11.5 no encoding "for any component value which is equal to its default value".
* §11.6 set-of components "shall appear in ascending order", compared as zero-padded octet strings.

The certdata corpus is deliberately not used: these are the four certificate fixtures.
"""

from __future__ import annotations

import re
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import mutate as m
import pytest
from cryptography import x509

from asn1core import (
    CertificateError,
    DecodeError,
    DerViolation,
    decode,
    parse_certificate,
)
from asn1core.extensions import decode_extension

FIXTURES = Path(__file__).parent / "fixtures"
CERTIFICATES = ("root-rsa.der", "root-ecdsa.der", "multivalue-rdn.der", "ecdsa-padded-r.der")

BASIC_CONSTRAINTS = (2, 5, 29, 19)
KEY_USAGE = (2, 5, 29, 15)
SUBJECT_KEY_IDENTIFIER = (2, 5, 29, 14)

Mutation = Callable[[m.Tlv], None]


@dataclass(frozen=True)
class Case:
    """One mutant. ``layer`` says which asn1core entry point owns the refusal:

    ``decode`` - the whole document under ``decode(der=True)``; ``extension`` - the mutated extension's
    value under ``decode_extension`` (the certificate grammar treats ``extnValue`` as an opaque OCTET
    STRING, so the whole-document DER check rightly passes); ``certificate`` - ``parse_certificate``,
    because only the X.509 grammar knows a DEFAULT.
    """

    name: str
    fixture: str
    mutation: Mutation
    rule: str
    clause: str
    layer: str = "decode"
    prepare: Mutation | None = None
    extension: tuple[int, ...] | None = None


# --- mutations; each changes one node in place and leaves the lengths to `m.encode` ---


def serial_length_long_form(cert: m.Tlv) -> None:
    node = m.serial(cert)
    assert len(node.content or b"") < 0x80  # vacuity: short form is the minimal one here
    node.long_form = 1


def outer_length_extra_octet(cert: m.Tlv) -> None:
    length = len(m.encode(cert)) - 4  # every fixture is 256..65535 octets: minimal is 82 xx xx
    assert 0x100 <= length <= 0xFFFF
    cert.long_form = 3


def serial_redundant_leading_octet(cert: m.Tlv) -> None:
    """Prepend the sign-extension octet: 00 before a non-negative first octet, FF before a negative one.

    The value is unchanged (two's complement), and §8.3.2 a) or b) is broken.
    """
    node = m.serial(cert)
    content = node.content or b""
    node.content = (b"\x00" if content[0] < 0x80 else b"\xff") + content


def serial_negative_minus_128(cert: m.Tlv) -> None:
    """Preparation: replace the serial with -128, canonically one octet ``80``."""
    m.serial(cert).content = b"\x80"


def signature_unused_bit_set(cert: m.Tlv) -> None:
    node = m.signature_value(cert)
    content = node.content or b""
    assert content[0] == 0  # vacuity: a signature is whole octets
    node.content = b"\x01" + content[1:-1] + bytes([content[-1] | 0x01])


def signature_constructed(cert: m.Tlv) -> None:
    _make_constructed(m.signature_value(cert))


def tbs_indefinite(cert: m.Tlv) -> None:
    m.tbs(cert).indefinite = True


def subject_indefinite(cert: m.Tlv) -> None:
    m.subject(cert).indefinite = True


def _make_constructed(node: m.Tlv) -> None:
    """One primitive segment inside the constructed form of the same type (X.690 8.6.4, 8.7.3, 8.23.6)."""
    segment = m.Tlv(tag=node.tag, original_length=b"", content=node.content)
    node.tag = bytes([node.tag[0] | 0x20]) + node.tag[1:]
    node.content = None
    node.children = [segment]


def critical_true_as_01(cert: m.Tlv) -> None:
    flag = m.extension(cert, BASIC_CONSTRAINTS).kids()[1]
    assert flag.tag == b"\x01"
    assert flag.content == b"\xff"
    flag.content = b"\x01"


def ca_true_as_01(cert: m.Tlv) -> None:
    inner = m.open_inner(m.extension(cert, BASIC_CONSTRAINTS).kids()[-1])
    ca = inner.kids()[0]
    assert ca.tag == b"\x01"
    assert ca.content == b"\xff"
    ca.content = b"\x01"


def key_usage_unused_bit_set(cert: m.Tlv) -> None:
    bits = m.open_inner(m.extension(cert, KEY_USAGE).kids()[-1])
    content = bits.content or b""
    unused = content[0]
    assert 0 < unused < 8  # vacuity: a padding bit exists
    assert content[-1] & 1 == 0  # ... and is zero
    bits.content = content[:-1] + bytes([content[-1] | 0x01])


def extn_value_constructed(cert: m.Tlv) -> None:
    _make_constructed(m.extension(cert, SUBJECT_KEY_IDENTIFIER).kids()[-1])


def subject_printable_constructed(cert: m.Tlv) -> None:
    value = m.subject(cert).kids()[0].kids()[0].kids()[1]
    assert value.tag == b"\x13"  # PrintableString
    _make_constructed(value)


def _set_order_key(encoding: bytes, width: int) -> bytes:
    """§11.6: compared as octet strings, the shorter padded at its trailing end with 0-octets."""
    return encoding.ljust(width, b"\x00")


def rdn_set_reversed(cert: m.Tlv) -> None:
    rdn = next(r for r in m.subject(cert).kids() if len(r.kids()) > 1)
    encodings = [m.encode(child) for child in rdn.kids()]
    width = max(len(e) for e in encodings)
    keys = [_set_order_key(e, width) for e in encodings]
    assert keys == sorted(keys)  # canonical
    assert len(set(keys)) == len(keys)  # and strictly ordered
    rdn.children = list(reversed(rdn.kids()))


def critical_false_encoded(cert: m.Tlv) -> None:
    ext = m.extension(cert, SUBJECT_KEY_IDENTIFIER)
    assert len(ext.kids()) == 2  # vacuity: DER omitted the DEFAULT
    ext.kids().insert(1, m.Tlv(tag=b"\x01", original_length=b"", content=b"\x00"))


def version_v1_encoded(cert: m.Tlv) -> None:
    fields = m.tbs(cert).kids()
    assert fields[0].tag != m.VERSION_SLOT  # vacuity: a v1 certificate that omitted the DEFAULT
    version = m.Tlv(tag=b"\x02", original_length=b"", content=b"\x00")
    fields.insert(0, m.Tlv(tag=m.VERSION_SLOT, original_length=b"", children=[version]))


GENERIC: tuple[tuple[str, Mutation, str, str], ...] = (
    ("serial-length-long-form", serial_length_long_form, "length-not-minimal", "X.690 10.1"),
    ("outer-length-extra-octet", outer_length_extra_octet, "length-not-minimal", "X.690 10.1"),
    (
        "serial-leading-sign-octet",
        serial_redundant_leading_octet,
        "integer-not-minimal",
        "X.690 8.3.2",
    ),
    ("signature-unused-bit", signature_unused_bit_set, "bit-string-unused-nonzero", "X.690 11.2.1"),
    ("signature-constructed", signature_constructed, "constructed-string", "X.690 10.2"),
    ("tbs-indefinite", tbs_indefinite, "indefinite-length", "X.690 10.1"),
    ("subject-indefinite", subject_indefinite, "indefinite-length", "X.690 10.1"),
)

CASES: tuple[Case, ...] = (
    *(
        Case(f"{name}@{fixture}", fixture, mutation, rule, clause)
        for name, mutation, rule, clause in GENERIC
        for fixture in CERTIFICATES
    ),
    Case(
        "serial-leading-ff@root-rsa.der",
        "root-rsa.der",
        serial_redundant_leading_octet,
        "integer-not-minimal",
        "X.690 8.3.2 a)",
        prepare=serial_negative_minus_128,
    ),
    Case(
        "critical-true-01@root-ecdsa.der",
        "root-ecdsa.der",
        critical_true_as_01,
        "boolean-not-canonical",
        "X.690 11.1",
    ),
    Case(
        "critical-true-01@ecdsa-padded-r.der",
        "ecdsa-padded-r.der",
        critical_true_as_01,
        "boolean-not-canonical",
        "X.690 11.1",
    ),
    Case(
        "ca-true-01@root-ecdsa.der",
        "root-ecdsa.der",
        ca_true_as_01,
        "boolean-not-canonical",
        "X.690 11.1",
        layer="extension",
        extension=BASIC_CONSTRAINTS,
    ),
    Case(
        "key-usage-unused-bit@root-ecdsa.der",
        "root-ecdsa.der",
        key_usage_unused_bit_set,
        "bit-string-unused-nonzero",
        "X.690 11.2.1",
        layer="extension",
        extension=KEY_USAGE,
    ),
    Case(
        "extn-value-constructed@root-ecdsa.der",
        "root-ecdsa.der",
        extn_value_constructed,
        "constructed-string",
        "X.690 10.2",
    ),
    Case(
        "subject-printable-constructed@root-rsa.der",
        "root-rsa.der",
        subject_printable_constructed,
        "constructed-string",
        "X.690 10.2",
    ),
    Case(
        "rdn-set-of-reversed@multivalue-rdn.der",
        "multivalue-rdn.der",
        rdn_set_reversed,
        "set-of-unsorted",
        "X.690 11.6",
    ),
    Case(
        "critical-false-encoded@root-ecdsa.der",
        "root-ecdsa.der",
        critical_false_encoded,
        "default-encoded",
        "X.690 11.5",
        layer="certificate",
    ),
    Case(
        "version-v1-encoded@root-rsa.der",
        "root-rsa.der",
        version_v1_encoded,
        "default-encoded",
        "X.690 11.5",
        layer="certificate",
    ),
)

# What `cryptography` 46.0.7 says about each mutant, by mutation: the Rust `asn1` ParseError kind it
# refuses with (measured 2026-11-14, each at the mutated field's own location), "accepts", or
# "crash:<exception>" for a refusal that is not the documented ValueError. X.690 forbids every one of
# these, so anything but a ParseError kind is a disagreement, listed in ROADMAP.md dk.corpus.
CRYPTOGRAPHY_VERDICT: dict[str, str] = {
    "serial-length-long-form": "InvalidLength",
    "outer-length-extra-octet": "InvalidLength",
    "serial-leading-sign-octet": "InvalidValue",
    "signature-unused-bit": "InvalidValue",
    "signature-constructed": "UnexpectedTag",
    "tbs-indefinite": "InvalidLength",
    "subject-indefinite": "InvalidLength",
    "serial-leading-ff": "InvalidValue",
    "critical-true-01": "InvalidValue",
    "ca-true-01": "InvalidValue",
    "key-usage-unused-bit": "InvalidValue",
    "extn-value-constructed": "UnexpectedTag",
    # load_der_x509_certificate returns; reading `.subject` then raises KeyError(51) - 0x33, the
    # constructed PrintableString tag, looked up in a table of primitive string tags. Not a ValueError.
    "subject-printable-constructed": "crash:KeyError",
    "rdn-set-of-reversed": "InvalidSetOrdering",
    "critical-false-encoded": "EncodedDefault",
    "version-v1-encoded": "EncodedDefault",
}


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _baseline(case: Case) -> m.Tlv:
    tree = m.parse(_fixture(case.fixture))
    if case.prepare is not None:
        case.prepare(tree)
    return tree


def _mutant(case: Case, *, rederive: bool = True) -> bytes:
    tree = _baseline(case)
    case.mutation(tree)
    return m.encode(tree, rederive=rederive)


def _refusal_rule(case: Case, document: bytes) -> str | None:
    """Run asn1core's DER path at the case's layer; the rule it names, or None if it accepted."""
    try:
        if case.layer == "decode":
            decode(document, der=True)
        elif case.layer == "certificate":
            parse_certificate(document)
        else:
            assert case.extension is not None
            cert = parse_certificate(document)
            (ext,) = (e for e in cert.extensions if e.oid == case.extension)
            decode_extension(ext)
    except (DerViolation, CertificateError) as refusal:
        return refusal.rule
    return None


def _cryptography_verdict(document: bytes) -> str:
    """Load with `cryptography` and touch every lazily parsed field, so a refusal anywhere is seen."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter(
                "ignore"
            )  # a negative serial is a deprecation warning, not a verdict
            cert = x509.load_der_x509_certificate(document)
            _ = (cert.version, cert.serial_number, cert.issuer, cert.subject)
            _ = (cert.not_valid_before_utc, cert.not_valid_after_utc, cert.signature)
            _ = (cert.signature_algorithm_oid, cert.tbs_certificate_bytes)
            for ext in cert.extensions:
                _ = ext.value
            cert.public_key()
    except ValueError as refusal:
        kind = re.search(r"kind: (\w+)", str(refusal))
        return kind.group(1) if kind else f"ValueError:{refusal}"
    except Exception as other:  # an undocumented exception type is the finding itself
        return f"crash:{type(other).__name__}"
    return "accepts"


IDS = [case.name for case in CASES]


@pytest.mark.parametrize("name", CERTIFICATES)
def test_the_mutator_reproduces_every_fixture_byte_for_byte(name: str) -> None:
    """Vacuity guard: the independent re-serialiser is canonical, so a mutant differs only where mutated."""
    der = _fixture(name)
    assert m.encode(m.parse(der)) == der


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_baseline_is_der_to_both_implementations(case: Case) -> None:
    """Before mutating: asn1core's DER path and `cryptography` both accept the document."""
    baseline = m.encode(_baseline(case))
    assert _refusal_rule(case, baseline) is None
    assert _cryptography_verdict(baseline) == "accepts"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_der_refuses_the_mutant_with_the_rule_x690_names(case: Case) -> None:
    """(a) The one rule broken is the one refused - not a framing error, not another rule."""
    mutant = _mutant(case)
    assert mutant != m.encode(_baseline(case))
    assert _refusal_rule(case, mutant) == case.rule, case.clause
    if case.layer == "extension":
        # the certificate grammar sees `extnValue` as an opaque OCTET STRING, which is canonical
        decode(mutant, der=True)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_ber_still_frames_the_mutant(case: Case) -> None:
    """(b) Every mutant is legal BER: the tolerant path consumes it to the last octet."""
    mutant = _mutant(case)
    node, end = decode(mutant, der=False)
    assert end == len(mutant) == len(node.raw)
    if case.layer != "decode":
        # the BER reading of the whole certificate goes through, and so does the mutated value
        cert = parse_certificate(mutant, der=False)
        if case.extension is not None:
            (ext,) = (e for e in cert.extensions if e.oid == case.extension)
            _, value_end = decode(ext.value, der=False)
            assert value_end == len(ext.value)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_cryptography_verdict_on_the_mutant_is_pinned(case: Case) -> None:
    """(c) The second implementation's answer, recorded. Disagreement with X.690 is a finding, not a pass."""
    assert _cryptography_verdict(_mutant(case)) == CRYPTOGRAPHY_VERDICT[case.name.split("@")[0]]


LENGTH_CHANGING = [
    case
    for case in CASES
    if case.name.split("@")[0]
    in {
        "serial-leading-sign-octet",
        "signature-constructed",
        "subject-printable-constructed",
        "extn-value-constructed",
        "critical-false-encoded",
        "version-v1-encoded",
    }
]


@pytest.mark.parametrize("case", LENGTH_CHANGING, ids=[c.name for c in LENGTH_CHANGING])
def test_a_splice_without_rederived_lengths_is_refused_for_framing_instead(case: Case) -> None:
    """Why the mutator re-derives lengths: with the enclosing lengths left stale, the document breaks
    framing and the rule under test is never reached - the 2026-11-11 probe's mistake (PLAN.md dk.corpus).
    """
    stale = _mutant(case, rederive=False)
    with pytest.raises(DecodeError):
        decode(stale, der=False)
