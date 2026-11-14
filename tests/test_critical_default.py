"""Row ``dk.critical-default``: ``Extension.critical`` is ``BOOLEAN DEFAULT FALSE``, so DER omits FALSE.

Rec. ITU-T X.690 (02/2021) §11.5: "The encoding of a set value or sequence value shall not include an
encoding for any component value which is equal to its default value." RFC 5280 §4.1 and A.1 declare
``critical BOOLEAN DEFAULT FALSE``. An explicit ``01 01 00`` is therefore a DER violation, even though
every tolerant decoder reads it as non-critical, and ``parse_extensions`` used to accept it
(``payload not in (b"\\xff", b"\\x00")`` was the whole check).

The documents are built from the primitives in `asn1core.build`, with `raw` for the one value the
builder would never write; the expectation is the rule above, not what the parser did.
"""

from __future__ import annotations

import datetime

import pytest

from asn1core import (
    CertificateError,
    decode,
    iter_defects,
    parse_certificate,
    parse_crl,
    parse_extensions,
)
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
SIGNATURE = algorithm_identifier((1, 2, 840, 113549, 1, 1, 11), null())
WHEN = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
EXPLICIT_FALSE = b"\x01\x01\x00"


def _extension(flag: bytes | None) -> bytes:
    """``Extension`` with a hand-chosen critical field: none, or exactly the bytes given."""
    return sequence(
        object_identifier(BASIC_CONSTRAINTS),
        raw(flag) if flag is not None else None,
        octet_string(sequence()),
    )


def _certificate(extension: bytes) -> bytes:
    tbs = sequence(
        explicit(0, integer(2)),
        integer(1),
        SIGNATURE,
        name(("CN", "ca")),
        sequence(time(WHEN), time(WHEN + datetime.timedelta(days=1))),
        name(("CN", "ca")),
        rsa_public_key(0xC0FFEE * 2**64 + 1, 65537),
        explicit(3, sequence(extension)),
    )
    return sequence(tbs, SIGNATURE, raw(b"\x03\x02\x00\x00"))


def _crl(*, list_extension: bytes | None = None, entry_extension: bytes | None = None) -> bytes:
    entry = sequence(
        integer(7),
        time(WHEN),
        sequence(entry_extension) if entry_extension is not None else None,
    )
    tbs = sequence(
        integer(1),
        SIGNATURE,
        name(("CN", "ca")),
        time(WHEN),
        time(WHEN + datetime.timedelta(days=1)),
        sequence(entry),
        explicit(0, sequence(list_extension)) if list_extension is not None else None,
    )
    return sequence(tbs, SIGNATURE, raw(b"\x03\x02\x00\x00"))


def test_a_non_critical_extension_has_two_fields_and_reads_back_non_critical() -> None:
    parsed = parse_certificate(_certificate(_extension(None)))
    assert [e.critical for e in parsed.extensions] == [False]


def test_explicit_true_is_one_canonical_spelling() -> None:
    parsed = parse_certificate(_certificate(_extension(boolean(True))))
    assert [e.critical for e in parsed.extensions] == [True]


def test_explicit_false_is_refused_under_der_with_a_named_rule() -> None:
    with pytest.raises(CertificateError) as caught:
        parse_certificate(_certificate(_extension(EXPLICIT_FALSE)))
    assert caught.value.rule == "default-encoded"


def test_explicit_false_is_a_defect_when_lenient_and_still_reads_non_critical() -> None:
    parsed = parse_certificate(_certificate(_extension(EXPLICIT_FALSE)), lenient_values=True)
    assert [d.rule for d in parsed.defects] == ["default-encoded"]
    assert [e.critical for e in parsed.extensions] == [False]


def test_explicit_false_is_legal_ber() -> None:
    parsed = parse_certificate(_certificate(_extension(EXPLICIT_FALSE)), der=False)
    assert parsed.defects == ()
    assert [e.critical for e in parsed.extensions] == [False]


def test_a_non_boolean_critical_field_is_still_refused() -> None:
    for bad in (b"\x01\x01\x01", b"\x01\x01\x7f", b"\x01\x02\xff\xff"):
        with pytest.raises(CertificateError):
            parse_certificate(_certificate(_extension(bad)), der=False)


def test_parse_extensions_alone_refuses_explicit_false_by_default() -> None:
    node, _ = decode(sequence(_extension(EXPLICIT_FALSE)), der=False)
    with pytest.raises(CertificateError) as caught:
        parse_extensions(node)
    assert caught.value.rule == "default-encoded"
    assert [e.critical for e in parse_extensions(node, der=False)] == [False]


def test_crl_extension_explicit_false_is_refused_under_der() -> None:
    with pytest.raises(CertificateError) as caught:
        parse_crl(_crl(list_extension=_extension(EXPLICIT_FALSE)))
    assert caught.value.rule == "default-encoded"


def test_crl_entry_extension_explicit_false_is_refused_under_der() -> None:
    with pytest.raises(CertificateError) as caught:
        parse_crl(_crl(entry_extension=_extension(EXPLICIT_FALSE)))
    assert caught.value.rule == "default-encoded"


def test_crl_explicit_false_is_legal_ber() -> None:
    parsed = parse_crl(_crl(list_extension=_extension(EXPLICIT_FALSE)), der=False)
    assert [e.critical for e in parsed.extensions] == [False]


def test_the_builder_never_writes_the_explicit_false() -> None:
    from asn1core.build import extension

    encoded = extension(BASIC_CONSTRAINTS, sequence(), critical=False).encode()
    node, _ = decode(encoded, der=True)
    assert len(node.children) == 2
    assert list(iter_defects(node)) == []
