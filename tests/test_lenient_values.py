"""``lenient_values``: read a certificate that shipped a value outside its type, and say so.

The strict reader (``dk.printable-charset``) refuses a PrintableString holding a character outside
X.680 (02/2021) Table 10. Real certificates accepted by CT logs carry ``&`` there, so a consumer of
issued certificates needs a mode that keeps the octets and *reports*. The certificate below is a
vendored root with one letter of a PrintableString overwritten by ``&``: same length, so every
enclosing length stays valid and the only rule broken is the one under test.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from asn1core import (
    Asn1Error,
    DerViolation,
    Node,
    certificate_parts,
    decode,
    der_violations,
    encode_length,
    issuer,
    iter_defects,
    parse_certificate,
    subject,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _first_printable(node: Node) -> Node | None:
    if node.tag.is_universal() and node.tag.number == 19 and len(node.payload or b"") >= 3:
        return node
    for child in node.children:
        found = _first_printable(child)
        if found is not None:
            return found
    return None


def _ampersand_certificate() -> tuple[bytes, bytes]:
    der = (FIXTURES / "root-rsa.der").read_bytes()
    root, _ = decode(der, der=True)
    target = _first_printable(root)
    assert target is not None
    start = der.index(target.raw) + len(target.raw) - len(target.payload or b"")
    mutated = der[:start] + b"&" + der[start + 1 :]
    return der, mutated


def test_strict_refuses_and_lenient_reads_with_original_octets() -> None:
    original, mutated = _ampersand_certificate()
    assert mutated != original
    assert len(mutated) == len(original)
    with pytest.raises(DerViolation) as raised:
        certificate_parts(mutated)
    assert raised.value.rule == "printable-charset"

    parts = certificate_parts(mutated, lenient_values=True)
    assert parts.raw == mutated
    assert [d.rule for d in parts.defects] == ["printable-charset"]
    assert parts.defects[0].offset is not None
    assert mutated[parts.defects[0].offset : parts.defects[0].offset + 1] == b"&"


def test_clean_certificate_has_no_defects_in_either_mode() -> None:
    original, _ = _ampersand_certificate()
    assert certificate_parts(original, lenient_values=True).defects == ()
    assert certificate_parts(original).defects == ()


def test_lenient_still_enforces_der_spelling_rules() -> None:
    # A non-minimal length on the outermost SEQUENCE is a spelling fault, not a value fault.
    original, _ = _ampersand_certificate()
    padded = b"\x30\x83" + (len(original) - 4).to_bytes(3, "big") + original[4:]
    assert padded != original
    with pytest.raises(DerViolation) as raised:
        certificate_parts(padded, lenient_values=True)
    assert raised.value.rule != "printable-charset"


def test_names_and_parse_certificate_carry_the_defect() -> None:
    _, mutated = _ampersand_certificate()
    with pytest.raises(DerViolation):
        parse_certificate(mutated)
    certificate = parse_certificate(mutated, lenient_values=True)
    assert [d.rule for d in certificate.defects] == ["printable-charset"]
    assert certificate.raw == mutated
    assert issuer(mutated, lenient_values=True) == certificate.issuer
    assert subject(mutated, lenient_values=True) == certificate.subject


def test_lenient_on_the_ber_path_also_reports() -> None:
    tlv = bytes([0x13, 3]) + b"a&b"
    node, _ = decode(tlv, der=False, lenient_values=True)
    assert [d.rule for d in iter_defects(node)] == ["printable-charset"]
    assert node.raw == tlv
    plain, _ = decode(tlv, der=False)
    assert plain.defects == ()


def test_defect_is_collected_from_nested_nodes_in_document_order() -> None:
    inner = bytes([0x13, 2]) + b"a@" + bytes([0x13, 1]) + b"b" + bytes([0x13, 2]) + b"c_"
    outer = bytes([0x30, len(inner)]) + inner
    node, _ = decode(outer, der=True, lenient_values=True)
    assert [d.offset for d in iter_defects(node)] == [4, 11]


def test_der_violations_reports_rule_and_offset_as_data() -> None:
    _, mutated = _ampersand_certificate()
    found = der_violations(mutated)
    assert [d.rule for d in found] == ["printable-charset"]
    assert found[0].offset is not None
    assert mutated[found[0].offset : found[0].offset + 1] == b"&"


def test_der_violations_is_empty_for_canonical_der_and_lists_spelling_faults() -> None:
    original, _ = _ampersand_certificate()
    assert der_violations(original) == ()
    padded = bytes.fromhex("02020001")  # non-minimal INTEGER: legal BER, refused by DER
    assert [d.rule for d in der_violations(padded)] == ["integer-not-minimal"]


def test_der_violations_still_raises_for_framing_that_ber_refuses() -> None:
    with pytest.raises(Asn1Error):
        der_violations(bytes.fromhex("0402aa"))


@pytest.mark.parametrize(
    ("tag", "rule", "good", "bad"),
    [
        (18, "numeric-charset", b"0123 456789", b"12-34"),  # X.680 41.2 Table 9: digits and space
        (22, "ia5-charset", bytes(range(0x80)), b"caf\xc3\xa9"),  # registers 1 and 6, SPACE, DELETE
        (26, "visible-charset", bytes(range(0x20, 0x7F)), b"tab\there"),  # register 6 and SPACE
    ],
    ids=["NumericString", "IA5String", "VisibleString"],
)
def test_other_alphabets_refuse_strictly_and_report_leniently(
    tag: int, rule: str, good: bytes, bad: bytes
) -> None:
    """X.680 (02/2021) 41 Table 8: NumericString, IA5String and VisibleString are defined by their
    characters, so a value outside them is no value of the type (row ``dk.lenient-other-values``)."""

    def tlv(content: bytes) -> bytes:
        return bytes([tag]) + encode_length(len(content)) + content

    assert decode(tlv(good), der=True)[0].payload == good
    with pytest.raises(DerViolation) as raised:
        decode(tlv(bad), der=True)
    assert raised.value.rule == rule
    node, _ = decode(tlv(bad), der=True, lenient_values=True)
    assert node.payload == bad
    assert [d.rule for d in iter_defects(node)] == [rule]
    assert decode(tlv(bad))[0].defects == ()  # plain BER keeps the octets and says nothing
    assert [d.rule for d in decode(tlv(bad), lenient_values=True)[0].defects] == [rule]
