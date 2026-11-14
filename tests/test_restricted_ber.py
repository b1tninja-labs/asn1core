"""The restricted BER that SNMP mandates (row ``dk.restricted-ber``).

RFC 3417 section 8 (Internet Standard, no errata) narrows BER for every SNMP message: (1) only the
definite length form, though a long form with more octets than needed stays legal; (2) the primitive
form for simple types. RFC 4511 section 5.1 states the same two restrictions for LDAP. Neither is
DER: the RFC 3417 section 8.1 example itself spends `82 00 39` on a length of 57.

The expectations come from those clauses, not from this code (AGENTS.md invariant 7).
"""

from __future__ import annotations

import pytest

from asn1core import BerRestrictions, RestrictionViolation, TagClass, decode
from asn1core.build import implicit, integer

# RFC 3417 section 8.1: the GetBulkRequest-PDU, byte for byte as the RFC prints it.
RFC3417_EXAMPLE = bytes.fromhex(
    "a5820039"
    "020454525d76"
    "020101"
    "020102"
    "302b"
    "300b06072b06010201010305 00"
    "300d06092b06010201041601020500"
    "300d06092b06010201041601040500".replace(" ", "")
)

SNMP = BerRestrictions(definite_only=True, primitive_strings=True, primitive_simple_types=True)


def test_rfc3417_example_decodes_with_its_long_form_length() -> None:
    node, end = decode(RFC3417_EXAMPLE, restrictions=SNMP)
    assert end == len(RFC3417_EXAMPLE) == 4 + 0x39
    assert node.raw == RFC3417_EXAMPLE
    assert (node.tag.tag_class, node.tag.number, node.constructed) == (TagClass.context, 5, True)
    request_id, _non_repeaters, _max_repetitions, bindings = node.children
    assert request_id.payload == bytes.fromhex("54525d76")  # 1414684022
    assert [len(binding.children) for binding in bindings.children] == [2, 2, 2]


def test_indefinite_length_is_refused_when_definite_only() -> None:
    indefinite = bytes.fromhex("30800201010000")
    assert decode(indefinite)[0].children[0].payload == b"\x01"  # legal BER
    with pytest.raises(RestrictionViolation) as caught:
        decode(indefinite, restrictions=BerRestrictions(definite_only=True))
    assert caught.value.rule == "indefinite-length"
    assert caught.value.offset == 1


def test_an_indefinite_length_nested_deeper_is_refused_too() -> None:
    nested = bytes.fromhex("3006308005000000")
    with pytest.raises(RestrictionViolation) as caught:
        decode(nested, restrictions=SNMP)
    assert caught.value.offset == 3


def test_constructed_universal_string_is_refused_when_primitive_strings() -> None:
    constructed = bytes.fromhex("24080402616204026364")
    assert decode(constructed)[0].content() == bytes.fromhex("0402616204026364")
    with pytest.raises(RestrictionViolation) as caught:
        decode(constructed, restrictions=BerRestrictions(primitive_strings=True))
    assert caught.value.rule == "constructed-string"
    nested = bytes.fromhex("300a" + constructed.hex())
    with pytest.raises(RestrictionViolation):
        decode(nested, restrictions=SNMP)
    indefinite_string = bytes.fromhex("248004000000")
    with pytest.raises(RestrictionViolation) as caught:
        decode(indefinite_string, restrictions=BerRestrictions(primitive_strings=True))
    assert caught.value.rule == "constructed-string"


def test_each_restriction_is_independent() -> None:
    assert decode(
        bytes.fromhex("308005000000"), restrictions=BerRestrictions(primitive_strings=True)
    )
    assert decode(bytes.fromhex("24020400"), restrictions=BerRestrictions(definite_only=True))


def test_application_tagged_values_of_rfc3416_round_trip() -> None:
    """Counter32, TimeTicks and Counter64 at their upper bounds (RFC 3416 section 3), built and read back.

    The tag numbers are written here, not imported: SMIv2's application table is the consumer's.
    """
    cases = [
        (1, 4294967295, "4105 00ffffffff"),  # Counter32
        (3, 0, "4301 00"),  # TimeTicks
        (6, 18446744073709551615, "4609 00ffffffffffffffff"),  # Counter64
    ]
    for number, value, expected in cases:
        encoded = implicit(number, integer(value), tag_class=TagClass.application)
        assert encoded == bytes.fromhex(expected.replace(" ", "")), number
        node, _ = decode(encoded, restrictions=SNMP)
        assert node.tag.tag_class is TagClass.application
        assert int.from_bytes(node.payload or b"", "big", signed=True) == value


def test_constructed_integer_and_oid_are_refused_when_simple_types_are_primitive() -> None:
    """RFC 3417 section 8 (2): the primitive form is used for INTEGER, OCTET STRING and OBJECT
    IDENTIFIER (row ``dk.restricted-ber-simple-types``). RFC 4511 section 5.1 bars only OCTET STRING."""
    simple = BerRestrictions(primitive_simple_types=True)
    constructed_integer = bytes.fromhex("22030201 01".replace(" ", ""))
    constructed_oid = bytes.fromhex("2605 0603 2b0601".replace(" ", ""))
    for encoded in (constructed_integer, constructed_oid):
        assert decode(encoded)[0].constructed  # legal BER
        with pytest.raises(RestrictionViolation) as caught:
            decode(encoded, restrictions=simple)
        assert caught.value.rule == "constructed-simple-type"
        with pytest.raises(RestrictionViolation):
            decode(bytes([0x30, len(encoded)]) + encoded, restrictions=simple)  # nested
    primitive = bytes.fromhex("020101") + bytes.fromhex("06032b0601")
    assert decode(bytes([0x30, len(primitive)]) + primitive, restrictions=simple)
    # Each flag is independent: strings are untouched by the simple-types flag.
    assert decode(bytes.fromhex("24020400"), restrictions=simple)
