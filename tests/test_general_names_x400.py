"""dk.gn-x400-edi: the x400Address and ediPartyName GeneralName alternatives, read and built.

Every vector is derived by hand from RFC 5280 Appendix A.1 (the EXPLICIT TAGS module that defines
ORAddress) and A.2 (the IMPLICIT TAGS module that tags GeneralName), read through primarysource on
2026-11-14. Two tagging facts decide the bytes:

* GeneralName is in the IMPLICIT module and ORAddress and EDIPartyName are SEQUENCEs, so ``[3]`` and
  ``[5]`` *replace* the SEQUENCE tag: ``A3 len <components>``, ``A5 len <components>``;
* inside ORAddress, a tag applied to a CHOICE is explicit whatever the module says (X.680 31.2.9):
  ``CountryName [APPLICATION 1] CHOICE`` is ``61 len <string>``, ``private-domain-name [2]
  PrivateDomainName`` is ``A2 len <string>``, and each DirectoryString of EDIPartyName sits in
  ``A0``/``A1``; the remaining ``[n] IMPLICIT`` string components are primitive ``8n``.

The helper ``t`` below does not use asn1core. The tests that need a builder import it from
`asn1core.build.general_names`.
"""

from __future__ import annotations

import pytest

from asn1core.build.general_names import (
    e163_address_attribute,
    edi_party_name,
    edi_party_name_general,
    extension_attribute,
    or_address,
    pds_name_attribute,
    pds_parameter_attribute,
    physical_delivery_country_name_attribute,
    postal_code_attribute,
    presentation_address_attribute,
    teletex_common_name_attribute,
    teletex_domain_defined_attributes,
    teletex_organization_name_attribute,
    teletex_organizational_unit_names_attribute,
    teletex_personal_name_attribute,
    terminal_type_attribute,
    unformatted_postal_address_attribute,
    x400_address,
)
from asn1core.errors import BuildError
from asn1core.extensions import (
    ChoiceString,
    DomainDefinedAttribute,
    E163Address,
    EdiPartyName,
    ExtensionError,
    OrAddress,
    PdsParameter,
    PersonalName,
    PresentationAddress,
    UnformattedPostalAddress,
    parse_general_names,
    parse_or_address,
)
from asn1core.node import decode


def t(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    length = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


def pr(text: str) -> bytes:
    return t(0x13, text.encode("ascii"))


def nu(text: str) -> bytes:
    return t(0x12, text.encode("ascii"))


def seq(*parts: bytes) -> bytes:
    return t(0x30, *parts)


def read(gn: bytes, *, der: bool = True) -> object:
    names = parse_general_names(decode(seq(gn), der=der)[0])
    return names[0]


def bsa(*parts: bytes) -> bytes:
    return seq(*parts)


def addr(*parts: bytes, tag: int = 0xA3) -> bytes:
    """``[3] ORAddress``: the implicit tag replaces SEQUENCE's."""
    return t(tag, *parts)


# The full vector, byte by byte (RFC 5280 A.1):
FULL = bytes.fromhex(
    "A3 62"
    " 30 46"  # built-in-standard-attributes SEQUENCE
    " 61 04 13 02 5553"  # country-name [APPLICATION 1] { PrintableString "US" }
    " 62 05 13 03 414243"  # administration-domain-name [APPLICATION 2] { PrintableString "ABC" }
    " 80 03 313233"  # network-address [0] IMPLICIT NumericString "123"
    " 81 02 5431"  # terminal-identifier [1] IMPLICIT PrintableString "T1"
    " A2 05 13 03 505244"  # private-domain-name [2] { PrintableString "PRD" }
    " 83 03 4F5247"  # organization-name [3] IMPLICIT PrintableString "ORG"
    " 84 02 3432"  # numeric-user-identifier [4] IMPLICIT NumericString "42"
    " A5 14"  # personal-name [5] IMPLICIT SET
    " 80 05 536D697468 81 04 4A6F686E 82 01 4A 83 02 4A72"  # Smith, John, J, Jr
    " A6 08 13 02 5231 13 02 5232"  # organizational-unit-names [6] IMPLICIT SEQUENCE OF
    " 30 0B 30 09 13 02 6162 13 03 78797A"  # built-in-domain-defined-attributes: ab=xyz
    " 31 0B 30 09 80 01 01 A1 04 13 02 434E"  # extension-attributes: common-name (1) "CN"
)


def test_or_address_reads_every_built_in_attribute() -> None:
    gn = read(FULL)
    assert gn.kind == "x400Address"  # type: ignore[attr-defined]
    value = gn.value  # type: ignore[attr-defined]
    assert isinstance(value, OrAddress)
    b = value.built_in_standard_attributes
    assert b.country_name == ChoiceString("printable", "US")
    assert b.administration_domain_name == ChoiceString("printable", "ABC")
    assert b.network_address == "123"
    assert b.terminal_identifier == "T1"
    assert b.private_domain_name == ChoiceString("printable", "PRD")
    assert b.organization_name == "ORG"
    assert b.numeric_user_identifier == "42"
    assert b.personal_name == PersonalName("Smith", "John", "J", "Jr")
    assert b.organizational_unit_names == ("R1", "R2")
    assert value.built_in_domain_defined_attributes is not None
    (dda,) = value.built_in_domain_defined_attributes
    assert (dda.type, dda.value, dda.teletex) == ("ab", "xyz", False)
    assert value.extension_attributes is not None
    (ext,) = value.extension_attributes
    assert (ext.type, ext.value) == (1, "CN")


def test_the_raw_octets_stay_available() -> None:
    gn = read(FULL)
    assert gn.raw == FULL  # type: ignore[attr-defined]
    assert gn.value.raw == FULL  # type: ignore[attr-defined]


def test_numeric_alternatives_are_distinguished_from_printable() -> None:
    # CountryName numeric alternative is the three-digit X.121 DCC.
    gn = read(addr(bsa(t(0x61, nu("840")), t(0x62, nu("")), t(0xA2, nu("42")))))
    b = gn.value.built_in_standard_attributes  # type: ignore[attr-defined]
    assert b.country_name == ChoiceString("numeric", "840")
    assert b.administration_domain_name == ChoiceString("numeric", "")  # SIZE (0..16)
    assert b.private_domain_name == ChoiceString("numeric", "42")


def test_an_empty_built_in_standard_attributes_is_the_grammar() -> None:
    # every component is OPTIONAL
    value = read(addr(bsa())).value  # type: ignore[attr-defined]
    assert value.built_in_standard_attributes.country_name is None
    assert value.built_in_domain_defined_attributes is None
    assert value.extension_attributes is None


def test_private_domain_name_is_explicit_not_implicit() -> None:
    # PrivateDomainName is a CHOICE: the implicit form 82 03 .. is not the encoding (erratum 3085,
    # rejected, says the same).
    with pytest.raises(ExtensionError):
        read(addr(bsa(t(0x82, b"PRD"))))


def test_the_known_extension_attributes_are_decoded() -> None:
    def attr(number: int, value: bytes) -> bytes:
        return seq(t(0x80, bytes([number])), t(0xA1, value))

    attrs = [
        attr(1, pr("CN")),
        attr(2, t(0x14, b"tx")),
        attr(4, t(0x31, t(0x80, b"Sn"), t(0x81, b"Gn"))),
        attr(7, pr("PDS")),
        attr(8, pr("DE")),
        attr(9, nu("12345")),
        attr(10, t(0x31, pr("office"))),
        attr(16, t(0x31, seq(pr("l1"), pr("l2")), t(0x14, b"tx"))),
        attr(22, seq(t(0x80, b"123"), t(0x81, b"45"))),
        attr(23, t(0x02, b"\x05")),
        attr(99, pr("whatever")),
    ]
    ordered = sorted(attrs)
    value = read(addr(bsa(), t(0x31, *ordered))).value  # type: ignore[attr-defined]
    by_type = {e.type: e.value for e in value.extension_attributes}
    assert by_type[1] == "CN"
    assert by_type[2] == "tx"
    assert by_type[4] == PersonalName("Sn", "Gn", None, None, teletex=True)
    assert by_type[7] == "PDS"
    assert by_type[8] == ChoiceString("printable", "DE")
    assert by_type[9] == ChoiceString("numeric", "12345")
    assert by_type[10] == PdsParameter(printable="office")
    assert by_type[16].printable_lines == ("l1", "l2")
    assert by_type[16].teletex == "tx"
    assert by_type[22] == E163Address("123", "45")
    assert by_type[23] == 5
    assert by_type[99] == pr("whatever")  # no syntax defined: the TLV, undecoded


def test_psap_address_is_read() -> None:
    psap = t(
        0xA0,
        t(0xA0, t(0x04, b"\x01")),
        t(0xA3, t(0x31, t(0x04, b"\x03"), t(0x04, b"\x01\x02"))),  # SET OF: shorter first
    )
    attr = seq(t(0x80, b"\x16"), t(0xA1, psap))
    value = read(addr(bsa(), t(0x31, attr))).value  # type: ignore[attr-defined]
    (ext,) = value.extension_attributes
    assert ext.value == PresentationAddress(b"\x01", None, None, (b"\x03", b"\x01\x02"))


@pytest.mark.parametrize(
    ("name", "components"),
    [
        ("country alpha too long", bsa(t(0x61, pr("USA")))),
        ("country numeric wrong size", bsa(t(0x61, nu("84")))),
        ("administration domain 17", bsa(t(0x62, pr("A" * 17)))),
        ("network address 17", bsa(t(0x80, b"1" * 17))),
        ("network address letters", bsa(t(0x80, b"12a"))),
        ("terminal id 25", bsa(t(0x81, b"T" * 25))),
        ("terminal id empty", bsa(t(0x81, b""))),
        ("private domain empty", bsa(t(0xA2, pr("")))),
        ("organization 65", bsa(t(0x83, b"O" * 65))),
        ("numeric user 33", bsa(t(0x84, b"1" * 33))),
        ("printable outside Table 10", bsa(t(0x83, b"a@b"))),
        ("surname 41", bsa(t(0xA5, t(0x80, b"S" * 41)))),
        ("given name 17", bsa(t(0xA5, t(0x80, b"S"), t(0x81, b"G" * 17)))),
        ("initials 6", bsa(t(0xA5, t(0x80, b"S"), t(0x82, b"I" * 6)))),
        ("generation 4", bsa(t(0xA5, t(0x80, b"S"), t(0x83, b"Jrxx")))),
        ("personal name without surname", bsa(t(0xA5, t(0x81, b"G")))),
        ("personal name out of order", bsa(t(0xA5, t(0x81, b"G"), t(0x80, b"S")))),
        ("5 organizational units", bsa(t(0xA6, *[pr("U")] * 5))),
        ("0 organizational units", bsa(t(0xA6))),
        ("unit name 33", bsa(t(0xA6, pr("U" * 33)))),
        ("components out of order", bsa(t(0x83, b"O"), t(0x61, pr("US")))),
        ("component twice", bsa(t(0x83, b"O"), t(0x83, b"P"))),
    ],
)
def test_bounds_and_shape_are_enforced(name: str, components: bytes) -> None:
    with pytest.raises(ExtensionError):
        read(addr(components))


def test_domain_defined_attribute_bounds() -> None:
    def dda(*pairs: tuple[str, str]) -> bytes:
        return seq(*[seq(pr(a), pr(b)) for a, b in pairs])

    ok = read(addr(bsa(), dda(("12345678", "v" * 128)))).value  # type: ignore[attr-defined]
    assert ok.built_in_domain_defined_attributes[0].value == "v" * 128
    for bad in (
        dda(("123456789", "v")),  # type 9 > ub 8
        dda(("t", "v" * 129)),  # value > ub 128
        seq(*[seq(pr("t"), pr("v"))] * 5),  # 5 > ub 4
        seq(),  # SIZE (1..4)
        dda(("", "v")),  # type SIZE (1..)
    ):
        with pytest.raises(ExtensionError):
            read(addr(bsa(), bad))


def test_extension_attributes_bounds_and_order() -> None:
    def attr(number: int, value: bytes) -> bytes:
        return seq(t(0x80, number.to_bytes((number.bit_length() + 8) // 8, "big")), t(0xA1, value))

    with pytest.raises(ExtensionError):  # type 257 > ub-extension-attributes 256
        read(addr(bsa(), t(0x31, attr(257, pr("x")))))
    assert read(addr(bsa(), t(0x31, attr(256, pr("x"))))).value.extension_attributes[0].type == 256  # type: ignore[attr-defined]
    with pytest.raises(ExtensionError):  # SET SIZE (1..256)
        read(addr(bsa(), t(0x31)))
    with pytest.raises(ExtensionError):  # SET OF must be in ascending encoding order (X.690 11.6)
        read(addr(bsa(), t(0x31, attr(7, pr("b")), attr(1, pr("a")))), der=False)
    with pytest.raises(ExtensionError):  # common-name is 1..64
        read(addr(bsa(), t(0x31, attr(1, pr("c" * 65)))))
    with pytest.raises(ExtensionError):  # terminal-type is (0..256)
        read(addr(bsa(), t(0x31, attr(23, t(0x02, b"\x01\x01")))))


def test_the_old_shape_errors_are_kept() -> None:
    with pytest.raises(ExtensionError):
        read(t(0x83, b"primitive"))  # [3] primitive: not constructed
    with pytest.raises(ExtensionError):
        read(addr())  # no built-in-standard-attributes
    with pytest.raises(ExtensionError):
        read(addr(bsa(), bsa()))  # a second SEQUENCE is not a component


# ---- EDIPartyName ----------------------------------------------------------------------


def test_edi_party_name_reads_both_directory_strings() -> None:
    # EDIPartyName in the IMPLICIT module: [5] replaces SEQUENCE; [0] and [1] tag a CHOICE, so they
    # wrap the DirectoryString (explicit).
    der = bytes.fromhex(
        "A5 11"
        " A0 05 0C 03 414243"  # nameAssigner [0] { UTF8String "ABC" }
        " A1 08 13 06 4D7950617274"  # partyName [1] { PrintableString "MyPart" }
    )
    gn = read(der)
    assert gn.kind == "ediPartyName"  # type: ignore[attr-defined]
    value = gn.value  # type: ignore[attr-defined]
    assert value == EdiPartyName(
        ChoiceString("utf8String", "ABC"), ChoiceString("printableString", "MyPart"), der
    )
    assert value.raw == gn.raw  # type: ignore[attr-defined]


def test_edi_party_name_without_an_assigner() -> None:
    der = t(0xA5, t(0xA1, t(0x0C, "é".encode())))
    value = read(der).value  # type: ignore[attr-defined]
    assert value.name_assigner is None
    assert value.party_name == ChoiceString("utf8String", "é")


@pytest.mark.parametrize(
    "der",
    [
        t(0xA5),  # partyName is mandatory
        t(0xA5, t(0xA0, t(0x0C, b"a"))),  # only an assigner
        t(0xA5, t(0x81, b"MyPart")),  # implicit [1]: DirectoryString is a CHOICE, so explicit
        t(0xA5, t(0xA1, t(0x16, b"ia5"))),  # IA5String is not a DirectoryString alternative
        t(0xA5, t(0xA1, t(0x0C, b""))),  # SIZE (1..MAX)
        t(0xA5, t(0xA1, t(0x0C, b"a")), t(0xA0, t(0x0C, b"b"))),  # wrong order
        t(0xA5, t(0xA1, t(0x0C, b"a")), t(0xA1, t(0x0C, b"b"))),  # twice
        t(0xA5, t(0xA1, t(0x0C, b"a"), t(0x0C, b"b"))),  # two strings in one wrapper
        t(0x85, b"primitive"),
    ],
)
def test_edi_party_name_malformed_is_refused(der: bytes) -> None:
    with pytest.raises(ExtensionError):
        read(der)


# ---- the builder ------------------------------------------------------------------------


def test_the_builder_reproduces_the_hand_derived_vector() -> None:
    built = x400_address(
        or_address(
            country="US",
            administration_domain="ABC",
            network_address="123",
            terminal_identifier="T1",
            private_domain="PRD",
            organization_name="ORG",
            numeric_user_identifier="42",
            surname="Smith",
            given_name="John",
            initials="J",
            generation_qualifier="Jr",
            organizational_units=["R1", "R2"],
            domain_defined=[("ab", "xyz")],
            extension_attributes=[extension_attribute(1, pr("CN"))],
        )
    )
    assert built == FULL


def test_the_builder_round_trips_what_the_reader_reads() -> None:
    cases = [
        or_address(),
        or_address(country="840", administration_domain=" ", private_domain="1234"),
        or_address(country="DE", administration_domain=("printable", "123")),
        or_address(surname="Mller", initials="M"),
        or_address(
            extension_attributes=[
                terminal_type_attribute(4),
                pds_parameter_attribute(10, printable="Room 5"),
                pds_parameter_attribute(14, teletex="tx"),
            ]
        ),
    ]
    for encoded in cases:
        gn = x400_address(encoded)
        parsed = read(gn).value  # type: ignore[attr-defined]
        assert isinstance(parsed, OrAddress)
        assert parsed.raw == gn
        # re-parsing the universal SEQUENCE gives the same typed value as the [3] element
        again = parse_or_address(decode(encoded, der=True)[0])
        assert again.built_in_standard_attributes == parsed.built_in_standard_attributes
        assert again.extension_attributes == parsed.extension_attributes
    numeric = read(x400_address(cases[1])).value.built_in_standard_attributes  # type: ignore[attr-defined]
    assert numeric.country_name == ChoiceString("numeric", "840")
    assert numeric.administration_domain_name == ChoiceString("numeric", " ")
    extension = read(x400_address(cases[4])).value.extension_attributes  # type: ignore[attr-defined]
    assert [e.type for e in extension] == [
        23,
        14,
        10,
    ]  # SET OF order is by encoding: 23's is shortest
    assert extension[2].value == PdsParameter(printable="Room 5")
    assert extension[0].value == 4


def test_edi_party_name_builds_and_round_trips() -> None:
    both = edi_party_name_general(edi_party_name("Party", name_assigner="Assigner"))
    assert both[0] == 0xA5
    value = read(both).value  # type: ignore[attr-defined]
    assert value.party_name == ChoiceString("utf8String", "Party")
    assert value.name_assigner == ChoiceString("utf8String", "Assigner")
    only = read(edi_party_name_general(edi_party_name("P"))).value  # type: ignore[attr-defined]
    assert only.name_assigner is None
    # a pre-encoded DirectoryString keeps its alternative
    printable = read(edi_party_name_general(edi_party_name(pr("P")))).value  # type: ignore[attr-defined]
    assert printable.party_name == ChoiceString("printableString", "P")
    # byte-exact against the hand vector
    assert edi_party_name_general(edi_party_name("é")) == t(0xA5, t(0xA1, t(0x0C, "é".encode())))


@pytest.mark.parametrize(
    ("rule", "call"),
    [
        ("ub-size", lambda: or_address(country="USA")),
        ("ub-size", lambda: or_address(country="1")),
        ("ub-size", lambda: or_address(administration_domain="A" * 17)),
        ("ub-size", lambda: or_address(network_address="1" * 17)),
        ("ub-size", lambda: or_address(network_address="")),
        ("ub-size", lambda: or_address(terminal_identifier="T" * 25)),
        ("ub-size", lambda: or_address(private_domain="")),
        ("ub-size", lambda: or_address(organization_name="O" * 65)),
        ("ub-size", lambda: or_address(numeric_user_identifier="1" * 33)),
        ("ub-size", lambda: or_address(surname="S" * 41)),
        ("ub-size", lambda: or_address(surname="S", given_name="G" * 17)),
        ("ub-size", lambda: or_address(surname="S", initials="I" * 6)),
        ("ub-size", lambda: or_address(surname="S", generation_qualifier="Jrxx")),
        ("ub-size", lambda: or_address(organizational_units=["U"] * 5)),
        ("ub-size", lambda: or_address(organizational_units=["U" * 33])),
        ("ub-size", lambda: or_address(domain_defined=[("t", "v")] * 5)),
        ("ub-size", lambda: or_address(domain_defined=[("123456789", "v")])),
        ("ub-size", lambda: or_address(domain_defined=[("t", "v" * 129)])),
        ("ub-size", lambda: extension_attribute(257, pr("x"))),
        ("ub-size", lambda: edi_party_name("")),
        ("or-personal-name", lambda: or_address(given_name="G")),
        ("or-numeric-alphabet", lambda: or_address(network_address="12a")),
        ("ub-size", lambda: or_address(country="8x0")),
        ("printablestring-alphabet", lambda: or_address(organization_name="a@b")),
    ],
)
def test_the_builder_refuses_what_the_rfc_bounds(rule: str, call: object) -> None:
    with pytest.raises(BuildError) as raised:
        call()  # type: ignore[operator]
    assert raised.value.rule == rule


def test_teletex_extension_attributes_round_trip_through_the_reader() -> None:
    """Extension attributes 2-6 are the Teletex forms in RFC 5280 A.1, not the PrintableString ones."""
    encoded = or_address(
        extension_attributes=[
            teletex_common_name_attribute("Café"),
            teletex_organization_name_attribute("Org"),
            teletex_personal_name_attribute(
                surname="José",
                given_name="Ana",
                initials="A",
                generation_qualifier="Jr",
            ),
            teletex_organizational_unit_names_attribute(["Sales", "EU"]),
            teletex_domain_defined_attributes([("ab", "xyz"), ("cd", "uvw")]),
        ]
    )
    parsed = read(x400_address(encoded)).value  # type: ignore[attr-defined]
    assert isinstance(parsed, OrAddress)
    assert parsed.extension_attributes is not None
    assert len(parsed.extension_attributes) == 5
    assert {item.type: item.value for item in parsed.extension_attributes} == {
        2: "Café",
        3: "Org",
        4: PersonalName("José", "Ana", "A", "Jr", teletex=True),
        5: ("Sales", "EU"),
        6: (
            DomainDefinedAttribute("ab", "xyz", teletex=True),
            DomainDefinedAttribute("cd", "uvw", teletex=True),
        ),
    }
    again = parse_or_address(decode(encoded, der=True)[0])
    assert again.extension_attributes == parsed.extension_attributes
    assert again.built_in_standard_attributes == parsed.built_in_standard_attributes
    assert again.built_in_domain_defined_attributes == parsed.built_in_domain_defined_attributes

    # Inclusive ends of the same SIZE constraints, and a surname-only TeletexPersonalName.
    maximum = read(
        x400_address(
            or_address(
                extension_attributes=[
                    teletex_common_name_attribute("C" * 64),
                    teletex_organization_name_attribute("O" * 64),
                    teletex_personal_name_attribute(
                        surname="S" * 40,
                        given_name="G" * 16,
                        initials="I" * 5,
                        generation_qualifier="Q" * 3,
                    ),
                    teletex_organizational_unit_names_attribute(["U" * 32] * 4),
                    teletex_domain_defined_attributes([("T" * 8, "V" * 128)] * 4),
                ]
            )
        )
    ).value  # type: ignore[attr-defined]
    assert {item.type: item.value for item in maximum.extension_attributes} == {
        2: "C" * 64,
        3: "O" * 64,
        4: PersonalName("S" * 40, "G" * 16, "I" * 5, "Q" * 3, teletex=True),
        5: ("U" * 32,) * 4,
        6: (DomainDefinedAttribute("T" * 8, "V" * 128, teletex=True),) * 4,
    }
    surname_only = parse_or_address(
        decode(
            or_address(extension_attributes=[teletex_personal_name_attribute(surname="S")]),
            der=True,
        )[0]
    )
    assert surname_only.extension_attributes is not None
    assert surname_only.extension_attributes[0].value == PersonalName("S", teletex=True)


@pytest.mark.parametrize(
    ("rule", "call"),
    [
        ("ub-size", lambda: teletex_common_name_attribute("")),
        ("ub-size", lambda: teletex_common_name_attribute("C" * 65)),
        ("ub-size", lambda: teletex_organization_name_attribute("")),
        ("ub-size", lambda: teletex_organization_name_attribute("O" * 65)),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="")),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="", given_name="Ana")),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="S" * 41)),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="S", given_name="")),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="S", given_name="G" * 17)),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="S", initials="")),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="S", initials="I" * 6)),
        ("ub-size", lambda: teletex_personal_name_attribute(surname="S", generation_qualifier="")),
        (
            "ub-size",
            lambda: teletex_personal_name_attribute(surname="S", generation_qualifier="Q" * 4),
        ),
        ("ub-size", lambda: teletex_organizational_unit_names_attribute(())),
        ("ub-size", lambda: teletex_organizational_unit_names_attribute(["U"] * 5)),
        ("ub-size", lambda: teletex_organizational_unit_names_attribute([""])),
        ("ub-size", lambda: teletex_organizational_unit_names_attribute(["U" * 33])),
        ("ub-size", lambda: teletex_domain_defined_attributes(())),
        ("ub-size", lambda: teletex_domain_defined_attributes([("t", "v")] * 5)),
        ("ub-size", lambda: teletex_domain_defined_attributes([("", "v")])),
        ("ub-size", lambda: teletex_domain_defined_attributes([("123456789", "v")])),
        ("ub-size", lambda: teletex_domain_defined_attributes([("t", "")])),
        ("ub-size", lambda: teletex_domain_defined_attributes([("t", "v" * 129)])),
        ("string-encoding", lambda: teletex_common_name_attribute("€")),
    ],
)
def test_teletex_extension_attributes_refuse_the_rfc_bounds(rule: str, call: object) -> None:
    with pytest.raises(BuildError) as raised:
        call()  # type: ignore[operator]
    assert raised.value.rule == rule


def _extension_attribute(number: int, value: bytes) -> bytes:
    return seq(t(0x80, bytes([number])), t(0xA1, value))


def test_postal_and_network_extension_attributes_round_trip() -> None:
    """Types 7, 8, 9, 16 and 22: the value is the type the module names, not a PDSParameter."""
    psap = t(
        0xA0,
        t(0xA0, t(0x04, b"\x01")),
        t(0xA3, t(0x31, t(0x04, b"\x03"), t(0x04, b"\x01\x02"))),
    )
    presentation = presentation_address_attribute(
        p_selector=b"\x01", n_addresses=(b"\x03", b"\x01\x02")
    )
    # Same bytes as test_psap_address_is_read, including SET OF order (shorter encoding first).
    assert presentation == _extension_attribute(22, psap)
    assert (
        presentation_address_attribute(p_selector=b"\x01", n_addresses=(b"\x01\x02", b"\x03"))
        == presentation
    )
    e163 = e163_address_attribute("123", "45")
    assert e163 == _extension_attribute(22, seq(t(0x80, b"123"), t(0x81, b"45")))
    assert pds_name_attribute("PDS") == _extension_attribute(7, pr("PDS"))
    assert physical_delivery_country_name_attribute("DE") == _extension_attribute(8, pr("DE"))
    assert physical_delivery_country_name_attribute("840") == _extension_attribute(8, nu("840"))
    assert postal_code_attribute("12345") == _extension_attribute(9, nu("12345"))
    assert unformatted_postal_address_attribute(
        printable_lines=("l1", "l2"), teletex="tx"
    ) == _extension_attribute(16, t(0x31, seq(pr("l1"), pr("l2")), t(0x14, b"tx")))
    # Both components are OPTIONAL. The empty SET is the encoding of neither.
    empty_unformatted = unformatted_postal_address_attribute()
    assert empty_unformatted == _extension_attribute(16, t(0x31))
    empty_parsed = parse_or_address(
        decode(or_address(extension_attributes=[empty_unformatted]), der=True)[0]
    )
    assert empty_parsed.extension_attributes is not None
    assert empty_parsed.extension_attributes[0].value == UnformattedPostalAddress(None, None)

    numeric = or_address(
        extension_attributes=[
            pds_name_attribute("PDS"),
            physical_delivery_country_name_attribute("840"),
            postal_code_attribute("12345"),
            unformatted_postal_address_attribute(printable_lines=("l1", "l2"), teletex="tx"),
            e163,
            presentation,
        ]
    )
    alpha = or_address(
        extension_attributes=[
            physical_delivery_country_name_attribute("DE"),
            postal_code_attribute(("printable", "SW1A 1AA")),
            e163_address_attribute("123"),
            presentation_address_attribute(
                p_selector=b"\x01",
                s_selector=b"\x02",
                t_selector=b"\x03",
                n_addresses=(b"\x04",),
            ),
        ]
    )
    for encoded in (numeric, alpha):
        via_name = read(x400_address(encoded)).value  # type: ignore[attr-defined]
        via_or = parse_or_address(decode(encoded, der=True)[0])
        assert isinstance(via_name, OrAddress)
        assert via_or.extension_attributes == via_name.extension_attributes
        assert via_or.built_in_standard_attributes == via_name.built_in_standard_attributes

    numeric_parsed = parse_or_address(decode(numeric, der=True)[0])
    assert numeric_parsed.extension_attributes is not None
    by_type: dict[int, list[object]] = {}
    for item in numeric_parsed.extension_attributes:
        by_type.setdefault(item.type, []).append(item.value)
    assert by_type[7] == ["PDS"]
    assert not isinstance(by_type[7][0], PdsParameter)
    assert isinstance(by_type[8][0], ChoiceString)
    assert by_type[8] == [ChoiceString("numeric", "840")]
    assert isinstance(by_type[9][0], ChoiceString)
    assert by_type[9] == [ChoiceString("numeric", "12345")]
    assert by_type[16] == [UnformattedPostalAddress(("l1", "l2"), "tx")]
    assert isinstance(by_type[16][0], UnformattedPostalAddress)
    assert set(map(type, by_type[22])) == {E163Address, PresentationAddress}
    assert E163Address("123", "45") in by_type[22]
    assert PresentationAddress(b"\x01", None, None, (b"\x03", b"\x01\x02")) in by_type[22]

    alpha_parsed = parse_or_address(decode(alpha, der=True)[0])
    assert alpha_parsed.extension_attributes is not None
    alpha_by_type = {
        item.type: item.value for item in alpha_parsed.extension_attributes if item.type != 22
    }
    assert isinstance(alpha_by_type[8], ChoiceString)
    assert alpha_by_type[8] == ChoiceString("printable", "DE")
    assert isinstance(alpha_by_type[9], ChoiceString)
    assert alpha_by_type[9] == ChoiceString("printable", "SW1A 1AA")
    network = [item.value for item in alpha_parsed.extension_attributes if item.type == 22]
    assert E163Address("123", None) in network
    assert PresentationAddress(b"\x01", b"\x02", b"\x03", (b"\x04",)) in network


@pytest.mark.parametrize(
    "call",
    [
        lambda: postal_code_attribute(""),
        lambda: postal_code_attribute("1" * 17),
        lambda: postal_code_attribute(("numeric", "")),
        lambda: postal_code_attribute(("numeric", "1" * 17)),
        lambda: postal_code_attribute(("printable", "")),
        lambda: postal_code_attribute(("printable", "A" * 17)),
        lambda: physical_delivery_country_name_attribute("84"),
        lambda: physical_delivery_country_name_attribute("8400"),
        lambda: physical_delivery_country_name_attribute(("numeric", "12")),
        lambda: physical_delivery_country_name_attribute("D"),
        lambda: physical_delivery_country_name_attribute("USA"),
        lambda: physical_delivery_country_name_attribute(("printable", "DEU")),
        lambda: unformatted_postal_address_attribute(printable_lines=("x",) * 7),
        lambda: unformatted_postal_address_attribute(printable_lines=("",)),
        lambda: unformatted_postal_address_attribute(printable_lines=("p" * 31,)),
        lambda: unformatted_postal_address_attribute(teletex=""),
        lambda: unformatted_postal_address_attribute(teletex="t" * 181),
        lambda: e163_address_attribute(""),
        lambda: e163_address_attribute("1" * 16),
        lambda: e163_address_attribute("1", ""),
        lambda: e163_address_attribute("1", "1" * 41),
        lambda: presentation_address_attribute(n_addresses=()),
    ],
)
def test_postal_and_network_extension_attributes_refuse_the_rfc_bounds(call: object) -> None:
    with pytest.raises(BuildError) as raised:
        call()  # type: ignore[operator]
    assert raised.value.rule == "ub-size"


def test_the_builder_sorts_extension_attributes_into_der_order() -> None:
    built = or_address(
        extension_attributes=[
            extension_attribute(23, t(0x02, b"\x04")),
            extension_attribute(1, pr("a")),
        ]
    )
    value = parse_or_address(decode(built, der=True)[0])
    assert value.extension_attributes is not None
    assert [e.type for e in value.extension_attributes] == [1, 23]


def test_x400_address_wrapper_refuses_a_non_sequence() -> None:
    with pytest.raises(BuildError):
        x400_address(pr("x"))


# ---- agreement with a real certificate --------------------------------------------------


def test_a_real_certificate_carries_the_x400_and_edi_names() -> None:
    pytest.importorskip("cryptography")
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    from asn1core import parse_certificate
    from asn1core.build.general_names import general_names
    from asn1core.extensions import decode_extension

    san_der = general_names(
        FULL, edi_party_name_general(edi_party_name("Party", name_assigner="A"))
    )
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.17"), san_der), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    parsed = parse_certificate(cert.public_bytes(Encoding.DER))
    (ext,) = [e for e in parsed.extensions if e.oid == (2, 5, 29, 17)]
    assert ext.value == san_der
    decoded = decode_extension(ext)
    assert isinstance(decoded, tuple)
    assert [g.kind for g in decoded] == ["x400Address", "ediPartyName"]
    assert decoded[0].value.raw == FULL
    assert decoded[1].value.party_name == ChoiceString("utf8String", "Party")


def test_a_set_in_tag_order_that_is_not_encoding_order_is_refused_by_the_codec() -> None:
    # Valid DER by X.690 10.3 (tag 16 then tag 20), refused by the schema-free check of the codec.
    decode(t(0x31, seq(pr("l1")), t(0x14, b"tx")), der=True)
