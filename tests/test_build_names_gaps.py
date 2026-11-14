"""Row `dk.build-gaps`, items 5-7: the RFC 4514 string parser, the canonical order of a SET, and
the conversions that let a parsed certificate be edited and re-signed.

Every expected byte string is derived by hand from the clause cited beside it, not from the builder.
RFC 4514 (June 2006) sections 2.1, 2.4 and 3; Rec. ITU-T X.690 (02/2021) 10.3 with X.680 (02/2021) 8.6.
"""

from __future__ import annotations

import pathlib

import pytest
from cryptography import x509

from asn1core import BuildError, decode, parse_certificate
from asn1core.build import (
    extension,
    extension_spec_from,
    name,
    name_from_parsed,
    name_from_string,
    raw,
    sequence,
    set_by_tag,
    set_of,
    tbs_certificate,
)
from asn1core.name import parse_name

FIXTURES = pathlib.Path(__file__).parent / "fixtures"

# `C=US` by hand: SEQUENCE { OID 2.5.4.6, PrintableString "US" } is 30 09 06 03 55 04 06 13 02 55 53
# and the RDN is that in a SET (31 0b).
C_US = bytes.fromhex("310b3009060355040613025553")


def _cn(tag: int, text: bytes) -> bytes:
    """An RDN `CN=<text>` with the given universal string tag, by hand."""
    ava = bytes.fromhex("0603550403") + bytes([tag, len(text)]) + text
    ava = b"\x30" + bytes([len(ava)]) + ava
    return b"\x31" + bytes([len(ava)]) + ava


def _name(*rdns: bytes) -> bytes:
    body = b"".join(rdns)
    return b"\x30" + bytes([len(body)]) + body


# --- item 5: RFC 4514 strings ------------------------------------------------------------------


def test_string_form_is_reversed_most_specific_first() -> None:
    # RFC 4514 2.1: the string starts with the LAST element of the sequence, so `CN=a,C=US` is the
    # sequence (C=US, CN=a).
    assert name_from_string("CN=a,C=US") == _name(C_US, _cn(0x13, b"a"))


def test_empty_string_is_the_empty_name() -> None:
    # 2.1 and the grammar's optional distinguishedName: zero RDNs.
    assert name_from_string("") == bytes.fromhex("3000")


def test_attribute_types_are_short_names_and_dotted_oids() -> None:
    assert name_from_string("2.5.4.3=a,2.5.4.6=US") == name_from_string("CN=a,C=US")
    # RFC 4514 3 table: STREET (2.5.4.9) and UID (0.9.2342.19200300.100.1.1) MUST be recognised.
    assert name_from_string("STREET=x") == _name(bytes.fromhex("310a30080603550409130178"))
    assert name_from_string("UID=x") == _name(
        bytes.fromhex("3111300f060a0992268993f22c640101130178")
    )


def test_descriptors_are_case_insensitive() -> None:
    # RFC 4512 descr: descriptors are case insensitive, so cn and CN are one type.
    assert name_from_string("cn=a") == name_from_string("CN=a")


def test_multi_valued_rdn_is_one_set() -> None:
    # 3 relativeDistinguishedName = attributeTypeAndValue *( PLUS attributeTypeAndValue );
    # DER orders the SET OF by encoding (X.690 11.6) whatever order the string has.
    one = name_from_string("CN=a+O=b")
    assert one == name_from_string("O=b+CN=a")
    rdns = decode(one, der=True)[0].children
    assert len(rdns) == 1
    assert rdns[0].tag.number == 17
    assert len(rdns[0].children) == 2


@pytest.mark.parametrize(
    ("text", "value"),
    [
        (r"CN=a\,b", b"a,b"),
        (r"CN=a\+b", b"a+b"),
        (r"CN=a\"b", b'a"b'),
        (r"CN=a\\b", b"a\\b"),
        (r"CN=a\<b", b"a<b"),
        (r"CN=a\>b", b"a>b"),
        (r"CN=a\;b", b"a;b"),
        (r"CN=\ a", b" a"),
        (r"CN=a\ ", b"a "),
        (r"CN=\#a", b"#a"),
        (r"CN=a\=b", b"a=b"),
        ("CN=a=b", b"a=b"),  # '=' '#' and ' ' are fine unescaped inside the string (SUTF1)
        ("CN=a#b", b"a#b"),
        ("CN=a b", b"a b"),
        (r"CN=a\2cb", b"a,b"),  # <ESC><hexpair>: the octet 0x2c
        (r"CN=a\5Cb", b"a\\b"),
        (r"CN=\C3\A9", "é".encode()),  # two hexpairs make one UTF-8 character
        ("CN=é", "é".encode()),
        (r"CN=a\0Ab", b"a\nb"),
    ],
)
def test_escapes_per_section_3(text: str, value: bytes) -> None:
    built = decode(name_from_string(text, profile="der"), der=True)[0]
    assert built.children[0].children[0].children[1].children == ()
    assert built.children[0].children[0].children[1].payload == value


def test_the_string_type_is_the_builders_choice_for_a_string() -> None:
    assert name_from_string("CN=a") == _name(_cn(0x13, b"a"))
    assert name_from_string("CN=é") == _name(_cn(0x0C, "é".encode()))


def test_hexstring_is_the_ber_value_kept_octet_for_octet() -> None:
    # 3: hexstring = SHARP 1*hexpair, "a BER representation". 0C 02 68 69 is UTF8String "hi"; 13 02 68 69
    # is the same text as PrintableString and the two must stay different.
    assert name_from_string("CN=#0c026869") == _name(_cn(0x0C, b"hi"))
    assert name_from_string("CN=#13026869") == _name(_cn(0x13, b"hi"))
    # An unknown type with a non-string value: OID 1.3.6.1.4.1.1 is 2b 06 01 04 01 01, INTEGER -1.
    assert name_from_string("1.3.6.1.4.1.1=#0201ff", profile="der") == _name(
        bytes.fromhex("310d300b06062b06010401010201ff")
    )


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("CN=a;b", "dn-syntax"),  # ';' is <escaped>: not a stringchar
        ("CN=a<b", "dn-syntax"),
        ("CN=a>b", "dn-syntax"),
        ('CN=a"b', "dn-syntax"),
        ("CN=a ", "dn-syntax"),  # trailing SPACE must be escaped
        ("CN= a", "dn-syntax"),  # leading SPACE must be escaped
        ("CN", "dn-syntax"),
        ("=a", "dn-attribute-type"),
        ("CN=a,", "dn-attribute-type"),  # an RDN after every COMMA
        (",CN=a", "dn-attribute-type"),
        ("CN=a,,O=b", "dn-attribute-type"),
        ("CN=a+", "dn-attribute-type"),
        ("CN=a,O=b, C=US", "dn-attribute-type"),  # no SPACE after COMMA in RFC 4514
        (" CN=a", "dn-attribute-type"),
        ("C N=a", "dn-attribute-type"),
        ("CN=a\\", "dn-escape"),  # a lone ESC at the end
        (r"CN=a\zz", "dn-escape"),
        (r"CN=a\1", "dn-escape"),
        (r"CN=\c3", "dn-utf8"),  # a lone UTF-8 lead octet
        ("CN=a\x00b", "dn-syntax"),  # NULL must be escaped
        ("CN=#", "dn-hexstring"),  # hexstring needs 1*hexpair
        ("CN=#0", "dn-hexstring"),
        ("CN=#0g", "dn-hexstring"),
        ("CN=#0c", "dn-hexstring"),  # length octet claims content that is not there
        ("CN=#0c026869ff", "dn-hexstring"),  # more than one TLV
        ("CN=#0c02686", "dn-hexstring"),
        ("1.02=a", "dn-attribute-type"),  # number has no leading zero
        ("1..2=a", "dn-attribute-type"),
        ("9CN=a", "dn-attribute-type"),
        ("-CN=a", "dn-attribute-type"),
        ("nonesuch=a", "attribute-type"),  # a descr this table does not know
    ],
)
def test_what_the_grammar_refuses_is_refused(text: str, rule: str) -> None:
    with pytest.raises(BuildError) as caught:
        name_from_string(text)
    assert caught.value.rule == rule


def test_the_profile_still_applies_to_a_string() -> None:
    # `C` is PrintableString (SIZE (2)) in RFC 5280 A.1; the string parser hands over to attribute().
    with pytest.raises(BuildError) as caught:
        name_from_string("C=USA")
    assert caught.value.rule == "attribute-size"
    assert name_from_string("C=USA", profile="der")


def test_the_result_is_what_name_builds() -> None:
    assert name_from_string("CN=Example,O=Org,C=US") == name(
        ("C", "US"), ("O", "Org"), ("CN", "Example")
    )
    assert name_from_string("CN=a+O=b,C=US") == name(("C", "US"), [("CN", "a"), ("O", "b")])


@pytest.mark.parametrize(
    "text",
    [
        "CN=Example,O=Org,C=US",
        "CN=a\\,b,O=c\\+d,C=US",
        "CN=\\ lead,C=US",
        "CN=trail\\ ,C=US",
        "CN=\\#sharp,C=US",
        "CN=Zoë,C=FR",
    ],
)
def test_agrees_with_cryptography(text: str) -> None:
    ours = name_from_string(text)
    theirs = x509.Name.from_rfc4514_string(text)
    assert theirs.rfc4514_string() == text
    mine = parse_name(decode(ours, der=True)[0])
    assert mine.rfc4514() == text
    # and both readers see the same attributes in the same order, whatever string types each chose
    other = parse_name(decode(theirs.public_bytes(), der=True)[0])
    assert [[(a.oid, a.value) for a in r] for r in mine.rdnsets] == [
        [(a.oid, a.value) for a in r] for r in other.rdnsets
    ]


@pytest.mark.parametrize("text", ["CN=a;b", "CN=a ", "CN=a,", "CN=a<b", ",CN=a"])
def test_refuses_what_cryptography_refuses(text: str) -> None:
    with pytest.raises(ValueError, match=r"^"):
        x509.Name.from_rfc4514_string(text)
    with pytest.raises(BuildError):
        name_from_string(text)


# --- item 6: SET, by tag -------------------------------------------------------------------------

UNIV_INT = bytes.fromhex("020105")
APP_0 = bytes.fromhex("4000")
CTX_0 = bytes.fromhex("8000")
PRIV_0 = bytes.fromhex("c000")


def test_set_orders_universal_application_context_private() -> None:
    # X.680 8.6 a): universal, then application, then context-specific, then private.
    out = set_by_tag(PRIV_0, CTX_0, APP_0, UNIV_INT)
    assert out == b"\x31\x09" + UNIV_INT + APP_0 + CTX_0 + PRIV_0


def test_set_orders_by_number_within_a_class() -> None:
    # b): ascending tag number. SET OF would order these by encoding; here INTEGER (2) precedes
    # OCTET STRING (4) however long their encodings are.
    four = bytes.fromhex("0403aabbcc")
    two = bytes.fromhex("020105")
    assert set_by_tag(four, two) == b"\x31\x08" + two + four
    # [30] before [31] before [200]: the high-tag-number form is compared as a number, not as octets.
    t30 = bytes.fromhex("9e00")
    t31 = bytes.fromhex("9f1f00")
    t200 = bytes.fromhex("9f814800")
    assert set_by_tag(t200, t31, t30) == b"\x31\x09" + t30 + t31 + t200


def test_the_constructed_bit_does_not_take_part() -> None:
    # [1] constructed (a1) sorts after [2] primitive (82) as octets; by tag it is first.
    one_constructed = bytes.fromhex("a100")
    two = bytes.fromhex("8200")
    assert set_by_tag(two, one_constructed) == b"\x31\x04" + one_constructed + two
    # whereas SET OF is by encoding (X.690 11.6), and puts them the other way round
    assert set_of(two, one_constructed) == b"\x31\x04" + two + one_constructed


def test_duplicate_tags_are_refused() -> None:
    # The components of a SET have distinct tags, so two [0] cannot be ordered.
    with pytest.raises(BuildError) as caught:
        set_by_tag(CTX_0, CTX_0)
    assert caught.value.rule == "set-duplicate-tag"
    # the primitive and the constructed form of one tag are the same tag
    with pytest.raises(BuildError) as caught:
        set_by_tag(CTX_0, bytes.fromhex("a000"))
    assert caught.value.rule == "set-duplicate-tag"


def test_empty_set_and_framing() -> None:
    assert set_by_tag() == bytes.fromhex("3100")
    with pytest.raises(BuildError):
        set_by_tag(bytes.fromhex("0201"))  # truncated element
    with pytest.raises(TypeError):
        set_by_tag("x")  # type: ignore[arg-type]


def test_set_of_is_unchanged() -> None:
    assert set_of(bytes.fromhex("020105"), bytes.fromhex("020104")) == bytes.fromhex(
        "3106020104020105"
    )


# --- item 7: parsed to builder -------------------------------------------------------------------

CERTIFICATES = sorted(p for p in FIXTURES.glob("*.der") if not p.name.startswith("crl-"))


def test_a_parsed_value_keeps_the_string_type_it_arrived_with() -> None:
    # What the builder would have made for CN=plain is PrintableString; the certificate said UTF8String.
    odd = _name(C_US, _cn(0x0C, b"plain"))
    assert name_from_parsed(parse_name(decode(odd, der=True)[0])) == odd
    assert odd != name_from_string("CN=plain,C=US")
    # a type the builder never picks on its own survives too: TeletexString holding a Latin-1 octet
    teletex = _name(_cn(0x14, b"caf\xe9"))
    assert name_from_parsed(parse_name(decode(teletex, der=True)[0])) == teletex


def test_a_multi_valued_name_round_trips() -> None:
    cert = parse_certificate((FIXTURES / "multivalue-rdn.der").read_bytes())
    assert name_from_parsed(cert.subject) == cert.subject.raw
    assert name_from_parsed(cert.issuer) == cert.issuer.raw


def test_the_empty_name() -> None:
    empty = parse_name(decode(bytes.fromhex("3000"), der=True)[0])
    assert name_from_parsed(empty) == bytes.fromhex("3000")


def test_extension_spec_from_extension() -> None:
    cert = parse_certificate((FIXTURES / "root-ecdsa.der").read_bytes())
    assert cert.extensions
    for ext in cert.extensions:
        spec = extension_spec_from(ext)
        assert spec.oid == ext.oid
        assert spec.critical is ext.critical
        assert spec.value == ext.value
        assert spec.encode() == ext.raw
        assert spec == extension(ext.oid, ext.value, critical=ext.critical)


def test_there_are_certificates_to_rebuild() -> None:
    assert len(CERTIFICATES) >= 3


def _rebuild(cert, *, serial: int | None = None) -> bytes:  # type: ignore[no-untyped-def]
    not_before, not_after = (child.raw for child in decode(cert.validity.raw, der=True)[0].children)
    return tbs_certificate(
        serial=cert.serial if serial is None else serial,
        version=cert.version + 1,  # the field is the wire INTEGER, 0 for v1
        signature_algorithm=cert.signature_algorithm_raw,
        issuer=name_from_parsed(cert.issuer),
        not_before=not_before,
        not_after=not_after,
        subject=name_from_parsed(cert.subject),
        subject_public_key_info=cert.subject_public_key_info,
        extensions=[extension_spec_from(ext) for ext in cert.extensions],
        profile="der",
    )


@pytest.mark.parametrize("path", CERTIFICATES, ids=lambda p: p.name)
def test_a_parsed_certificate_rebuilds_to_the_same_tbs(path: pathlib.Path) -> None:
    cert = parse_certificate(path.read_bytes())
    assert _rebuild(cert) == cert.tbs_certificate


def test_an_edit_changes_only_what_was_edited() -> None:
    cert = parse_certificate((FIXTURES / "root-rsa.der").read_bytes())
    edited = _rebuild(cert, serial=cert.serial + 1)
    assert edited != cert.tbs_certificate
    again = parse_certificate(
        sequence(edited, cert.signature_algorithm_raw, raw(bytes.fromhex("030100")))
    )
    assert again.serial == cert.serial + 1
    assert again.issuer == cert.issuer
    assert again.subject == cert.subject
    assert again.extensions == cert.extensions
