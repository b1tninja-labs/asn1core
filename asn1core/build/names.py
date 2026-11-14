"""Distinguished names: `Name`, RDNs and attributes, with the string-type rules of RFC 5280 A.1.

A `Name` is a SEQUENCE OF RelativeDistinguishedName and an RDN is a SET OF attribute-type-and-value
pairs (RFC 5280 §4.1.2.4), so the one thing a builder must get right that a hand-written helper
usually does not is that **an RDN is a set and DER orders it**: two attributes in one RDN are written
in ascending order of their encodings whatever order the caller listed them in. (The same function
makes the three-attribute `CN=a+O=b+OU=c` of a certificate request come out the same however it was
typed, which is the property that makes a name usable as a map key.)

Which string type carries a value is not the caller's guess either. RFC 5280 §4.1.2.4: "CAs conforming
to this profile MUST use either the PrintableString or UTF8String encoding of DirectoryString", and
A.1 fixes the type of a few attributes outright:

* ``countryName`` is `PrintableString (SIZE (2))`, ``serialNumber`` and ``dnQualifier`` are
  `PrintableString`, with ``serialNumber`` bounded by ub-serial-number (64);
* ``domainComponent`` and ``emailAddress`` are `IA5String`, the latter `SIZE (1..ub-emailaddress-length)`
  (255, the value RFC 5280 §1 says it raised from 128).

For every other attribute with a DirectoryString value the builder picks PrintableString when every
character is in X.680 Table 10 and UTF8String otherwise, which is the reading of "either" that never
produces a value a conforming reader would have to guess about. ``kind=`` overrides the choice for
the cases that need a specific type (a legacy CA's issuer name, RFC 5280 §4.1.2.4 exceptions).

**Size bounds** are the ub- constants of RFC 5280 A.1 (32768 for name-valued attributes, 64 for
commonName, organizationName, organizationalUnitName and title, 128 for locality, state and
pseudonym). They count characters, and the empty string is refused because every one of these types
is `SIZE (1..MAX)` at least.

**domainComponent** is where RFC 9549 §2.4 bites: "the implementation MUST convert all U-labels to
A-labels", and "Each domainComponent attribute represents a single label". A non-ASCII value is
therefore refused with that explanation instead of being sent into an IA5String error, and a value
containing a dot is refused as more than one label. Converting a U-label is IDNA (RFC 5891) and this
package has no dependencies, so the conversion is the caller's; pass ``a_label_check=`` to have each
``xn--`` label checked by whatever IDNA library the caller trusts.

``profile="der"`` switches the RFC 5280 rules off and leaves only the DER ones, which is what a test
needs to build the out-of-profile name it wants a validator to refuse.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from ..der import PRINTABLE_ALPHABET
from ..errors import Asn1Error, BuildError
from ..name import Name
from ..node import decode
from ..oid import parse_oid_string
from .primitives import (
    bmp_string,
    ia5_string,
    numeric_string,
    object_identifier,
    printable_string,
    raw,
    sequence,
    set_of,
    utf8_string,
    visible_string,
)

__all__ = [
    "ATTRIBUTE_TYPES",
    "ID_RDNA_UNSIGNED",
    "AttributeType",
    "Profile",
    "attribute",
    "name",
    "name_from_parsed",
    "name_from_string",
    "rdn",
    "unsigned_issuer",
]

Profile = Literal["rfc5280", "der"]

#: RFC 9925 §3.2: ``id-rdna-unsigned ::= {1 3 6 1 5 5 7 25 1}``.
ID_RDNA_UNSIGNED = (1, 3, 6, 1, 5, 5, 7, 25, 1)

_KINDS: dict[str, Callable[[str], bytes]] = {
    "utf8": utf8_string,
    "printable": printable_string,
    "ia5": ia5_string,
    "bmp": bmp_string,
    "numeric": numeric_string,
    "visible": visible_string,
}


def check_profile(profile: str) -> None:
    if profile not in ("rfc5280", "der"):
        raise ValueError(f"profile is 'rfc5280' or 'der', not {profile!r}")


@dataclass(frozen=True, slots=True)
class AttributeType:
    """What RFC 5280 A.1 says about one attribute type's value."""

    oid: tuple[int, ...]
    #: ``directory`` (a DirectoryString), or the one string type the attribute is fixed to.
    syntax: Literal["directory", "printable", "ia5"]
    upper: int | None = None
    exact: int | None = None


_AT = (2, 5, 4)
# The attribute types RFC 5280 §4.1.2.4 says a conforming implementation MUST or SHOULD be prepared
# to receive, with the syntax and bound A.1 gives each. Names are the short names RFC 4514 §3 uses
# where there is one (matching `SHORT_NAMES` in `name.py`), and A.1's own identifier otherwise.
ATTRIBUTE_TYPES: dict[str, AttributeType] = {
    "C": AttributeType((*_AT, 6), "printable", exact=2),
    "CN": AttributeType((*_AT, 3), "directory", upper=64),
    "L": AttributeType((*_AT, 7), "directory", upper=128),
    "ST": AttributeType((*_AT, 8), "directory", upper=128),
    "O": AttributeType((*_AT, 10), "directory", upper=64),
    "OU": AttributeType((*_AT, 11), "directory", upper=64),
    "TITLE": AttributeType((*_AT, 12), "directory", upper=64),
    "serialNumber": AttributeType((*_AT, 5), "printable", upper=64),
    "dnQualifier": AttributeType((*_AT, 46), "printable"),
    "name": AttributeType((*_AT, 41), "directory", upper=32768),
    "surname": AttributeType((*_AT, 4), "directory", upper=32768),
    "givenName": AttributeType((*_AT, 42), "directory", upper=32768),
    "initials": AttributeType((*_AT, 43), "directory", upper=32768),
    "generationQualifier": AttributeType((*_AT, 44), "directory", upper=32768),
    "pseudonym": AttributeType((*_AT, 65), "directory", upper=128),
    "DC": AttributeType((0, 9, 2342, 19200300, 100, 1, 25), "ia5"),
    "emailAddress": AttributeType((1, 2, 840, 113549, 1, 9, 1), "ia5", upper=255),
}

_BY_OID = {entry.oid: entry for entry in ATTRIBUTE_TYPES.values()}


def _resolve(kind: str | tuple[int, ...]) -> tuple[tuple[int, ...], AttributeType | None]:
    """A short name, a dotted OID or arcs, to arcs and (when RFC 5280 A.1 knows it) the type."""
    if isinstance(kind, tuple):
        return kind, _BY_OID.get(kind)
    if kind in ATTRIBUTE_TYPES:
        entry = ATTRIBUTE_TYPES[kind]
        return entry.oid, entry
    try:
        arcs = parse_oid_string(kind)
    except (ValueError, TypeError) as exc:
        raise BuildError(
            f"{kind!r} is neither an attribute short name nor a dotted OID", rule="attribute-type"
        ) from exc
    return arcs, _BY_OID.get(arcs)


def check_ldh_labels(
    text: str,
    what: str,
    *,
    allow_wildcard: bool = False,
    a_label_check: Callable[[str], None] | None = None,
) -> None:
    """The syntax RFC 5280 §4.2.1.6 asks of a DNS name, plus RFC 9549's "all IDNs are A-labels".

    "The name MUST be in the 'preferred name syntax', as specified by Section 3.5 of [RFC1034] and
    as modified by Section 2.1 of [RFC1123]": letters, digits and hyphens, a label neither starting
    nor ending with a hyphen, no empty label. 63 octets per label and 253 for the name are RFC 1035
    §2.3.4's limits (255 octets on the wire is the 253 characters plus the length octets).
    """
    if not text.isascii():
        bad = sorted({c for c in text if not c.isascii()})
        raise BuildError(
            f"{what} carries non-ASCII characters ({' '.join(f'U+{ord(c):04X}' for c in bad)}); "
            "IDNs are carried as A-labels, so convert each U-label first (RFC 9549 2.3)",
            rule="idn-u-label",
        )
    if not text:
        raise BuildError(f"{what} is empty", rule="name-empty")
    labels = text.split(".")
    if len(text) > 253:
        raise BuildError(f"{what} is {len(text)} characters, above the 253 a DNS name can carry")
    for position, label in enumerate(labels):
        if allow_wildcard and position == 0 and label == "*" and len(labels) > 1:
            continue
        if not label:
            raise BuildError(f"{what} has an empty label", rule="dns-syntax")
        if len(label) > 63:
            raise BuildError(f"{what}: label {label!r} is over 63 characters", rule="dns-syntax")
        if label[0] == "-" or label[-1] == "-":
            raise BuildError(
                f"{what}: label {label!r} starts or ends with a hyphen", rule="dns-syntax"
            )
        bad = sorted({c for c in label if not (c.isalnum() or c == "-")})
        if bad:
            raise BuildError(
                f"{what}: label {label!r} has characters outside letters, digits and hyphen "
                f"({' '.join(repr(c) for c in bad)}), which the preferred name syntax does not allow",
                rule="dns-syntax",
            )
        if label[:4].lower() == "xn--" and a_label_check is not None:
            a_label_check(label)


def attribute(
    kind: str | tuple[int, ...],
    value: str,
    *,
    string: str | None = None,
    profile: Profile = "rfc5280",
    a_label_check: Callable[[str], None] | None = None,
) -> bytes:
    """One AttributeTypeAndValue.

    ``kind`` is a short name from `ATTRIBUTE_TYPES`, a dotted OID or arcs; ``string`` forces the
    string type (``utf8``, ``printable``, ``ia5``, ``bmp``, ``numeric``, ``visible``).
    """
    check_profile(profile)
    if not isinstance(value, str):
        raise TypeError(f"an attribute value is a str, got {type(value).__name__}")
    arcs, known = _resolve(kind)
    chosen = string
    if chosen is None:
        if known is not None and known.syntax == "printable":
            chosen = "printable"
        elif known is not None and known.syntax == "ia5":
            chosen = "ia5"
        else:
            chosen = "printable" if all(c in PRINTABLE_ALPHABET for c in value) else "utf8"
    if chosen not in _KINDS:
        raise BuildError(f"unknown string type {chosen!r}", rule="attribute-string")
    if profile == "rfc5280":
        _check_attribute_profile(arcs, known, value, chosen, a_label_check)
    elif known is not None and known.oid == ATTRIBUTE_TYPES["DC"].oid and not value.isascii():
        # Not an RFC 5280 rule: IA5String simply has no non-ASCII characters, so say what to do.
        raise BuildError(
            "domainComponent is an IA5String; convert U-labels to A-labels (RFC 9549 2.4)",
            rule="idn-u-label",
        )
    return sequence(object_identifier(arcs), _KINDS[chosen](value))


def _check_attribute_profile(
    arcs: tuple[int, ...],
    known: AttributeType | None,
    value: str,
    chosen: str,
    a_label_check: Callable[[str], None] | None,
) -> None:
    label = ".".join(str(arc) for arc in arcs)
    if not value:
        raise BuildError(
            f"attribute {label}: the empty string (SIZE (1..MAX))", rule="string-empty"
        )
    if known is None:
        return
    if known.syntax == "printable" and chosen != "printable":
        raise BuildError(
            f"attribute {label} is a PrintableString (RFC 5280 A.1)", rule="attribute-string"
        )
    if known.syntax == "ia5" and chosen != "ia5":
        raise BuildError(
            f"attribute {label} is an IA5String (RFC 5280 A.1)", rule="attribute-string"
        )
    if known.syntax == "directory" and chosen not in ("utf8", "printable", "bmp"):
        raise BuildError(
            f"attribute {label} is a DirectoryString: PrintableString or UTF8String "
            "(RFC 5280 4.1.2.4), BMPString only for backward compatibility",
            rule="attribute-string",
        )
    if known.exact is not None and len(value) != known.exact:
        raise BuildError(
            f"attribute {label} must be exactly {known.exact} characters (RFC 5280 A.1)",
            rule="attribute-size",
        )
    if known.upper is not None and len(value) > known.upper:
        raise BuildError(
            f"attribute {label} is {len(value)} characters, above ub = {known.upper} (RFC 5280 A.1)",
            rule="attribute-size",
        )
    if known.oid == ATTRIBUTE_TYPES["DC"].oid:
        if "." in value:
            raise BuildError(
                "each domainComponent attribute represents a single label (RFC 9549 2.4)",
                rule="dc-single-label",
            )
        check_ldh_labels(value, "domainComponent", a_label_check=a_label_check)


def rdn(*attributes: bytes) -> bytes:
    """A RelativeDistinguishedName: a SET OF attributes, at least one, in DER order."""
    if not attributes:
        raise BuildError("an RDN holds at least one attribute (SIZE (1..MAX))", rule="rdn-empty")
    return set_of(*attributes)


_Attr = tuple[str | tuple[int, ...], str]


def name(
    *rdns: _Attr | Iterable[_Attr] | bytes,
    profile: Profile = "rfc5280",
    a_label_check: Callable[[str], None] | None = None,
) -> bytes:
    """A Name from RDNs in order (most significant first, as encoded; RFC 4514 writes them reversed).

    Each RDN is a ``(type, value)`` pair, a list of such pairs for a multi-valued RDN, or the
    bytes of an RDN already built. No RDNs is the empty Name, ``30 00``: legal in a subject whose
    identity is in subjectAltName, never in an issuer (see `certificate.tbs_certificate`).
    """
    check_profile(profile)
    built: list[bytes] = []
    for entry in rdns:
        if isinstance(entry, bytes):
            built.append(entry)
        elif (
            isinstance(entry, tuple)
            and len(entry) == 2
            and isinstance(entry[1], str)
            and not isinstance(entry[0], list)
        ):
            built.append(
                rdn(attribute(entry[0], entry[1], profile=profile, a_label_check=a_label_check))
            )
        else:
            pairs: Sequence[_Attr] = list(entry)
            built.append(
                rdn(
                    *(
                        attribute(kind, value, profile=profile, a_label_check=a_label_check)
                        for kind, value in pairs
                    )
                )
            )
    return sequence(*built)


def unsigned_issuer() -> bytes:
    """The placeholder issuer of RFC 9925 §3.2: one RDN, one attribute, a zero-length UTF8String.

    "Senders MAY alternatively use a short placeholder issuer consisting of a single relative
    distinguished name that has a single attribute with a type of id-rdna-unsigned and value of a
    zero-length UTF8String", which RFC 4514 writes as ``1.3.6.1.5.5.7.25.1=#0C00``. It is the one
    empty string this module will build, because the RFC asks for it by name.
    """
    return sequence(set_of(sequence(object_identifier(ID_RDNA_UNSIGNED), utf8_string(""))))


# RFC 4514 section 3. <descr> and <numericoid> are RFC 4512 productions: a keystring is an ALPHA
# followed by ALPHA, DIGIT or HYPHEN, a number is a DIGIT or a non-zero digit and more digits.
_DESCR = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_NUMERICOID = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))+")
_HEXSTRING = re.compile(r"(?:[0-9A-Fa-f]{2})+")
# <special> = <escaped> / SPACE / SHARP / EQUALS, and ESC itself: what may follow a backslash.
_SPECIAL = frozenset(' "#+,;<=>\\')
# Not <stringchar> unescaped (SUTF1 omits them), apart from COMMA and PLUS which end the value.
_NOT_STRINGCHAR = frozenset('"\x00;<>')
_HEX = frozenset("0123456789abcdefABCDEF")

# The descriptors RFC 4514 section 3 says an implementation MUST recognise that RFC 5280 A.1's table
# (`ATTRIBUTE_TYPES`) does not list. Types outside A.1 are built with the generic string choice.
_RFC4514_EXTRA: dict[str, tuple[int, ...]] = {
    "STREET": (2, 5, 4, 9),
    "UID": (0, 9, 2342, 19200300, 100, 1, 1),
}
_FOLDED: dict[str, str | tuple[int, ...]] = {
    **{key.upper(): key for key in ATTRIBUTE_TYPES},
    **_RFC4514_EXTRA,
}


def _attribute_type(token: str) -> str | tuple[int, ...]:
    if _NUMERICOID.fullmatch(token):
        return tuple(int(part) for part in token.split("."))
    if not _DESCR.fullmatch(token):
        raise BuildError(
            f"{token!r} is neither a <descr> nor a <numericoid> (RFC 4514 section 3)",
            rule="dn-attribute-type",
        )
    # RFC 4512: descriptors are case-insensitive.
    found = _FOLDED.get(token.upper())
    if found is None:
        raise BuildError(
            f"{token!r} is not an attribute descriptor this builder knows; write its dotted OID",
            rule="attribute-type",
        )
    return found


def _read_string(text: str, start: int) -> tuple[str, int]:
    """The <string> production from ``start`` to the next unescaped COMMA or PLUS, or the end."""
    data = bytearray()
    index = start
    last_literal_space = False
    while index < len(text):
        char = text[index]
        if char in ",+":
            break
        if char == "\\":
            nxt = text[index + 1 : index + 2]
            if nxt and nxt in _SPECIAL:
                data += nxt.encode()
                index += 2
            elif len(text) >= index + 3 and text[index + 1] in _HEX and text[index + 2] in _HEX:
                data.append(int(text[index + 1 : index + 3], 16))
                index += 3
            else:
                raise BuildError(
                    f"a backslash at offset {index} is followed by neither a special character "
                    "nor two hex digits (RFC 4514 section 3 <pair>)",
                    rule="dn-escape",
                )
            last_literal_space = False
            continue
        if char in _NOT_STRINGCHAR or (char == " " and index == start):
            raise BuildError(
                f"{char!r} at offset {index} must be escaped in a string value "
                "(RFC 4514 section 3: <escaped>, leading SPACE, NULL)",
                rule="dn-syntax",
            )
        try:
            data += char.encode()
        except UnicodeEncodeError as exc:
            raise BuildError(f"offset {index}: not a Unicode scalar value", rule="dn-utf8") from exc
        last_literal_space = char == " "
        index += 1
    if last_literal_space:
        raise BuildError("a trailing SPACE must be escaped (RFC 4514 section 3)", rule="dn-syntax")
    try:
        return data.decode("utf-8"), index
    except UnicodeDecodeError as exc:
        raise BuildError(
            f"the escaped octets are not UTF-8 text (RFC 4514 section 3): {exc}", rule="dn-utf8"
        ) from exc


def name_from_string(
    text: str,
    *,
    profile: Profile = "rfc5280",
    a_label_check: Callable[[str], None] | None = None,
) -> bytes:
    """The DER Name for an RFC 4514 string, such as ``CN=Example,O=Org,C=US``.

    The grammar is RFC 4514 section 3 exactly: no SPACE around a COMMA or PLUS (RFC 2253 allowed
    it, RFC 4514 does not), the escapes of ``string`` (a backslash with ESC, a special character or
    a hex pair, the hex pairs of one character forming UTF-8 together), and ``#`` followed by hex
    pairs for a value given as BER. Anything else raises `BuildError` with a ``dn-*`` rule.

    **Order.** Section 2.1 writes the RDNs "starting with the last element of the sequence", so the
    first RDN of the string is the last of the Name: ``CN=a,C=US`` is the sequence (C=US, CN=a),
    which `name` takes in that encoded order. A PLUS-joined group is one multi-valued RDN, ordered
    by DER whatever order it was written in.

    **Types.** An attribute type is a descriptor (case-insensitive: the keys of `ATTRIBUTE_TYPES`,
    plus the STREET and UID that section 3 requires) or a dotted OID. A string value goes through
    `attribute`, so the string type and the ``profile`` checks are the builder's. A ``#`` value is
    the caller's BER and is kept octet for octet, which is how a type other than the builder's
    choice is written; it must be one canonical DER element, and carries no profile check.
    """
    check_profile(profile)
    if not isinstance(text, str):
        raise TypeError(f"an RFC 4514 string is a str, got {type(text).__name__}")
    if text == "":
        return sequence()
    rdns: list[bytes] = []
    pairs: list[bytes] = []
    index = 0
    while True:
        end = index
        while end < len(text) and text[end] not in "=,+":
            end += 1
        kind = _attribute_type(text[index:end])
        if end >= len(text) or text[end] != "=":
            raise BuildError(
                f"offset {end}: an attribute type is followed by '=' (RFC 4514 section 3)",
                rule="dn-syntax",
            )
        index = end + 1
        if text[index : index + 1] == "#":
            stop = index + 1
            while stop < len(text) and text[stop] not in ",+":
                stop += 1
            digits = text[index + 1 : stop]
            if not _HEXSTRING.fullmatch(digits):
                raise BuildError(
                    f"offset {index}: a hexstring is '#' and one or more hex pairs",
                    rule="dn-hexstring",
                )
            try:
                value = raw(bytes.fromhex(digits))
                decode(value, der=True)
            except (BuildError, Asn1Error) as exc:
                raise BuildError(
                    f"offset {index}: a hexstring is one canonical DER element: {exc}",
                    rule="dn-hexstring",
                ) from exc
            arcs, _ = _resolve(kind)
            pairs.append(sequence(object_identifier(arcs), value))
            index = stop
        else:
            value_text, index = _read_string(text, index)
            pairs.append(attribute(kind, value_text, profile=profile, a_label_check=a_label_check))
        if index >= len(text):
            rdns.append(rdn(*pairs))
            break
        separator = text[index]
        index += 1
        if separator == ",":
            rdns.append(rdn(*pairs))
            pairs = []
    return name(*reversed(rdns), profile=profile)


def name_from_parsed(parsed: Name) -> bytes:
    """The builder's DER for a parsed `Name`, every attribute value kept as it arrived.

    The value TLVs are taken from ``parsed.raw``, not re-encoded from the decoded text, so a
    PrintableString stays a PrintableString and a TeletexString keeps its original octets; building
    the same text through `name` would choose the string type again (and an RFC 5280 profile check
    could refuse what the certificate carries). The RDN order is kept. Only the order inside a
    multi-valued RDN is decided here: a SET OF is DER-ordered (X.690 11.6), so a Name whose RDNs
    were not in that order comes back reordered, and one that was is byte-identical to ``parsed.raw``.
    """
    try:
        node, end = decode(parsed.raw)
    except Asn1Error as exc:
        raise BuildError(f"the Name's own octets do not parse: {exc}", rule="name-shape") from exc
    if end != len(parsed.raw) or node.tag.number != 16 or not node.tag.constructed:
        raise BuildError("a Name is one SEQUENCE OF RDN", rule="name-shape")
    return sequence(*(rdn(*(ava.raw for ava in rdn_node.children)) for rdn_node in node.children))
