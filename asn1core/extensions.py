"""Typed decoders for X.509 extension values (RFC 5280 section 4.2.1), strict DER, no policy.

`Extension.value` is the content of the extnValue OCTET STRING, raw. These functions turn it into
what the RFC's ASN.1 says it is and refuse what is not that. They **never decide acceptability**:
whether a CA certificate may omit basicConstraints, whether keyCertSign needs cA, whether a
pathLenConstraint is meaningful: that is `pkix`'s, and each such rule is left visible as data.

Every ASN.1 type here is from RFC 5280 Appendix A.2, the *implicitly tagged* module, read through
rfclib on 2026-11-13. Implicit tagging has one trap that shapes these decoders: a tag applied to a
CHOICE type is explicit anyway, which is why ``directoryName [4] Name`` and
``distributionPoint [0] DistributionPointName`` hold an inner element while ``rfc822Name [1]`` does
not.

**Named bit strings (`dk.named-bits`).** X.690 (02/2021) 11.2.1 (each unused bit zero) is
schema-free and `decode(der=True)` already enforces it. 11.2.2 (trailing zero bits removed) applies
"where X.680 22.7 applies", that is, to a type defined with a NamedBitList, which only a schema
knows, so `named_bits` enforces it for the types that have one here (KeyUsage, ReasonFlags). A value
with no 1 bits is `03 01 00` (11.2.2 NOTE 2) and is *not* a DER violation; KeyUsage refuses it for a
different reason, RFC 5280 section 4.2.1.3 ("at least one of the bits MUST be set to 1").

**DEFAULT values** are refused when encoded (X.690 11.5): ``BasicConstraints.cA`` FALSE and
``GeneralSubtree.minimum`` 0 must be absent in DER.

**CRL extensions** (RFC 5280 sections 5.2 and 5.3): cRLNumber and deltaCRLIndicator (5.2.3,
5.2.4; ``BaseCRLNumber ::= CRLNumber ::= INTEGER (0..MAX)``), issuingDistributionPoint (5.2.5),
freshestCRL (5.2.6, the CRLDistributionPoints syntax) and certificateIssuer (5.3.3, GeneralNames).
crlReason is read by `crl.parse_crl` itself. The IDP decoder refuses encoded DEFAULT FALSE booleans
(X.690 11.5) and more than one of the three "onlyContains" booleans TRUE, which the ASN.1 module's
own comment forbids; the empty-SEQUENCE rule of section 5.2.5 binds CRL issuers and is reported as
`IssuingDistributionPoint.empty`, not refused.

**Policy qualifiers** stay raw in `PolicyInformation` and are read on request by
`parse_policy_qualifier` (CPSuri, UserNotice; section 4.2.1.4). privateKeyUsagePeriod (Appendix
A.2, prose in RFC 3280 4.2.1.4) and subjectDirectoryAttributes (4.2.1.8) are decoded; the latter's
attribute values stay TLVs, since each is ``ANY DEFINED BY`` its type.

What is not here: the x400Address and ediPartyName GeneralName alternatives (kept as raw bytes), the SCT list and other extensions outside RFC 5280 (ctspy, shaken and the RFC 3779
resources in `resources.py` decode their own), and the legacy Netscape types.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from .cert import Extension
from .der import check_bit_string
from .errors import CertificateError
from .length import encode_length
from .name import Name, parse_name
from .node import Node, decode
from .oid import decode_oid, parse_oid_string
from .tag import Tag, TagClass
from .time import check_generalized_time

__all__ = [
    "ID_PE_TN_AUTH_LIST",
    "ID_QT_CPS",
    "ID_QT_UNOTICE",
    "AccessDescription",
    "AuthorityKeyIdentifier",
    "BasicConstraints",
    "CertificatePolicies",
    "DirectoryAttribute",
    "DisplayText",
    "DistributionPoint",
    "ExtensionError",
    "GeneralName",
    "GeneralSubtree",
    "IssuingDistributionPoint",
    "KeyUsage",
    "NameConstraints",
    "NoticeReference",
    "PolicyConstraints",
    "PolicyInformation",
    "PolicyMapping",
    "PrivateKeyUsagePeriod",
    "ServiceProviderCode",
    "TelephoneNumber",
    "TelephoneNumberRange",
    "TnEntry",
    "UserNotice",
    "decode_extension",
    "distribution_point_names",
    "named_bits",
    "parse_access_descriptions",
    "parse_authority_key_identifier",
    "parse_basic_constraints",
    "parse_certificate_issuer",
    "parse_certificate_policies",
    "parse_crl_distribution_points",
    "parse_crl_number",
    "parse_ct_poison",
    "parse_delta_crl_indicator",
    "parse_extended_key_usage",
    "parse_freshest_crl",
    "parse_general_names",
    "parse_inhibit_any_policy",
    "parse_issuing_distribution_point",
    "parse_key_usage",
    "parse_name_constraints",
    "parse_policy_constraints",
    "parse_policy_mappings",
    "parse_policy_qualifier",
    "parse_private_key_usage_period",
    "parse_reason_flags",
    "parse_sct_list",
    "parse_subject_directory_attributes",
    "parse_subject_key_identifier",
    "parse_tn_auth_list",
    "parse_user_notice",
]

_SEQUENCE = Tag(16, True, TagClass.universal)
_INTEGER = Tag(2, False, TagClass.universal)
_BOOLEAN = Tag(1, False, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)
_OCTET_STRING = Tag(4, False, TagClass.universal)
_BIT_STRING = Tag(3, False, TagClass.universal)


def _ctx(number: int, constructed: bool) -> Tag:
    return Tag(number, constructed, TagClass.context)


class ExtensionError(CertificateError):
    """Well-formed DER, but not the structure the extension's ASN.1 describes."""


def _whole(value: bytes, what: str) -> Node:
    node, end = decode(value, der=True)
    if end != len(value):
        raise ExtensionError(f"{len(value) - end} octet(s) follow the {what} value", offset=end)
    return node


def _sequence(node: Node, what: str) -> tuple[Node, ...]:
    if node.tag != _SEQUENCE:
        raise ExtensionError(f"{what} is a SEQUENCE, found tag {node.tag!r}")
    return node.children


def _sequence_of(node: Node, what: str) -> tuple[Node, ...]:
    children = _sequence(node, what)
    if not children:
        raise ExtensionError(f"{what} is SIZE (1..MAX) and carries no element")
    return children


def _non_negative(node: Node, what: str) -> int:
    if node.payload is None:
        raise ExtensionError(f"{what} is a primitive INTEGER")
    value = int.from_bytes(node.payload, "big", signed=True)
    if value < 0:
        raise ExtensionError(f"{what} is (0..MAX), found {value}")
    return value


def _implicit_integer(node: Node, what: str) -> int:
    # An implicitly tagged INTEGER keeps INTEGER's content octets; DER minimality was already
    # checked for universal INTEGER only, so check it here for the context-tagged form.
    from .der import check_integer

    if node.payload is None:
        raise ExtensionError(f"{what} is a primitive INTEGER")
    value = check_integer(node.payload)
    if value < 0:
        raise ExtensionError(f"{what} is (0..MAX), found {value}")
    return value


def _ia5(node: Node, what: str) -> str:
    if node.payload is None:
        raise ExtensionError(f"{what} is a primitive IA5String")
    try:
        return node.payload.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ExtensionError(f"{what} holds octets outside IA5String (X.680 41)") from exc


# ---- named bit strings --------------------------------------------------------------------


def named_bits(node: Node, what: str) -> frozenset[int]:
    """The set of asserted bit numbers of a NamedBitList BIT STRING, trailing zeros refused.

    ``node`` is the BIT STRING (universal, or the context-tagged implicit form: only its content
    octets are read). Bit 0 is the most significant bit of the first content octet (X.680 22.2).

    Raises:
        ExtensionError: not primitive, or a trailing 0 bit is present (X.690 11.2.2).
    """
    if node.payload is None:
        raise ExtensionError(f"{what} is a primitive BIT STRING")
    unused, data = check_bit_string(node.payload)
    length = len(data) * 8 - unused
    bits = frozenset(i for i in range(length) if data[i // 8] & (0x80 >> (i % 8)))
    if length and (length - 1) not in bits:
        raise ExtensionError(
            f"{what} ends in a 0 bit; X.690 11.2.2 requires trailing zero bits removed "
            "for a NamedBitList type"
        )
    return bits


_KEY_USAGE_NAMES = (
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)
_REASON_NAMES = (
    "unused",
    "keyCompromise",
    "cACompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
    "certificateHold",
    "privilegeWithdrawn",
    "aACompromise",
)


@dataclass(frozen=True, slots=True)
class KeyUsage:
    """KeyUsage: ``bits`` holds the asserted bit numbers; bits past 8 are kept, not named."""

    bits: frozenset[int]

    def has(self, name: str) -> bool:
        return _KEY_USAGE_NAMES.index(name) in self.bits

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(n for i, n in enumerate(_KEY_USAGE_NAMES) if i in self.bits)

    @property
    def digital_signature(self) -> bool:
        return 0 in self.bits

    @property
    def key_cert_sign(self) -> bool:
        return 5 in self.bits

    @property
    def crl_sign(self) -> bool:
        return 6 in self.bits


def parse_key_usage(value: bytes) -> KeyUsage:
    """KeyUsage (RFC 5280 section 4.2.1.3).

    Raises:
        ExtensionError: not a BIT STRING, a trailing 0 bit (X.690 11.2.2), or no bit set
            (RFC 5280 4.2.1.3: "at least one of the bits MUST be set to 1").
    """
    node = _whole(value, "KeyUsage")
    if node.tag != _BIT_STRING:
        raise ExtensionError(f"KeyUsage is a BIT STRING, found tag {node.tag!r}")
    bits = named_bits(node, "KeyUsage")
    if not bits:
        raise ExtensionError("KeyUsage has no bit set to 1 (RFC 5280 4.2.1.3)")
    return KeyUsage(bits)


def parse_reason_flags(node: Node) -> frozenset[str]:
    """ReasonFlags from a DistributionPoint ``reasons [1]`` node; names, ``unused`` included."""
    bits = named_bits(node, "ReasonFlags")
    return frozenset(_REASON_NAMES[i] if i < len(_REASON_NAMES) else f"bit{i}" for i in bits)


# ---- basicConstraints and the small ones ------------------------------------------------


@dataclass(frozen=True, slots=True)
class BasicConstraints:
    """BasicConstraints. ``path_len`` None means absent (no limit, RFC 5280 4.2.1.9)."""

    ca: bool
    path_len: int | None


def parse_basic_constraints(value: bytes) -> BasicConstraints:
    """BasicConstraints (RFC 5280 section 4.2.1.9).

    ``cA`` is BOOLEAN DEFAULT FALSE, so DER never writes FALSE: it is refused here. The pair
    "pathLenConstraint without cA" decodes; refusing it is the caller's rule (4.2.1.9 final
    paragraph).
    """
    children = list(_sequence(_whole(value, "BasicConstraints"), "BasicConstraints"))
    ca = False
    if children and children[0].tag == _BOOLEAN:
        flag = children.pop(0)
        if flag.payload != b"\xff":
            raise ExtensionError("cA FALSE is the DEFAULT and DER omits it (X.690 11.5)")
        ca = True
    path_len = None
    if children and children[0].tag == _INTEGER:
        path_len = _non_negative(children.pop(0), "pathLenConstraint")
    if children:
        raise ExtensionError(f"unexpected element in BasicConstraints: tag {children[0].tag!r}")
    return BasicConstraints(ca=ca, path_len=path_len)


def parse_subject_key_identifier(value: bytes) -> bytes:
    """SubjectKeyIdentifier: the KeyIdentifier OCTET STRING content (RFC 5280 4.2.1.2)."""
    node = _whole(value, "SubjectKeyIdentifier")
    if node.tag != _OCTET_STRING or node.payload is None:
        raise ExtensionError(f"SubjectKeyIdentifier is an OCTET STRING, found tag {node.tag!r}")
    return node.payload


def parse_extended_key_usage(value: bytes) -> tuple[tuple[int, ...], ...]:
    """ExtKeyUsageSyntax: ``SEQUENCE SIZE (1..MAX) OF KeyPurposeId`` (RFC 5280 4.2.1.12)."""
    return _oid_list(
        _sequence_of(_whole(value, "ExtKeyUsage"), "ExtKeyUsageSyntax"), "KeyPurposeId"
    )


def _oid_list(nodes: tuple[Node, ...], what: str) -> tuple[tuple[int, ...], ...]:
    out: list[tuple[int, ...]] = []
    for node in nodes:
        if node.tag != _OID or node.payload is None:
            raise ExtensionError(f"{what} is an OBJECT IDENTIFIER, found tag {node.tag!r}")
        out.append(decode_oid(node.payload))
    return tuple(out)


def parse_inhibit_any_policy(value: bytes) -> int:
    """InhibitAnyPolicy ::= SkipCerts, INTEGER (0..MAX) (RFC 5280 4.2.1.14)."""
    node = _whole(value, "InhibitAnyPolicy")
    if node.tag != _INTEGER:
        raise ExtensionError(f"InhibitAnyPolicy is an INTEGER, found tag {node.tag!r}")
    return _non_negative(node, "SkipCerts")


# ---- GeneralName ------------------------------------------------------------------------

_KINDS = {
    0: "otherName",
    1: "rfc822Name",
    2: "dNSName",
    3: "x400Address",
    4: "directoryName",
    5: "ediPartyName",
    6: "uniformResourceIdentifier",
    7: "iPAddress",
    8: "registeredID",
}


@dataclass(frozen=True, slots=True)
class GeneralName:
    """One GeneralName. ``value`` depends on ``kind``:

    * rfc822Name, dNSName, uniformResourceIdentifier: ``str`` (IA5, ASCII only);
    * iPAddress: ``bytes`` as sent (4 or 16 octets, 8 or 32 in a name constraint);
    * registeredID: OID tuple; directoryName: `Name`;
    * otherName: ``(type_id, value_der)``, the value being the explicit ``[0]`` content's TLV;
    * x400Address, ediPartyName: the stored element's ``raw`` bytes, not interpreted.
    """

    kind: str
    value: object
    raw: bytes


def parse_general_names(
    node: Node, what: str = "GeneralNames", *, constraint: bool = False, implicit: bool = False
) -> tuple[GeneralName, ...]:
    """``GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName``.

    ``implicit=True`` is for a field declared ``[n] GeneralNames`` in the implicitly tagged module
    (authorityCertIssuer, fullName, cRLIssuer): the context tag replaces SEQUENCE's, so any
    constructed node is accepted as the container.
    """
    if implicit:
        if not node.tag.constructed:
            raise ExtensionError(f"{what} is a constructed implicit SEQUENCE OF")
        if not node.children:
            raise ExtensionError(f"{what} is SIZE (1..MAX) and carries no element")
        children = node.children
    else:
        children = _sequence_of(node, what)
    return tuple(_general_name(child, constraint=constraint) for child in children)


def _check_cidr(payload: bytes) -> None:
    """An iPAddress constraint is an address and a mask "in the style of RFC 4632 (CIDR)" (RFC 5280
    4.2.1.10): the mask is ones then zeros, and the address has no bit set where the mask has none.
    """
    half = len(payload) // 2
    address, mask = int.from_bytes(payload[:half], "big"), int.from_bytes(payload[half:], "big")
    bits = half * 8
    inverted = ~mask & ((1 << bits) - 1)
    if inverted & (inverted + 1):
        raise ExtensionError(
            f"iPAddress mask {payload[half:].hex()} is not a run of ones then zeros",
            rule="ip-mask-not-contiguous",
        )
    if address & inverted:
        raise ExtensionError(
            f"iPAddress constraint {payload[:half].hex()}/{payload[half:].hex()} has host bits set",
            rule="ip-host-bits",
        )


def _general_name(node: Node, *, constraint: bool = False) -> GeneralName:
    tag = node.tag
    if tag.tag_class != TagClass.context or tag.number not in _KINDS:
        raise ExtensionError(f"not a GeneralName alternative: tag {tag!r}")
    kind = _KINDS[tag.number]
    n = tag.number
    value: object
    if n in (1, 2, 6):
        if tag.constructed:
            raise ExtensionError(f"{kind} is a primitive IA5String")
        value = _ia5(node, kind)
    elif n == 7:
        if tag.constructed or node.payload is None:
            raise ExtensionError("iPAddress is a primitive OCTET STRING")
        allowed = (8, 32) if constraint else (4, 16)
        if len(node.payload) not in allowed:
            raise ExtensionError(
                f"iPAddress is {len(node.payload)} octets, "
                f"{' or '.join(map(str, allowed))} expected here (RFC 5280 4.2.1.6, 4.2.1.10)"
            )
        if constraint:
            _check_cidr(node.payload)
        value = node.payload
    elif n == 8:
        if tag.constructed or node.payload is None:
            raise ExtensionError("registeredID is a primitive OBJECT IDENTIFIER")
        value = decode_oid(node.payload)
    elif n == 4:
        if not tag.constructed or len(node.children) != 1:
            raise ExtensionError("directoryName is [4] EXPLICIT wrapping one Name")
        value = parse_name(node.children[0])
    elif n == 0:
        if not tag.constructed or len(node.children) != 2:
            raise ExtensionError("otherName is a SEQUENCE of type-id and [0] EXPLICIT value")
        type_id, slot = node.children
        if type_id.tag != _OID or type_id.payload is None:
            raise ExtensionError("otherName type-id is an OBJECT IDENTIFIER")
        if slot.tag != _ctx(0, True) or len(slot.children) != 1:
            raise ExtensionError("otherName value is [0] EXPLICIT holding one element")
        value = (decode_oid(type_id.payload), slot.children[0].raw)
    else:  # 3 and 5: constructed, kept as they came
        if not tag.constructed:
            raise ExtensionError(f"{kind} is a constructed type")
        value = node.raw
    return GeneralName(kind=kind, value=value, raw=node.raw)


# ---- authorityKeyIdentifier ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuthorityKeyIdentifier:
    key_identifier: bytes | None
    authority_cert_issuer: tuple[GeneralName, ...] | None
    authority_cert_serial: int | None

    @property
    def issuer_and_serial_agree(self) -> bool:
        """RFC 5280 Appendix A.2 comment: both present or both absent. Reported, not enforced."""
        return (self.authority_cert_issuer is None) == (self.authority_cert_serial is None)


def parse_authority_key_identifier(value: bytes) -> AuthorityKeyIdentifier:
    """AuthorityKeyIdentifier (RFC 5280 4.2.1.1); the three fields are implicitly tagged."""
    children = list(_sequence(_whole(value, "AuthorityKeyIdentifier"), "AuthorityKeyIdentifier"))
    key_id: bytes | None = None
    issuer: tuple[GeneralName, ...] | None = None
    serial: int | None = None
    if children and children[0].tag == _ctx(0, False):
        key_id = children.pop(0).payload
    if children and children[0].tag == _ctx(1, True):
        issuer = parse_general_names(children.pop(0), "authorityCertIssuer", implicit=True)
    if children and children[0].tag == _ctx(2, False):
        serial = _implicit_integer(children.pop(0), "authorityCertSerialNumber")
    if children:
        raise ExtensionError(f"unexpected element in AuthorityKeyIdentifier: {children[0].tag!r}")
    return AuthorityKeyIdentifier(key_id, issuer, serial)


# ---- nameConstraints ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GeneralSubtree:
    base: GeneralName
    minimum: int
    maximum: int | None


@dataclass(frozen=True, slots=True)
class NameConstraints:
    """``permitted`` and ``excluded`` are None when the field is absent (not the same as empty)."""

    permitted: tuple[GeneralSubtree, ...] | None
    excluded: tuple[GeneralSubtree, ...] | None


def parse_name_constraints(value: bytes) -> NameConstraints:
    """NameConstraints (RFC 5280 4.2.1.10).

    ``minimum`` is DEFAULT 0 and DER omits it, so an encoded 0 is refused. The profile rules
    (minimum 0 and maximum absent, at least one subtree list) are the caller's.
    """
    children = list(_sequence(_whole(value, "NameConstraints"), "NameConstraints"))
    permitted = excluded = None
    if children and children[0].tag == _ctx(0, True):
        permitted = _subtrees(children.pop(0), "permittedSubtrees")
    if children and children[0].tag == _ctx(1, True):
        excluded = _subtrees(children.pop(0), "excludedSubtrees")
    if children:
        raise ExtensionError(f"unexpected element in NameConstraints: {children[0].tag!r}")
    return NameConstraints(permitted, excluded)


def _subtrees(node: Node, what: str) -> tuple[GeneralSubtree, ...]:
    out: list[GeneralSubtree] = []
    if not node.children:
        raise ExtensionError(f"{what} is SIZE (1..MAX) and carries no element")
    for tree in node.children:
        parts = list(_sequence(tree, "GeneralSubtree"))
        if not parts:
            raise ExtensionError("GeneralSubtree carries no base")
        base = _general_name(parts.pop(0), constraint=True)
        minimum, maximum = 0, None
        if parts and parts[0].tag == _ctx(0, False):
            minimum = _implicit_integer(parts.pop(0), "minimum")
            if minimum == 0:
                raise ExtensionError("minimum 0 is the DEFAULT and DER omits it (X.690 11.5)")
        if parts and parts[0].tag == _ctx(1, False):
            maximum = _implicit_integer(parts.pop(0), "maximum")
        if parts:
            raise ExtensionError(f"unexpected element in GeneralSubtree: {parts[0].tag!r}")
        out.append(GeneralSubtree(base, minimum, maximum))
    return tuple(out)


# ---- policies -----------------------------------------------------------------------------

ANY_POLICY = parse_oid_string("2.5.29.32.0")


@dataclass(frozen=True, slots=True)
class PolicyInformation:
    """``qualifiers`` are ``(qualifier_oid, qualifier_der)`` pairs, kept as sent; read one with
    `parse_policy_qualifier`."""

    policy: tuple[int, ...]
    qualifiers: tuple[tuple[tuple[int, ...], bytes], ...]


CertificatePolicies = tuple[PolicyInformation, ...]


def parse_certificate_policies(value: bytes) -> CertificatePolicies:
    """CertificatePolicies (RFC 5280 4.2.1.4). Duplicate policy OIDs are reported by the caller."""
    out: list[PolicyInformation] = []
    for info in _sequence_of(_whole(value, "CertificatePolicies"), "CertificatePolicies"):
        parts = _sequence(info, "PolicyInformation")
        if not parts or parts[0].tag != _OID or parts[0].payload is None:
            raise ExtensionError("PolicyInformation starts with a policyIdentifier OID")
        quals: list[tuple[tuple[int, ...], bytes]] = []
        if len(parts) == 2:
            for qual in _sequence_of(parts[1], "policyQualifiers"):
                pair = _sequence(qual, "PolicyQualifierInfo")
                if len(pair) != 2 or pair[0].tag != _OID or pair[0].payload is None:
                    raise ExtensionError("PolicyQualifierInfo is { OID, qualifier }")
                quals.append((decode_oid(pair[0].payload), pair[1].raw))
        elif len(parts) != 1:
            raise ExtensionError("PolicyInformation has one or two elements")
        out.append(PolicyInformation(decode_oid(parts[0].payload), tuple(quals)))
    return tuple(out)


# id-qt ::= { id-pkix 2 }, id-pkix ::= 1.3.6.1.5.5.7 (RFC 5280 section 4.2.1.4 and Appendix A.1).
ID_QT_CPS = parse_oid_string("1.3.6.1.5.5.7.2.1")
ID_QT_UNOTICE = parse_oid_string("1.3.6.1.5.5.7.2.2")

_UTF8_STRING = Tag(12, False, TagClass.universal)
_IA5_STRING = Tag(22, False, TagClass.universal)
_VISIBLE_STRING = Tag(26, False, TagClass.universal)
_BMP_STRING = Tag(30, False, TagClass.universal)
_DISPLAY_KINDS = {
    _IA5_STRING: "ia5String",
    _VISIBLE_STRING: "visibleString",
    _BMP_STRING: "bmpString",
    _UTF8_STRING: "utf8String",
}


@dataclass(frozen=True, slots=True)
class DisplayText:
    """One DisplayText (RFC 5280 section 4.2.1.4): the CHOICE alternative and its characters.

    Two rules of section 4.2.1.4 are left visible rather than refused. ``SIZE (1..200)`` is
    `within_size`, because the section says certificate users "SHOULD gracefully handle
    explicitText with more than 200 characters". "Conforming CAs MUST NOT encode explicitText as
    VisibleString or BMPString" binds issuers and is `conforming_kind`. The control-character and
    NFC recommendations are the caller's to check on ``text``.
    """

    kind: str
    text: str

    @property
    def within_size(self) -> bool:
        """``SIZE (1..200)``, counted in characters, not octets."""
        return 1 <= len(self.text) <= 200

    @property
    def conforming_kind(self) -> bool:
        """UTF8String (SHOULD) or IA5String (MAY), the two section 4.2.1.4 allows for explicitText."""
        return self.kind in ("utf8String", "ia5String")


def _display_text(node: Node, what: str) -> DisplayText:
    kind = _DISPLAY_KINDS.get(node.tag)
    if kind is None or node.payload is None:
        raise ExtensionError(
            f"{what} is a DisplayText (IA5String, VisibleString, BMPString or UTF8String), "
            f"found tag {node.tag!r}"
        )
    payload = node.payload
    # IA5String and VisibleString alphabets were already checked by decode(der=True), X.680 41.
    if kind == "bmpString":
        if len(payload) % 2:
            raise ExtensionError(f"{what} BMPString has an odd number of octets")
        codec = "utf-16-be"
    else:
        codec = "utf-8" if kind == "utf8String" else "ascii"
    try:
        text = payload.decode(codec)
    except UnicodeDecodeError as exc:
        raise ExtensionError(f"{what} is not a valid {kind}") from exc
    return DisplayText(kind, text)


@dataclass(frozen=True, slots=True)
class NoticeReference:
    """``NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers SEQUENCE OF
    INTEGER }`` (RFC 5280 section 4.2.1.4). Section 4.2.1.4 says conforming CAs "SHOULD NOT use
    the noticeRef option"; its presence is data for the caller."""

    organization: DisplayText
    notice_numbers: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class UserNotice:
    """``UserNotice ::= SEQUENCE { noticeRef OPTIONAL, explicitText DisplayText OPTIONAL }``."""

    notice_ref: NoticeReference | None
    explicit_text: DisplayText | None


def parse_user_notice(value: bytes) -> UserNotice:
    """The id-qt-unotice qualifier, a UserNotice (RFC 5280 section 4.2.1.4, Appendix A.2).

    Both fields are OPTIONAL, so the empty SEQUENCE decodes. Neither field is tagged; they are
    told apart by type (noticeRef is a SEQUENCE, explicitText is a string), and order is fixed.
    """
    children = list(_sequence(_whole(value, "UserNotice"), "UserNotice"))
    ref = text = None
    if children and children[0].tag == _SEQUENCE:
        parts = children.pop(0).children
        if len(parts) != 2:
            raise ExtensionError("NoticeReference is { organization, noticeNumbers }")
        organization = _display_text(parts[0], "organization")
        numbers: list[int] = []
        for number in _sequence(parts[1], "noticeNumbers"):
            if number.tag != _INTEGER or number.payload is None:
                raise ExtensionError(f"noticeNumbers holds INTEGERs, found tag {number.tag!r}")
            numbers.append(int.from_bytes(number.payload, "big", signed=True))
        ref = NoticeReference(organization, tuple(numbers))
    if children:
        text = _display_text(children.pop(0), "explicitText")
    if children:
        raise ExtensionError(f"unexpected element in UserNotice: tag {children[0].tag!r}")
    return UserNotice(ref, text)


def parse_policy_qualifier(
    qualifier_id: tuple[int, ...], qualifier: bytes
) -> str | UserNotice | None:
    """Read one ``PolicyQualifierInfo.qualifier`` (RFC 5280 section 4.2.1.4) by its id.

    ``qualifier`` is the qualifier's TLV, as `PolicyInformation.qualifiers` keeps it. id-qt-cps
    gives the CPSuri (``CPSuri ::= IA5String``) as ``str``; id-qt-unotice gives a `UserNotice`;
    any other id gives None, "not interpreted". Whether an unknown qualifier is acceptable (section
    4.2.1.4 limits the qualifiers allowed with anyPolicy) is the caller's decision.
    """
    if qualifier_id == ID_QT_CPS:
        node = _whole(qualifier, "CPSuri")
        if node.tag != _IA5_STRING:
            raise ExtensionError(f"CPSuri is an IA5String, found tag {node.tag!r}")
        return _ia5(node, "CPSuri")
    if qualifier_id == ID_QT_UNOTICE:
        return parse_user_notice(qualifier)
    return None


@dataclass(frozen=True, slots=True)
class PolicyMapping:
    issuer_domain_policy: tuple[int, ...]
    subject_domain_policy: tuple[int, ...]


def parse_policy_mappings(value: bytes) -> tuple[PolicyMapping, ...]:
    """PolicyMappings (RFC 5280 4.2.1.5). anyPolicy in either position is the caller's refusal."""
    out: list[PolicyMapping] = []
    for pair in _sequence_of(_whole(value, "PolicyMappings"), "PolicyMappings"):
        children = _sequence(pair, "PolicyMapping")
        if len(children) != 2:
            raise ExtensionError("a policy mapping is { issuerDomainPolicy, subjectDomainPolicy }")
        issuer, subject = _oid_list(children, "CertPolicyId")
        out.append(PolicyMapping(issuer, subject))
    return tuple(out)


@dataclass(frozen=True, slots=True)
class PolicyConstraints:
    require_explicit_policy: int | None
    inhibit_policy_mapping: int | None


def parse_policy_constraints(value: bytes) -> PolicyConstraints:
    """PolicyConstraints (RFC 5280 4.2.1.11); both fields implicitly tagged SkipCerts."""
    children = list(_sequence(_whole(value, "PolicyConstraints"), "PolicyConstraints"))
    require = inhibit = None
    if children and children[0].tag == _ctx(0, False):
        require = _implicit_integer(children.pop(0), "requireExplicitPolicy")
    if children and children[0].tag == _ctx(1, False):
        inhibit = _implicit_integer(children.pop(0), "inhibitPolicyMapping")
    if children:
        raise ExtensionError(f"unexpected element in PolicyConstraints: {children[0].tag!r}")
    return PolicyConstraints(require, inhibit)


# ---- privateKeyUsagePeriod and subjectDirectoryAttributes -------------------------------


@dataclass(frozen=True, slots=True)
class PrivateKeyUsagePeriod:
    """PrivateKeyUsagePeriod; None means the bound is absent."""

    not_before: datetime.datetime | None
    not_after: datetime.datetime | None

    @property
    def empty(self) -> bool:
        """Neither bound present, which the A.2 comment says "MUST" not happen. Reported, not
        enforced: RFC 3280 section 4.2.1.4 states it as a rule for CAs."""
        return self.not_before is None and self.not_after is None


def parse_private_key_usage_period(value: bytes) -> PrivateKeyUsagePeriod:
    """PrivateKeyUsagePeriod (id-ce 16), RFC 5280 Appendix A.2; the prose is RFC 3280 4.2.1.4.

    RFC 5280 section 1 removed the section that defined it: the extension "is neither deprecated
    nor recommended for use in the Internet PKI". Both fields are ``[n] GeneralizedTime OPTIONAL``
    in the implicitly tagged module, so each is a primitive context tag holding GeneralizedTime
    content octets, read under RFC 5280 section 4.1.2.5.2 as RFC 3280 4.2.1.4 requires (a
    `DerViolation` for fractional seconds, a missing Z or missing seconds). Criticality ("MUST NOT
    generate ... a critical private key usage period extension") and the order of the two bounds
    are the caller's.
    """
    children = list(_sequence(_whole(value, "PrivateKeyUsagePeriod"), "PrivateKeyUsagePeriod"))
    bounds: list[datetime.datetime | None] = [None, None]
    for number, what in ((0, "notBefore"), (1, "notAfter")):
        if children and children[0].tag == _ctx(number, False):
            payload = children.pop(0).payload
            if payload is None:  # pragma: no cover - a primitive node always has a payload
                raise ExtensionError(f"{what} is a primitive GeneralizedTime")
            bounds[number] = check_generalized_time(payload)
    if children:
        raise ExtensionError(f"unexpected element in PrivateKeyUsagePeriod: {children[0].tag!r}")
    return PrivateKeyUsagePeriod(bounds[0], bounds[1])


_SET = Tag(17, True, TagClass.universal)


@dataclass(frozen=True, slots=True)
class DirectoryAttribute:
    """One ``Attribute ::= SEQUENCE { type AttributeType, values SET OF AttributeValue }`` (RFC
    5280 Appendix A.1). ``values`` are the AttributeValue TLVs as sent: ``ANY DEFINED BY type``,
    so reading them needs the attribute's own definition."""

    type: tuple[int, ...]
    values: tuple[bytes, ...]


def parse_subject_directory_attributes(value: bytes) -> tuple[DirectoryAttribute, ...]:
    """``SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute`` (RFC 5280 4.2.1.8).

    An Attribute with an empty value SET is refused (A.1: "at least one value is required"); the
    SET OF order is DER's and checked by `decode`. "Conforming CAs MUST mark this extension as
    non-critical" is a rule on the Extension, the caller's.
    """
    out: list[DirectoryAttribute] = []
    whole = _whole(value, "SubjectDirectoryAttributes")
    for attr in _sequence_of(whole, "SubjectDirectoryAttributes"):
        parts = _sequence(attr, "Attribute")
        if len(parts) != 2 or parts[0].tag != _OID or parts[0].payload is None:
            raise ExtensionError("Attribute is { type OID, values SET OF }")
        if parts[1].tag != _SET:
            raise ExtensionError(f"Attribute values is a SET OF, found tag {parts[1].tag!r}")
        if not parts[1].children:
            raise ExtensionError("Attribute values is empty; at least one value is required (A.1)")
        values = tuple(child.raw for child in parts[1].children)
        out.append(DirectoryAttribute(decode_oid(parts[0].payload), values))
    return tuple(out)


# ---- authorityInfoAccess and CRL distribution points -------------------------------------


@dataclass(frozen=True, slots=True)
class AccessDescription:
    method: tuple[int, ...]
    location: GeneralName


def parse_access_descriptions(value: bytes) -> tuple[AccessDescription, ...]:
    """AuthorityInfoAccessSyntax and SubjectInfoAccessSyntax (RFC 5280 4.2.2.1, 4.2.2.2)."""
    out: list[AccessDescription] = []
    for item in _sequence_of(_whole(value, "AccessDescriptions"), "AccessDescriptions"):
        pair = _sequence(item, "AccessDescription")
        if len(pair) != 2 or pair[0].tag != _OID or pair[0].payload is None:
            raise ExtensionError("AccessDescription is { accessMethod OID, accessLocation }")
        out.append(AccessDescription(decode_oid(pair[0].payload), _general_name(pair[1])))
    return tuple(out)


@dataclass(frozen=True, slots=True)
class DistributionPoint:
    """``full_name`` and ``relative_name`` are the two DistributionPointName alternatives (at
    most one is set); ``relative_name`` is the RelativeDistinguishedName's raw TLV rewritten as a
    SET, kept as bytes because a lone RDN is not a `Name`."""

    full_name: tuple[GeneralName, ...] | None
    relative_name: bytes | None
    reasons: frozenset[str] | None
    crl_issuer: tuple[GeneralName, ...] | None


def _distribution_point_name(
    slot: Node, what: str
) -> tuple[tuple[GeneralName, ...] | None, bytes | None]:
    """``[0] DistributionPointName`` (a tagged CHOICE, so explicit): (fullName, relative RDN)."""
    if len(slot.children) != 1:
        raise ExtensionError(f"{what} is [0] EXPLICIT holding one choice")
    choice = slot.children[0]
    if choice.tag == _ctx(0, True):
        return parse_general_names(choice, "fullName", implicit=True), None
    if choice.tag == _ctx(1, True):
        if not choice.children:
            raise ExtensionError("nameRelativeToCRLIssuer holds no attribute")
        # implicit [1] over SET OF: re-tag as the SET it stands for
        return None, b"\x31" + choice.raw[1:]
    raise ExtensionError(f"DistributionPointName alternative {choice.tag!r}")


def distribution_point_names(
    full_name: tuple[GeneralName, ...] | None, relative_name: bytes | None, base: Name
) -> tuple[GeneralName, ...]:
    """The names a DistributionPointName stands for, as RFC 5280 section 4.2.1.13 resolves them.

    A fullName is its own answer. For nameRelativeToCRLIssuer, "The fragment is appended to the
    X.500 distinguished name of the CRL issuer to obtain the distribution point name": ``base`` is
    that name (the cRLIssuer when the DistributionPoint has one, otherwise the certificate's
    issuer; for an issuing distribution point, the CRL's issuer), and the result is one
    directoryName whose last RDN is the fragment. Neither present gives the empty tuple.
    """
    if full_name is not None:
        return full_name
    if relative_name is None:
        return ()
    head, _ = decode(base.raw, der=False)
    content = b"".join(child.raw for child in head.children) + relative_name
    raw = b"\x30" + encode_length(len(content)) + content
    name = parse_name(decode(raw, der=False)[0])
    return (GeneralName("directoryName", name, b"\xa4" + encode_length(len(raw)) + raw),)


def parse_crl_distribution_points(value: bytes) -> tuple[DistributionPoint, ...]:
    """CRLDistributionPoints and FreshestCRL (RFC 5280 4.2.1.13, 5.2.6)."""
    out: list[DistributionPoint] = []
    for dp in _sequence_of(_whole(value, "CRLDistributionPoints"), "CRLDistributionPoints"):
        parts = list(_sequence(dp, "DistributionPoint"))
        full = rel = reasons = issuer = None
        if parts and parts[0].tag == _ctx(0, True):
            full, rel = _distribution_point_name(parts.pop(0), "distributionPoint")
        if parts and parts[0].tag == _ctx(1, False):
            reasons = parse_reason_flags(parts.pop(0))
        if parts and parts[0].tag == _ctx(2, True):
            issuer = parse_general_names(parts.pop(0), "cRLIssuer", implicit=True)
        if parts:
            raise ExtensionError(f"unexpected element in DistributionPoint: {parts[0].tag!r}")
        out.append(DistributionPoint(full, rel, reasons, issuer))
    return tuple(out)


def parse_freshest_crl(value: bytes) -> tuple[DistributionPoint, ...]:
    """FreshestCRL ::= CRLDistributionPoints (RFC 5280 sections 4.2.1.15 and 5.2.6)."""
    return parse_crl_distribution_points(value)


# ---- CRL and CRL entry extensions (RFC 5280 sections 5.2 and 5.3) ---------------------------


def parse_crl_number(value: bytes) -> int:
    """``CRLNumber ::= INTEGER (0..MAX)`` (RFC 5280 section 5.2.3).

    "CRL verifiers MUST be able to handle CRLNumber values up to 20 octets": Python integers have
    no bound, so nothing is refused for length; the 20-octet ceiling binds issuers and is the
    caller's to report.
    """
    node = _whole(value, "CRLNumber")
    if node.tag != _INTEGER:
        raise ExtensionError(f"CRLNumber is an INTEGER, found tag {node.tag!r}")
    return _non_negative(node, "CRLNumber")


def parse_delta_crl_indicator(value: bytes) -> int:
    """``BaseCRLNumber ::= CRLNumber`` (RFC 5280 section 5.2.4): the base CRL's number."""
    node = _whole(value, "BaseCRLNumber")
    if node.tag != _INTEGER:
        raise ExtensionError(f"BaseCRLNumber is an INTEGER, found tag {node.tag!r}")
    return _non_negative(node, "BaseCRLNumber")


def parse_certificate_issuer(value: bytes) -> tuple[GeneralName, ...]:
    """``CertificateIssuer ::= GeneralNames`` (RFC 5280 section 5.3.3), a CRL entry extension."""
    return parse_general_names(_whole(value, "CertificateIssuer"), "CertificateIssuer")


@dataclass(frozen=True, slots=True)
class IssuingDistributionPoint:
    """IssuingDistributionPoint (RFC 5280 section 5.2.5).

    ``full_name`` and ``relative_name`` are the DistributionPointName alternatives as in
    `DistributionPoint` (resolve a relative name against the CRL issuer with
    `distribution_point_names`). ``only_some_reasons`` is None when absent, which section 5.2.5
    reads as "all reason codes". The booleans are False when absent (their DEFAULT).
    """

    full_name: tuple[GeneralName, ...] | None
    relative_name: bytes | None
    only_contains_user_certs: bool
    only_contains_ca_certs: bool
    only_some_reasons: frozenset[str] | None
    indirect_crl: bool
    only_contains_attribute_certs: bool
    raw: bytes

    @property
    def distribution_point_present(self) -> bool:
        return self.full_name is not None or self.relative_name is not None

    @property
    def empty(self) -> bool:
        """The empty SEQUENCE that section 5.2.5 says conforming CRL issuers "MUST NOT issue"."""
        return not (
            self.distribution_point_present
            or self.only_contains_user_certs
            or self.only_contains_ca_certs
            or self.only_some_reasons is not None
            or self.indirect_crl
            or self.only_contains_attribute_certs
        )


def _implicit_true(node: Node, what: str) -> bool:
    """``[n] BOOLEAN DEFAULT FALSE``: present means TRUE; DER never encodes the DEFAULT."""
    if node.tag.constructed or node.payload is None or len(node.payload) != 1:
        raise ExtensionError(f"{what} is a primitive BOOLEAN of one octet")
    if node.payload == b"\x00":
        raise ExtensionError(f"{what} FALSE is the DEFAULT and DER omits it (X.690 11.5)")
    if node.payload != b"\xff":
        raise ExtensionError(f"{what} TRUE is encoded FF in DER (X.690 11.1)")
    return True


def parse_issuing_distribution_point(value: bytes) -> IssuingDistributionPoint:
    """IssuingDistributionPoint (RFC 5280 section 5.2.5), from the implicitly tagged module A.2.

    Raises:
        ExtensionError: a field out of order or unknown, an encoded DEFAULT FALSE, or more than one
            of onlyContainsUserCerts, onlyContainsCACerts and onlyContainsAttributeCerts TRUE
            ("at most one ... may be set to TRUE", the comment in the ASN.1 of section 5.2.5).
    """
    node = _whole(value, "IssuingDistributionPoint")
    parts = list(_sequence(node, "IssuingDistributionPoint"))
    full = rel = reasons = None
    flags = {1: False, 2: False, 4: False, 5: False}
    names = {
        1: "onlyContainsUserCerts",
        2: "onlyContainsCACerts",
        4: "indirectCRL",
        5: "onlyContainsAttributeCerts",
    }
    if parts and parts[0].tag == _ctx(0, True):
        full, rel = _distribution_point_name(parts.pop(0), "distributionPoint")
    for number in (1, 2, 3, 4, 5):
        if not parts or parts[0].tag.tag_class != TagClass.context:
            break
        if parts[0].tag.number != number:
            continue
        field = parts.pop(0)
        if number == 3:
            if field.tag.constructed:
                raise ExtensionError("onlySomeReasons is a primitive BIT STRING")
            reasons = parse_reason_flags(field)
        else:
            flags[number] = _implicit_true(field, names[number])
    if parts:
        raise ExtensionError(f"unexpected element in IssuingDistributionPoint: {parts[0].tag!r}")
    if sum((flags[1], flags[2], flags[5])) > 1:
        raise ExtensionError(
            "at most one of onlyContainsUserCerts, onlyContainsCACerts and "
            "onlyContainsAttributeCerts may be TRUE (RFC 5280 section 5.2.5)"
        )
    return IssuingDistributionPoint(
        full_name=full,
        relative_name=rel,
        only_contains_user_certs=flags[1],
        only_contains_ca_certs=flags[2],
        only_some_reasons=reasons,
        indirect_crl=flags[4],
        only_contains_attribute_certs=flags[5],
        raw=value,
    )


# ---- dispatch -----------------------------------------------------------------------------


def parse_sct_list(value: bytes) -> bytes:
    """The embedded SCT list extension (1.3.6.1.4.1.11129.2.4.2): the octets of the inner OCTET STRING.

    RFC 6962 section 3.3 paragraph 4 encodes the TLS ``SignedCertificateTimestampList`` "as an ASN.1
    OCTET STRING" inside extnValue, so two OCTET STRING layers surround it; RFC 9162 section 7.1 keeps
    the same double wrapping for its successor extension. The TLS structure inside is the caller's
    (ctspy's); this returns its octets, unread.
    """
    node = _whole(value, "SignedCertificateTimestampList")
    if node.tag != _OCTET_STRING or node.payload is None:
        raise ExtensionError(
            f"the SCT list extension holds one OCTET STRING, found tag {node.tag!r}"
        )
    return node.payload


def parse_ct_poison(value: bytes) -> bool:
    """The precertificate poison (1.3.6.1.4.1.11129.2.4.3): True when extnValue is ASN.1 NULL.

    RFC 6962 section 3.1: the extension's "extnValue OCTET STRING contains ASN.1 NULL data (0x05
    0x00)". NULL has exactly one DER encoding, so anything else is refused. The poison is deliberately
    not in the certificate layer's recognised set: it exists so that a precertificate is never accepted
    as a certificate, which only works while it stays an unrecognised critical extension.
    """
    if value != b"\x05\x00":
        raise ExtensionError(f"the CT poison is NULL (05 00), found {value.hex() or 'nothing'}")
    return True


# ---- TNAuthorizationList (RFC 8226) -------------------------------------------------------

ID_PE_TN_AUTH_LIST = (1, 3, 6, 1, 5, 5, 7, 1, 26)
"""``id-pe-TNAuthList ::= { id-pe 26 }``, RFC 8226 section 9 paragraph 4. Non-critical (section 9 paragraph 1)."""

_TN_ALPHABET = frozenset("0123456789#*")


@dataclass(frozen=True)
class ServiceProviderCode:
    """``spc [0] ServiceProviderCode``, ``ServiceProviderCode ::= IA5String`` (RFC 8226 Appendix A).

    No size or alphabet constraint: an OCN, SPID or other identifier, kept as the text it is.
    """

    code: str


@dataclass(frozen=True)
class TelephoneNumber:
    """``one [2] TelephoneNumber``, ``IA5String (SIZE (1..15)) (FROM ("0123456789#*"))`` (RFC 8226 section 9)."""

    number: str


@dataclass(frozen=True)
class TelephoneNumberRange:
    """``range [1] TelephoneNumberRange`` (RFC 8226 section 9 paragraphs 10 and 14).

    ``lengthens`` reports the paragraph 14 rule as data, never as a refusal, because it binds the CA:
    True when ``start + count`` is not less than ``10**len(start)`` (the range would grow the number,
    for example start 10 with count 91), False when it is, and None when the rule does not apply
    because ``start`` contains ``*`` or ``#``. ``additions`` counts trailing SEQUENCE elements past
    ``count``: the type carries an extension marker (``...``), so an addition from a later version is
    skipped rather than refused, and not interpreted.
    """

    start: str
    count: int
    lengthens: bool | None
    additions: int = 0


TnEntry = ServiceProviderCode | TelephoneNumberRange | TelephoneNumber


def _explicit(node: Node, number: int, what: str) -> Node:
    # The module is DEFINITIONS EXPLICIT TAGS (RFC 8226 Appendix A), so every alternative is a
    # constructed wrapper around exactly one inner element; a primitive [n] is the implicit form.
    if node.tag != _ctx(number, True) or len(node.children) != 1:
        raise ExtensionError(f"{what} is an explicit [{number}] wrapper around one element")
    return node.children[0]


def _telephone_number(node: Node, what: str) -> str:
    if node.tag != Tag(22, False, TagClass.universal):
        raise ExtensionError(f"{what} is a primitive IA5String, found tag {node.tag!r}")
    text = _ia5(node, what)
    if not 1 <= len(text) <= 15:
        raise ExtensionError(f"{what} is SIZE (1..15), found {len(text)} character(s)")
    if not set(text) <= _TN_ALPHABET:
        raise ExtensionError(f'{what} is FROM ("0123456789#*"), found {text!r}')
    return text


def parse_tn_auth_list(value: bytes) -> tuple[TnEntry, ...]:
    """The TN Authorization List extension (1.3.6.1.5.5.7.1.26), RFC 8226 section 9 and Appendix A.

    ``TNAuthorizationList ::= SEQUENCE SIZE (1..MAX) OF TNEntry`` with ``TNEntry ::= CHOICE { spc [0]
    ServiceProviderCode, range [1] TelephoneNumberRange, one [2] TelephoneNumber }``. RFC 9118
    updates RFC 8226 but does not restate this syntax. Entries come back in encoded order.
    """
    entries: list[TnEntry] = []
    for node in _sequence_of(_whole(value, "TNAuthorizationList"), "TNAuthorizationList"):
        if node.tag.tag_class != TagClass.context or node.tag.number not in (0, 1, 2):
            raise ExtensionError(f"TNEntry is [0], [1] or [2], found tag {node.tag!r}")
        inner = _explicit(node, node.tag.number, "TNEntry")
        if node.tag.number == 0:
            if inner.tag != Tag(22, False, TagClass.universal):
                raise ExtensionError("ServiceProviderCode is a primitive IA5String")
            entries.append(ServiceProviderCode(_ia5(inner, "ServiceProviderCode")))
        elif node.tag.number == 2:
            entries.append(TelephoneNumber(_telephone_number(inner, "TelephoneNumber")))
        else:
            parts = _sequence(inner, "TelephoneNumberRange")
            if len(parts) < 2:
                raise ExtensionError("TelephoneNumberRange carries start and count")
            start = _telephone_number(parts[0], "TelephoneNumberRange.start")
            if parts[1].tag != _INTEGER:
                raise ExtensionError("TelephoneNumberRange.count is an INTEGER")
            count = _non_negative(parts[1], "TelephoneNumberRange.count")
            if count < 2:
                raise ExtensionError(f"TelephoneNumberRange.count is (2..MAX), found {count}")
            lengthens = (
                None if "*" in start or "#" in start else int(start) + count >= 10 ** len(start)
            )
            entries.append(TelephoneNumberRange(start, count, lengthens, len(parts) - 2))
    return tuple(entries)


_DECODERS = {
    parse_oid_string("2.5.29.9"): parse_subject_directory_attributes,
    parse_oid_string("2.5.29.14"): parse_subject_key_identifier,
    parse_oid_string("2.5.29.16"): parse_private_key_usage_period,
    parse_oid_string("2.5.29.15"): parse_key_usage,
    parse_oid_string("2.5.29.17"): lambda v: parse_general_names(
        _whole(v, "SubjectAltName"), "SubjectAltName"
    ),
    parse_oid_string("2.5.29.18"): lambda v: parse_general_names(
        _whole(v, "IssuerAltName"), "IssuerAltName"
    ),
    parse_oid_string("2.5.29.19"): parse_basic_constraints,
    parse_oid_string("2.5.29.20"): parse_crl_number,
    parse_oid_string("2.5.29.27"): parse_delta_crl_indicator,
    parse_oid_string("2.5.29.28"): parse_issuing_distribution_point,
    parse_oid_string("2.5.29.29"): parse_certificate_issuer,
    parse_oid_string("2.5.29.30"): parse_name_constraints,
    parse_oid_string("2.5.29.31"): parse_crl_distribution_points,
    parse_oid_string("2.5.29.32"): parse_certificate_policies,
    parse_oid_string("2.5.29.33"): parse_policy_mappings,
    parse_oid_string("2.5.29.35"): parse_authority_key_identifier,
    parse_oid_string("2.5.29.36"): parse_policy_constraints,
    parse_oid_string("2.5.29.37"): parse_extended_key_usage,
    parse_oid_string("2.5.29.46"): parse_crl_distribution_points,
    parse_oid_string("2.5.29.54"): parse_inhibit_any_policy,
    parse_oid_string("1.3.6.1.5.5.7.1.1"): parse_access_descriptions,
    parse_oid_string("1.3.6.1.5.5.7.1.11"): parse_access_descriptions,
    parse_oid_string("1.3.6.1.4.1.11129.2.4.2"): parse_sct_list,
    parse_oid_string("1.3.6.1.4.1.11129.2.4.3"): parse_ct_poison,
    ID_PE_TN_AUTH_LIST: parse_tn_auth_list,
}


def decode_extension(ext: Extension) -> object | None:
    """The typed value of ``ext``, or None for an extension this module has no decoder for.

    Whether an unrecognised *critical* extension is acceptable is pkix's call, so None here is
    "not decoded", never "fine".
    """
    decoder = _DECODERS.get(ext.oid)
    return None if decoder is None else decoder(ext.value)
