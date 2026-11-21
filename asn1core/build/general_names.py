"""GeneralName and GeneralNames, with the internationalization rules of RFC 9549 and RFC 9598.

``GeneralName ::= CHOICE { otherName [0], rfc822Name [1], dNSName [2], x400Address [3],
directoryName [4], ediPartyName [5], uniformResourceIdentifier [6], iPAddress [7], registeredID [8] }``
(RFC 5280 §4.2.1.6). The module is `IMPLICIT TAGS` except for the alternatives that are themselves a
CHOICE or an open type, which is why `directoryName` (a `Name`, which is a CHOICE) is `[4] EXPLICIT`
and `otherName`'s value is `[0] EXPLICIT ANY`: X.680 §31.2.9 forces explicit tagging of a CHOICE
whatever the module default says, and `extensions.parse_general_names` reads it that way.

**RFC 9549, which obsoletes RFC 8399 and updates RFC 5280**, decides each of these:

* §2.3 (replacing RFC 5280 §7.2): IDNs in a dNSName are A-labels - "U-labels are converted to
  A-labels" - and comparison is a case-insensitive exact match, so the builder refuses a U-label
  with the sentence that says why and does not convert it silently. *Converting* is IDNA.
* §2.2: a mail name constraint "MAY specify all addresses at a particular host or all mailboxes in a
  domain". The "particular mailbox" form is gone, so an rfc822Name *constraint* containing ``@`` is
  refused. (RFC 9598 §6 says the same by deprecating it: "rfc822Name constraints with a Local-part
  SHOULD NOT be used".)
* §2.5: an email address whose local-part is ASCII goes in rfc822Name; one whose local-part is not
  goes in the SmtpUTF8Mailbox otherName of RFC 9598, with the host in A-labels. `rfc822_name`
  refuses a non-ASCII local-part and `smtp_utf8_mailbox` refuses an ASCII one.

**RFC 9598 §3** (obsoleting RFC 8398) adds, for SmtpUTF8Mailbox: the local-part and domain are a
Mailbox of RFC 6531 §3.3 with labels as A-labels; "NR-LDH and A-label labels that constitute the
domain part SHALL only be encoded with lowercase letters"; "SmtpUTF8Mailbox subjectAltName MUST NOT
be used unless the Local-part of the email address contains non-ASCII characters"; and the UTF8String
"MUST NOT contain a Byte Order Mark". Appendix B's example is a test vector. The builder refuses an
uppercase domain rather than lowering it: octet-for-octet comparison is the point of the rule, and a
builder that normalised would hide the difference from the caller.

``profile="der"`` keeps only what DER and the GeneralName grammar require (IA5String is ASCII; an
iPAddress is an OCTET STRING), for building the names a validator is meant to refuse.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Sequence

from ..errors import BuildError
from ..extensions import ExtensionError, parse_edi_party_name, parse_or_address
from ..node import Node, decode
from ..tag import Tag, TagClass
from .names import Profile, check_ldh_labels, check_profile
from .primitives import (
    explicit,
    implicit,
    integer,
    numeric_string,
    object_identifier,
    octet_string,
    printable_string,
    raw,
    sequence,
    set_by_tag,
    set_of,
    tlv,
    utf8_string,
)

__all__ = [
    "ID_ON_SMTP_UTF8_MAILBOX",
    "common_name_attribute",
    "directory_name",
    "dns_name",
    "e163_address_attribute",
    "edi_party_name",
    "edi_party_name_general",
    "extension_attribute",
    "general_names",
    "ip_address",
    "ip_constraint",
    "or_address",
    "other_name",
    "pds_name_attribute",
    "pds_parameter_attribute",
    "physical_delivery_country_name_attribute",
    "postal_code_attribute",
    "presentation_address_attribute",
    "registered_id",
    "rfc822_name",
    "smtp_utf8_mailbox",
    "teletex_common_name_attribute",
    "teletex_domain_defined_attributes",
    "teletex_organization_name_attribute",
    "teletex_organizational_unit_names_attribute",
    "teletex_personal_name_attribute",
    "terminal_type_attribute",
    "unformatted_postal_address_attribute",
    "uri",
    "x400_address",
]

#: RFC 9598 Appendix A: ``id-on-SmtpUTF8Mailbox ::= { id-on 9 }`` with ``id-on ::= { id-pkix 8 }``.
ID_ON_SMTP_UTF8_MAILBOX = (1, 3, 6, 1, 5, 5, 7, 8, 9)

_CTX = TagClass.context
_ATEXT = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-/=?^_`{|}~"
)


def _context_primitive(number: int, content: bytes) -> bytes:
    return tlv(Tag(number, False, _CTX), content)


def _ia5(number: int, text: str, what: str) -> bytes:
    if not isinstance(text, str):
        raise TypeError(f"{what} is a str, got {type(text).__name__}")
    if not text.isascii():
        raise BuildError(
            f"{what} is an IA5String and carries non-ASCII characters", rule="ia5-alphabet"
        )
    return _context_primitive(number, text.encode("ascii"))


def dns_name(
    text: str,
    *,
    constraint: bool = False,
    allow_wildcard: bool = True,
    profile: Profile = "rfc5280",
    a_label_check: Callable[[str], None] | None = None,
) -> bytes:
    """``dNSName [2] IA5String``.

    Under RFC 5280 the name must be in "preferred name syntax" and not the single space
    (§4.2.1.6: "subjectAltName extensions with a dNSName of ' ' MUST NOT be used"); a leftmost ``*``
    label is accepted because the same section leaves wildcards to the application. As a
    *constraint* an empty string is allowed (it names the whole namespace) and a leading period is
    refused: §4.2.1.10 writes the example as ``host.example.com``, and erratum 5997, held for
    document update, records that implementations are split on a leading period, so the builder
    emits only the form the RFC text has.
    """
    check_profile(profile)
    if not isinstance(text, str):
        raise TypeError(f"a dNSName is a str, got {type(text).__name__}")
    if profile == "rfc5280":
        if constraint and text == "":
            return _context_primitive(2, b"")
        if text == " ":
            raise BuildError(
                "a dNSName of ' ' MUST NOT be used (RFC 5280 4.2.1.6)", rule="dns-space"
            )
        if constraint and text.startswith("."):
            raise BuildError(
                "a dNSName constraint with a leading period is not in RFC 5280 4.2.1.10 "
                "(erratum 5997, held); write the name without it",
                rule="dns-constraint-leading-period",
            )
        check_ldh_labels(
            text,
            "dNSName",
            allow_wildcard=allow_wildcard and not constraint,
            a_label_check=a_label_check,
        )
    return _ia5(2, text, "dNSName")


def _check_mail_domain(domain: str, what: str, a_label_check: Callable[[str], None] | None) -> None:
    leading = domain.startswith(".")
    check_ldh_labels(domain[1:] if leading else domain, what, a_label_check=a_label_check)


def rfc822_name(
    text: str,
    *,
    constraint: bool = False,
    profile: Profile = "rfc5280",
    a_label_check: Callable[[str], None] | None = None,
) -> bytes:
    """``rfc822Name [1] IA5String``: a Mailbox with an ASCII local-part (RFC 9549 2.5).

    A *constraint* is a host (``example.com``) or a domain (``.example.com``) and never a mailbox
    (RFC 9549 2.2), so a constraint with an ``@`` is refused. A non-ASCII local-part is refused
    with a pointer to `smtp_utf8_mailbox`, which is where RFC 9549 2.5.2 and RFC 9598 Table 1 put it.
    """
    check_profile(profile)
    if not isinstance(text, str):
        raise TypeError(f"an rfc822Name is a str, got {type(text).__name__}")
    if profile == "rfc5280":
        if not text:
            raise BuildError(
                "an empty rfc822Name is not permitted (RFC 5280 4.2.1.6)", rule="name-empty"
            )
        if constraint:
            if "@" in text:
                raise BuildError(
                    "an rfc822Name constraint names a host or a domain, not a mailbox "
                    "(RFC 9549 2.2; RFC 9598 6)",
                    rule="rfc822-constraint-mailbox",
                )
            _check_mail_domain(text, "rfc822Name constraint", a_label_check)
        else:
            local, at, domain = text.rpartition("@")
            if not at or not local or not domain:
                raise BuildError(f"{text!r} is not Local-part@Domain", rule="rfc822-syntax")
            if not local.isascii():
                raise BuildError(
                    "the local-part is not ASCII, so the address goes in the SmtpUTF8Mailbox "
                    "otherName (RFC 9549 2.5.2, RFC 9598 Table 1)",
                    rule="rfc822-non-ascii-local",
                )
            # No phrase, comment or angle brackets (4.2.1.6): none of them is atext, so the
            # Local-part check refuses them, and the domain check refuses them after the "@".
            _check_local_part(local, "rfc822Name")
            check_ldh_labels(domain, "rfc822Name host", a_label_check=a_label_check)
    return _ia5(1, text, "rfc822Name")


def _check_local_part(local: str, what: str) -> None:
    """RFC 5321 §4.1.2's Local-part: a Dot-string of atoms, or a Quoted-string; RFC 6531 §3.3 adds
    UTF8-non-ascii to ``atext`` and ``qtextSMTP``."""
    if local.startswith('"'):
        if len(local) < 2 or not local.endswith('"'):
            raise BuildError(
                f"{what}: an unterminated Quoted-string local-part", rule="mailbox-syntax"
            )
        body = local[1:-1]
        if not body:
            # RFC 5321 4.1.2 writes `DQUOTE *QcontentSMTP DQUOTE`; erratum 5414 (held for document
            # update) says it should be `1*`, because an empty quoted local-part is no mailbox.
            raise BuildError(
                f"{what}: an empty Quoted-string local-part (RFC 5321 erratum 5414, held)",
                rule="mailbox-syntax",
            )
        index = 0
        while index < len(body):
            char = body[index]
            if char == "\\":
                if index + 1 >= len(body) or not 32 <= ord(body[index + 1]) <= 126:
                    raise BuildError(
                        f"{what}: a bad quoted-pair in the local-part", rule="mailbox-syntax"
                    )
                index += 2
                continue
            if char == '"' or (ord(char) < 32) or ord(char) == 127:
                raise BuildError(
                    f"{what}: {char!r} must be escaped in a Quoted-string", rule="mailbox-syntax"
                )
            index += 1
        return
    for atom in local.split("."):
        if not atom:
            raise BuildError(f"{what}: an empty atom in the local-part", rule="mailbox-syntax")
        for char in atom:
            if char not in _ATEXT and char.isascii():
                raise BuildError(
                    f"{what}: {char!r} is not atext (RFC 5322 3.2.3); quote the local-part",
                    rule="mailbox-syntax",
                )


def smtp_utf8_mailbox(
    text: str,
    *,
    profile: Profile = "rfc5280",
    a_label_check: Callable[[str], None] | None = None,
) -> bytes:
    """``otherName`` carrying an ``SmtpUTF8Mailbox`` (RFC 9598 §3), whole GeneralName ``[0]`` included."""
    check_profile(profile)
    if not isinstance(text, str):
        raise TypeError(f"an SmtpUTF8Mailbox is a str, got {type(text).__name__}")
    if profile == "rfc5280":
        local, at, domain = text.rpartition("@")
        if not at or not local or not domain:
            raise BuildError(f"{text!r} is not Local-part@Domain", rule="mailbox-syntax")
        if text.startswith("﻿"):
            raise BuildError(
                "the UTF8String MUST NOT contain a Byte Order Mark (RFC 9598 3)", rule="bom"
            )
        if local.isascii():
            raise BuildError(
                "SmtpUTF8Mailbox MUST NOT be used unless the local-part is non-ASCII; use "
                "rfc822Name (RFC 9598 3, Table 1)",
                rule="smtp-utf8-ascii-local",
            )
        _check_local_part(local, "SmtpUTF8Mailbox")
        check_ldh_labels(domain, "SmtpUTF8Mailbox domain", a_label_check=a_label_check)
        if domain != domain.lower():
            raise BuildError(
                "NR-LDH and A-label domain labels SHALL be lowercase for octet-for-octet "
                "comparison (RFC 9598 3)",
                rule="smtp-utf8-domain-case",
            )
        for label in domain.split("."):
            if label[2:4] == "--" and label[:4] != "xn--":
                raise BuildError(
                    f"label {label!r} has '--' in positions 3 and 4 but is not an A-label: not NR-LDH "
                    "(RFC 9598 3)",
                    rule="smtp-utf8-reserved-label",
                )
    return other_name(ID_ON_SMTP_UTF8_MAILBOX, utf8_string(text))


def uri(
    text: str,
    *,
    constraint: bool = False,
    profile: Profile = "rfc5280",
) -> bytes:
    """``uniformResourceIdentifier [6] IA5String``.

    A SAN URI "MUST NOT be a relative URI" and "MUST include both a scheme ... and a scheme-specific-part"
    (RFC 5280 §4.2.1.6). An IRI is not an IA5String: it is mapped to a URI first (§7.4, RFC 3987
    §3.1), so non-ASCII text is refused. A *constraint* (§4.2.1.10) names a host or a domain, so the
    scheme test does not apply to it.
    """
    check_profile(profile)
    if not isinstance(text, str):
        raise TypeError(f"a URI is a str, got {type(text).__name__}")
    if profile == "rfc5280":
        if not text.isascii():
            raise BuildError(
                "a URI is ASCII; map the IRI to a URI first (RFC 5280 7.4, RFC 3987 3.1)",
                rule="uri-non-ascii",
            )
        if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in text):
            raise BuildError("a URI carries no spaces or control characters", rule="uri-syntax")
        if not constraint:
            scheme, colon, rest = text.partition(":")
            valid = (
                bool(colon)
                and bool(rest)
                and scheme[:1].isalpha()
                and all(c.isalnum() or c in "+-." for c in scheme)
            )
            if not valid:
                raise BuildError(
                    f"{text!r} lacks a scheme and a scheme-specific-part (RFC 5280 4.2.1.6)",
                    rule="uri-syntax",
                )
    return _ia5(6, text, "uniformResourceIdentifier")


def ip_address(value: str | bytes | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bytes:
    """``iPAddress [7] OCTET STRING``: exactly four or sixteen octets, network byte order (§4.2.1.6)."""
    if isinstance(value, bytes):
        if len(value) not in (4, 16):
            raise BuildError(f"an iPAddress is 4 or 16 octets, not {len(value)}", rule="ip-length")
        return _context_primitive(7, value)
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise BuildError(f"not an IP address: {exc}", rule="ip-syntax") from exc
    return _context_primitive(7, address.packed)


def ip_constraint(network: str | ipaddress.IPv4Network | ipaddress.IPv6Network) -> bytes:
    """An iPAddress name *constraint*: address then mask, 8 or 32 octets (§4.2.1.10).

    "The CIDR notation is used": the mask is contiguous ones then zeros and the address has no host
    bits set, which is what the reading side refuses as ``ip-mask-not-contiguous`` and
    ``ip-host-bits``. A network given with host bits set is refused rather than truncated.
    """
    try:
        net = ipaddress.ip_network(network, strict=True)
    except ValueError as exc:
        raise BuildError(f"not a CIDR network: {exc}", rule="ip-host-bits") from exc
    return _context_primitive(7, net.network_address.packed + net.netmask.packed)


def directory_name(encoded_name: bytes) -> bytes:
    """``directoryName [4] Name``: explicit, because Name is a CHOICE (see the module docstring)."""
    return explicit(4, encoded_name)


def registered_id(arcs: str | tuple[int, ...]) -> bytes:
    """``registeredID [8] OBJECT IDENTIFIER``, implicit."""
    return implicit(8, object_identifier(arcs))


def other_name(type_id: str | tuple[int, ...], encoded_value: bytes) -> bytes:
    """``otherName [0] IMPLICIT SEQUENCE { type-id OID, value [0] EXPLICIT ANY }``."""
    body = sequence(object_identifier(type_id), explicit(0, encoded_value))
    return implicit(0, body)


def general_names(*names: bytes) -> bytes:
    """``GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName``; the empty list is refused."""
    if not names:
        raise BuildError(
            "GeneralNames carries at least one GeneralName (SIZE (1..MAX))",
            rule="general-names-empty",
        )
    return sequence(*names)


# ---- x400Address and ediPartyName (RFC 5280 4.2.1.6, Appendix A.1 and A.2) -----------------
#
# ORAddress is defined in the EXPLICIT TAGS module (A.1), so a tag on a CHOICE is explicit and a tag
# on anything else says IMPLICIT where it is implicit. GeneralName is in the IMPLICIT module (A.2)
# and ORAddress is a SEQUENCE, so ``[3]`` replaces its tag. The upper bounds are Appendix A.1's
# "MUST be regarded as mandatory"; they are BuildError rule ``ub-size``. A bound is measured in
# characters.

_APPLICATION = TagClass.application
_NUMERIC_CHARS = frozenset("0123456789 ")
_PDS_PARAMETER_NUMBERS = frozenset({10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21})

#: ``("numeric" | "printable", text)`` pins the alternative of an X.400 CHOICE; a bare ``str`` is
#: numeric when it is only digits and spaces, printable otherwise.
type OrString = str | tuple[str, str]


def _bounded(value: object, what: str, low: int, high: int) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{what} is a str, got {type(value).__name__}")
    if not low <= len(value) <= high:
        raise BuildError(
            f"{what} is SIZE ({low}..{high}), found {len(value)} character(s) (RFC 5280 A.1)",
            rule="ub-size",
        )
    return value


def _printable(value: object, what: str, low: int, high: int) -> bytes:
    return printable_string(_bounded(value, what, low, high))


def _numeric(value: object, what: str, low: int, high: int) -> bytes:
    text = _bounded(value, what, low, high)
    if not set(text) <= _NUMERIC_CHARS:
        raise BuildError(
            f"{what} is a NumericString: digits and space only", rule="or-numeric-alphabet"
        )
    return numeric_string(text)


def _teletex(value: object, what: str, low: int, high: int) -> bytes:
    """TeletexString, encoded as Latin-1 (the reader decodes it as UTF-8, else Latin-1)."""
    text = _bounded(value, what, low, high)
    try:
        return tlv(Tag(20, False, TagClass.universal), text.encode("latin-1"))
    except UnicodeEncodeError as exc:
        raise BuildError(
            f"{what}: {exc.reason} at position {exc.start}", rule="string-encoding"
        ) from exc


def _or_choice(value: OrString, what: str, low: int, high: int) -> bytes:
    if isinstance(value, tuple):
        kind, text = value
        if kind == "numeric":
            return _numeric(text, what, low, high)
        if kind == "printable":
            return _printable(text, what, low, high)
        raise ValueError(f"{what}: the alternative is 'numeric' or 'printable', not {kind!r}")
    if set(value) <= _NUMERIC_CHARS:
        return _numeric(value, what, low, high)
    return _printable(value, what, low, high)


def _country(value: OrString) -> bytes:
    """``CountryName ::= [APPLICATION 1] CHOICE { x121-dcc-code NumericString (SIZE (3)),
    iso-3166-alpha2-code PrintableString (SIZE (2)) }``."""
    if isinstance(value, tuple):
        kind, text = value
    else:
        kind, text = ("numeric" if value.isdigit() else "printable"), value
    if kind == "numeric":
        inner = _numeric(text, "CountryName", 3, 3)
    else:
        inner = _printable(text, "CountryName", 2, 2)
    return explicit(1, inner, tag_class=_APPLICATION)


def _personal_name(
    surname: str | None, given: str | None, initials: str | None, generation: str | None
) -> bytes | None:
    if surname is None:
        if given is not None or initials is not None or generation is not None:
            raise BuildError(
                "a PersonalName requires its surname (RFC 5280 A.1)", rule="or-personal-name"
            )
        return None
    parts = [implicit(0, _printable(surname, "surname", 1, 40))]
    for number, value, what, high in (
        (1, given, "given-name", 16),
        (2, initials, "initials", 5),
        (3, generation, "generation-qualifier", 3),
    ):
        if value is not None:
            parts.append(implicit(number, _printable(value, what, 1, high)))
    return implicit(5, set_by_tag(*parts))


def or_address(
    *,
    country: OrString | None = None,
    administration_domain: OrString | None = None,
    network_address: str | None = None,
    terminal_identifier: str | None = None,
    private_domain: OrString | None = None,
    organization_name: str | None = None,
    numeric_user_identifier: str | None = None,
    surname: str | None = None,
    given_name: str | None = None,
    initials: str | None = None,
    generation_qualifier: str | None = None,
    organizational_units: Sequence[str] = (),
    domain_defined: Sequence[tuple[str, str]] = (),
    extension_attributes: Sequence[bytes] = (),
) -> bytes:
    """``ORAddress`` (RFC 5280 A.1), as a universal SEQUENCE; `x400_address` tags it ``[3]``.

    Every keyword is one OPTIONAL component; an empty sequence omits the component. ``country`` is
    numeric (``"840"``, SIZE (3)) when it is all digits and PrintableString (``"US"``, SIZE (2))
    otherwise. ``extension_attributes`` are `extension_attribute` encodings and are put in DER SET OF
    order. Each ub-* bound is a BuildError with rule ``ub-size``.
    """
    standard: list[bytes | None] = []
    if country is not None:
        standard.append(_country(country))
    if administration_domain is not None:
        standard.append(
            explicit(
                2,
                _or_choice(administration_domain, "AdministrationDomainName", 0, 16),
                tag_class=_APPLICATION,
            )
        )
    if network_address is not None:
        standard.append(implicit(0, _numeric(network_address, "NetworkAddress", 1, 16)))
    if terminal_identifier is not None:
        standard.append(implicit(1, _printable(terminal_identifier, "TerminalIdentifier", 1, 24)))
    if private_domain is not None:
        standard.append(explicit(2, _or_choice(private_domain, "PrivateDomainName", 1, 16)))
    if organization_name is not None:
        standard.append(implicit(3, _printable(organization_name, "OrganizationName", 1, 64)))
    if numeric_user_identifier is not None:
        standard.append(
            implicit(4, _numeric(numeric_user_identifier, "NumericUserIdentifier", 1, 32))
        )
    standard.append(_personal_name(surname, given_name, initials, generation_qualifier))
    if organizational_units:
        if len(organizational_units) > 4:
            raise BuildError(
                f"OrganizationalUnitNames is SIZE (1..4), found {len(organizational_units)}",
                rule="ub-size",
            )
        units = [_printable(u, "OrganizationalUnitName", 1, 32) for u in organizational_units]
        standard.append(implicit(6, sequence(*units)))
    parts: list[bytes | None] = [sequence(*standard)]
    if domain_defined:
        if len(domain_defined) > 4:
            raise BuildError(
                f"BuiltInDomainDefinedAttributes is SIZE (1..4), found {len(domain_defined)}",
                rule="ub-size",
            )
        pairs = [
            sequence(
                _printable(kind, "domain-defined attribute type", 1, 8),
                _printable(text, "domain-defined attribute value", 1, 128),
            )
            for kind, text in domain_defined
        ]
        parts.append(sequence(*pairs))
    if extension_attributes:
        if len(extension_attributes) > 256:
            raise BuildError(
                f"ExtensionAttributes is SIZE (1..256), found {len(extension_attributes)}",
                rule="ub-size",
            )
        parts.append(set_of(*extension_attributes))
    return sequence(*parts)


def extension_attribute(number: int, encoded_value: bytes) -> bytes:
    """``ExtensionAttribute ::= SEQUENCE { type [0] IMPLICIT INTEGER (0..256), value [1] ANY }``.

    ``encoded_value`` is the one TLV the attribute type defines (`common_name_attribute` and the
    other helpers below build the common ones); it is wrapped in ``[1]``, which is explicit.
    """
    if not isinstance(number, int) or isinstance(number, bool):
        raise TypeError(f"an extension-attribute-type is an int, got {type(number).__name__}")
    if not 0 <= number <= 256:
        raise BuildError(
            f"extension-attribute-type is (0..256), found {number} (RFC 5280 A.1)", rule="ub-size"
        )
    return sequence(implicit(0, integer(number)), explicit(1, raw(encoded_value)))


def common_name_attribute(text: str) -> bytes:
    """Extension attribute 1: ``CommonName ::= PrintableString (SIZE (1..64))``."""
    return extension_attribute(1, _printable(text, "CommonName", 1, 64))


def terminal_type_attribute(value: int) -> bytes:
    """Extension attribute 23: ``TerminalType ::= INTEGER (0..ub-integer-options)``."""
    if not 0 <= value <= 256:
        raise BuildError(f"TerminalType is (0..256), found {value}", rule="ub-size")
    return extension_attribute(23, integer(value))


def pds_parameter_attribute(
    number: int, *, printable: str | None = None, teletex: str | None = None
) -> bytes:
    """A ``PDSParameter`` extension attribute (types 10 to 15 and 17 to 21), each string 1..30."""
    if number not in _PDS_PARAMETER_NUMBERS:
        raise BuildError(
            f"extension attribute {number} is not a PDSParameter type", rule="or-attribute-type"
        )
    parts = []
    if printable is not None:
        parts.append(_printable(printable, "PDSParameter printable-string", 1, 30))
    if teletex is not None:
        parts.append(_teletex(teletex, "PDSParameter teletex-string", 1, 30))
    return extension_attribute(number, set_by_tag(*parts))


def pds_name_attribute(text: str) -> bytes:
    """Extension attribute 7: ``PDSName ::= PrintableString (SIZE (1..ub-pds-name-length))``."""
    return extension_attribute(7, _printable(text, "PDSName", 1, 16))


def physical_delivery_country_name_attribute(value: OrString) -> bytes:
    """Extension attribute 8: ``PhysicalDeliveryCountryName``, the untagged CountryName CHOICE.

    Numeric is ``NumericString (SIZE (3))``; printable is ``PrintableString (SIZE (2))``. A bare
    string is numeric when it is all digits. The value is the chosen string itself: this CHOICE
    carries no tag of its own.
    """
    if isinstance(value, tuple):
        kind, text = value
        if kind not in ("numeric", "printable"):
            raise ValueError(
                "PhysicalDeliveryCountryName: the alternative is 'numeric' or 'printable', "
                f"not {kind!r}"
            )
    elif isinstance(value, str):
        kind, text = ("numeric" if value.isdigit() else "printable"), value
    else:
        raise TypeError(
            "PhysicalDeliveryCountryName is a str or a ('numeric'|'printable', str) pair, "
            f"got {type(value).__name__}"
        )
    if kind == "numeric":
        encoded = _numeric(text, "PhysicalDeliveryCountryName", 3, 3)
    else:
        encoded = _printable(text, "PhysicalDeliveryCountryName", 2, 2)
    return extension_attribute(8, encoded)


def postal_code_attribute(value: OrString) -> bytes:
    """Extension attribute 9: ``PostalCode``, NumericString or PrintableString of 1..16 characters."""
    return extension_attribute(9, _or_choice(value, "PostalCode", 1, 16))


def unformatted_postal_address_attribute(
    *,
    printable_lines: Sequence[str] | None = None,
    teletex: str | None = None,
) -> bytes:
    """Extension attribute 16: ``UnformattedPostalAddress``, a SET of the two optional strings.

    ``printable-address`` is a SEQUENCE of 1..6 PrintableString values, each 1..30 characters.
    ``teletex-string`` is a TeletexString of 1..180 characters. Both are OPTIONAL, and the module
    states no further constraint, so neither present is an empty SET. (The "at least one value is
    required" comment in Appendix A.1 is on ``Attribute``, not on this type.) The SET is ordered by
    tag (X.690 10.3): the SEQUENCE, then the TeletexString.
    """
    parts: list[bytes] = []
    if printable_lines is not None:
        if isinstance(printable_lines, str):
            raise TypeError("printable-address is a sequence of lines, not one string")
        if not 1 <= len(printable_lines) <= 6:
            raise BuildError(
                f"printable-address is SIZE (1..6), found {len(printable_lines)}",
                rule="ub-size",
            )
        lines = [
            _printable(line, "UnformattedPostalAddress printable-address", 1, 30)
            for line in printable_lines
        ]
        parts.append(sequence(*lines))
    if teletex is not None:
        parts.append(_teletex(teletex, "UnformattedPostalAddress teletex-string", 1, 180))
    return extension_attribute(16, set_by_tag(*parts))


def e163_address_attribute(number: str, sub_address: str | None = None) -> bytes:
    """Extension attribute 22, the ``e163-4-address`` SEQUENCE alternative.

    ``number`` is ``[0] IMPLICIT NumericString`` of 1..15 characters. ``sub_address``, when given,
    is ``[1] IMPLICIT NumericString`` of 1..40 characters.
    """
    parts = [implicit(0, _numeric(number, "e163-4 number", 1, 15))]
    if sub_address is not None:
        parts.append(implicit(1, _numeric(sub_address, "e163-4 sub-address", 1, 40)))
    return extension_attribute(22, sequence(*parts))


def presentation_address_attribute(
    *,
    p_selector: bytes | None = None,
    s_selector: bytes | None = None,
    t_selector: bytes | None = None,
    n_addresses: Sequence[bytes],
) -> bytes:
    """Extension attribute 22, the ``psap-address [0] IMPLICIT PresentationAddress`` alternative.

    Selectors are ``[0]``, ``[1]`` and ``[2] EXPLICIT OCTET STRING``. ``nAddresses`` is ``[3]
    EXPLICIT SET SIZE (1..MAX) OF OCTET STRING``, ordered by encoding (X.690 11.6). The ``[0]``
    replaces the SEQUENCE tag: PresentationAddress is a SEQUENCE, so the IMPLICIT keyword stands
    (X.680 31.2.7).
    """
    if isinstance(n_addresses, bytes | bytearray | memoryview) or not isinstance(
        n_addresses, Sequence
    ):
        raise TypeError(
            f"nAddresses is a sequence of octet strings, got {type(n_addresses).__name__}"
        )
    if len(n_addresses) < 1:
        raise BuildError(
            f"nAddresses is SIZE (1..MAX), found {len(n_addresses)}",
            rule="ub-size",
        )
    selectors: list[bytes] = []
    for number, value in ((0, p_selector), (1, s_selector), (2, t_selector)):
        if value is not None:
            selectors.append(explicit(number, octet_string(value)))
    body = sequence(*selectors, explicit(3, set_of(*(octet_string(item) for item in n_addresses))))
    return extension_attribute(22, implicit(0, body))


def teletex_common_name_attribute(text: str) -> bytes:
    """Extension attribute 2: ``TeletexCommonName ::= TeletexString (SIZE (1..64))``."""
    return extension_attribute(2, _teletex(text, "TeletexCommonName", 1, 64))


def teletex_organization_name_attribute(text: str) -> bytes:
    """Extension attribute 3: ``TeletexOrganizationName ::= TeletexString (SIZE (1..64))``."""
    return extension_attribute(3, _teletex(text, "TeletexOrganizationName", 1, 64))


def teletex_personal_name_attribute(
    *,
    surname: str,
    given_name: str | None = None,
    initials: str | None = None,
    generation_qualifier: str | None = None,
) -> bytes:
    """Extension attribute 4: ``TeletexPersonalName``, a SET of implicitly tagged TeletexStrings.

    ``surname`` is mandatory (1..40 characters). ``given-name`` (1..16), ``initials`` (1..5) and
    ``generation-qualifier`` (1..3) are OPTIONAL. This is not the PrintableString `PersonalName`
    that `or_address` builds for the built-in attributes.
    """
    parts = [implicit(0, _teletex(surname, "TeletexPersonalName surname", 1, 40))]
    for number, value, what, high in (
        (1, given_name, "TeletexPersonalName given-name", 16),
        (2, initials, "TeletexPersonalName initials", 5),
        (3, generation_qualifier, "TeletexPersonalName generation-qualifier", 3),
    ):
        if value is not None:
            parts.append(implicit(number, _teletex(value, what, 1, high)))
    return extension_attribute(4, set_by_tag(*parts))


def teletex_organizational_unit_names_attribute(units: Sequence[str]) -> bytes:
    """Extension attribute 5: 1..4 ``TeletexOrganizationalUnitName``, each TeletexString of 1..32."""
    if not 1 <= len(units) <= 4:
        raise BuildError(
            f"TeletexOrganizationalUnitNames is SIZE (1..4), found {len(units)}",
            rule="ub-size",
        )
    names = [_teletex(unit, "TeletexOrganizationalUnitName", 1, 32) for unit in units]
    return extension_attribute(5, sequence(*names))


def teletex_domain_defined_attributes(pairs: Sequence[tuple[str, str]]) -> bytes:
    """Extension attribute 6: 1..4 ``TeletexDomainDefinedAttribute`` (type 1..8, value 1..128)."""
    if not 1 <= len(pairs) <= 4:
        raise BuildError(
            f"TeletexDomainDefinedAttributes is SIZE (1..4), found {len(pairs)}",
            rule="ub-size",
        )
    encoded = [
        sequence(
            _teletex(kind, "TeletexDomainDefinedAttribute type", 1, 8),
            _teletex(text, "TeletexDomainDefinedAttribute value", 1, 128),
        )
        for kind, text in pairs
    ]
    return extension_attribute(6, sequence(*encoded))


def _sequence_node(encoded: bytes, what: str) -> tuple[bytes, Node]:
    data = raw(encoded)
    node, _ = decode(data, der=True)
    if node.tag != Tag(16, True, TagClass.universal):
        raise BuildError(f"{what} is a SEQUENCE, found {node.tag!r}", rule="or-address")
    return data, node


def x400_address(encoded_or_address: bytes) -> bytes:
    """``x400Address [3] ORAddress``, implicit: the tag replaces the SEQUENCE's.

    ``encoded_or_address`` is the universal SEQUENCE `or_address` returns. It is read back with the
    same reader a certificate consumer uses, so bytes from another source are held to Appendix A.1
    too.
    """
    data, node = _sequence_node(encoded_or_address, "an ORAddress")
    try:
        parse_or_address(node)
    except ExtensionError as exc:
        raise BuildError(f"not an ORAddress: {exc}", rule=exc.rule or "or-address") from exc
    return implicit(3, data)


def _directory_string(value: str | bytes, what: str) -> bytes:
    if isinstance(value, str):
        if not value:
            raise BuildError(f"{what} is a DirectoryString, SIZE (1..MAX)", rule="ub-size")
        return utf8_string(value)
    data = raw(value)
    node, _ = decode(data, der=True)
    if node.tag.tag_class != TagClass.universal or node.tag.number not in {12, 19, 20, 28, 30}:
        raise BuildError(
            f"{what} is a DirectoryString alternative, found {node.tag!r}", rule="or-address"
        )
    return data


def edi_party_name(party_name: str | bytes, name_assigner: str | bytes | None = None) -> bytes:
    """``EDIPartyName ::= SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL, partyName [1]
    DirectoryString }``; DirectoryString is a CHOICE, so both tags are explicit.

    A ``str`` becomes a UTF8String; bytes are one already-encoded DirectoryString alternative.
    """
    assigner = None
    if name_assigner is not None:
        assigner = explicit(0, _directory_string(name_assigner, "nameAssigner"))
    return sequence(assigner, explicit(1, _directory_string(party_name, "partyName")))


def edi_party_name_general(encoded_edi_party_name: bytes) -> bytes:
    """``ediPartyName [5] EDIPartyName``, implicit: the tag replaces the SEQUENCE's."""
    data, node = _sequence_node(encoded_edi_party_name, "an EDIPartyName")
    try:
        parse_edi_party_name(node)
    except ExtensionError as exc:
        raise BuildError(f"not an EDIPartyName: {exc}", rule=exc.rule or "or-address") from exc
    return implicit(5, data)
