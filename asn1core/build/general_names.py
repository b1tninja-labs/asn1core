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
from collections.abc import Callable

from ..errors import BuildError
from ..tag import Tag, TagClass
from .names import Profile, check_ldh_labels, check_profile
from .primitives import explicit, implicit, object_identifier, sequence, tlv, utf8_string

__all__ = [
    "ID_ON_SMTP_UTF8_MAILBOX",
    "directory_name",
    "dns_name",
    "general_names",
    "ip_address",
    "ip_constraint",
    "other_name",
    "registered_id",
    "rfc822_name",
    "smtp_utf8_mailbox",
    "uri",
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
