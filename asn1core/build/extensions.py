"""Extensions: the `Extension` SEQUENCE, its critical flag, and builders for the RFC 5280 set.

``Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue
OCTET STRING }`` (RFC 5280 §4.1, A.1). The `critical` field is a DEFAULT, and X.690 §11.5 says the
encoding of a DEFAULT-valued component "shall not" appear: so a non-critical extension has two
fields, never three, and `01 01 00` is not a spelling of "non-critical" but a DER violation. Getting
this wrong is easy and silent, because both spellings read back as ``critical=False`` from every
tolerant decoder, which is how this package's own reader came to accept the explicit FALSE (row
`dk.critical-default`). The builder makes the decision in exactly one place, `ExtensionSpec.encode`,
through `primitives.default`, and `extension()` takes ``critical`` as a **required keyword** so a
caller cannot get a default by forgetting to choose.

Every typed builder takes ``critical: bool | None = None`` where ``None`` means "what RFC 5280 says
for this extension" and the rule is recorded on the result as ``mandate``. `certificate.tbs_certificate`
enforces mandates under ``profile="rfc5280"``. The sentences, each read from the RFC text:

===============================  =====================================  =========
extension                        RFC 5280                               default
===============================  =====================================  =========
authorityKeyIdentifier           4.2.1.1  MUST be non-critical          False
subjectKeyIdentifier             4.2.1.2  MUST be non-critical          False
keyUsage                         4.2.1.3  SHOULD be critical            True
policyMappings                   4.2.1.5  SHOULD be critical            True
subjectAltName                   4.2.1.6  SHOULD be non-critical        False (critical is
                                          unless the subject is empty    forced by the certificate)
issuerAltName                    4.2.1.7  SHOULD be non-critical        False
basicConstraints                 4.2.1.9  MUST be critical in a CA      cA
nameConstraints                  4.2.1.10 MUST be critical              True
policyConstraints                4.2.1.11 MUST be critical              True
cRLDistributionPoints            4.2.1.13 SHOULD be non-critical        False
inhibitAnyPolicy                 4.2.1.14 MUST be critical              True
freshestCRL                      4.2.1.15 MUST be non-critical          False
authorityInfoAccess              4.2.2.1  MUST be non-critical          False
subjectInfoAccess                4.2.2.2  MUST be non-critical          False
cRLNumber (CRL)                  5.2.3    MUST be non-critical          False
deltaCRLIndicator (CRL)          5.2.4    critical                      True
issuingDistributionPoint (CRL)   5.2.5    critical                      True
reasonCode (entry)               5.3.1    non-critical                  False
invalidityDate (entry)           5.3.2    non-critical                  False
certificateIssuer (entry)        5.3.3    MUST be critical              True
===============================  =====================================  =========

A mandate is only recorded where the RFC says MUST (or, for 5.2.4, 5.2.5 and 5.3.1/5.3.2, states the
flag as a property of the extension); a SHOULD is a default the caller may override.

The extension *value* is the DER of the extension's own type, and `extension()` insists on canonical
DER ("the corresponding ASN.1 DER encoded structure is the value of the octet string extnValue",
RFC 5280 §4.2). Extensions this module has no typed builder for (RFC 3779 resources, TNAuthList, the
CT poison) go through `extension()` with the caller's own encoding.

The two RFC 5280 4.2.1.4 policy qualifiers are built by `cps_qualifier` and `user_notice_qualifier`
and passed to `policy_information`; `private_key_usage_period` builds the ISO extension RFC 5280 keeps
only in its A.2 module.

Not built, and listed in ROADMAP: subjectDirectoryAttributes, and the x400Address and ediPartyName
forms of GeneralName.
"""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from ..cert import Extension
from ..der import validate_der
from ..errors import Asn1Error, BuildError
from ..node import decode
from ..oid import parse_oid_string
from ..tag import Tag, TagClass
from .general_names import general_names
from .names import Profile, check_profile
from .primitives import (
    bmp_string,
    boolean,
    default,
    enumerated,
    explicit,
    generalized_time,
    ia5_string,
    implicit,
    integer,
    named_bit_string,
    null,
    object_identifier,
    octet_string,
    sequence,
    utf8_string,
    visible_string,
)

__all__ = [
    "ANY_POLICY",
    "ID_AD_CA_ISSUERS",
    "ID_AD_CA_REPOSITORY",
    "ID_AD_OCSP",
    "ID_AD_TIME_STAMPING",
    "ID_QT_CPS",
    "ID_QT_UNOTICE",
    "KEY_USAGE_BITS",
    "NO_REV_AVAIL_OID",
    "PRIVATE_KEY_USAGE_PERIOD_OID",
    "REASON_CODES",
    "SUBJECT_DIRECTORY_ATTRIBUTES_OID",
    "ExtensionSpec",
    "access_description",
    "authority_info_access",
    "authority_key_identifier",
    "basic_constraints",
    "certificate_issuer",
    "certificate_policies",
    "cps_qualifier",
    "crl_distribution_points",
    "crl_number",
    "delta_crl_indicator",
    "distribution_point",
    "extended_key_usage",
    "extension",
    "extension_spec_from",
    "freshest_crl",
    "general_subtree",
    "inhibit_any_policy",
    "invalidity_date",
    "issuer_alt_name",
    "issuing_distribution_point",
    "key_identifier_sha1",
    "key_usage",
    "name_constraints",
    "no_rev_avail",
    "policy_constraints",
    "policy_information",
    "policy_mappings",
    "private_key_usage_period",
    "reason_code",
    "subject_alt_name",
    "subject_directory_attributes",
    "subject_info_access",
    "subject_key_identifier",
    "user_notice_qualifier",
]

_CE = (2, 5, 29)
_PE = (1, 3, 6, 1, 5, 5, 7, 1)

#: RFC 5280 A.2: ``anyPolicy ::= { id-ce-certificatePolicies 0 }``.
ANY_POLICY = (*_CE, 32, 0)
ID_QT_CPS = (1, 3, 6, 1, 5, 5, 7, 2, 1)
ID_QT_UNOTICE = (1, 3, 6, 1, 5, 5, 7, 2, 2)
#: ``id-ce-privateKeyUsagePeriod ::= { id-ce 16 }`` (RFC 5280 A.2).
PRIVATE_KEY_USAGE_PERIOD_OID = (*_CE, 16)
#: ``id-ce-subjectDirectoryAttributes ::= { id-ce 9 }`` (RFC 5280 4.2.1.8).
SUBJECT_DIRECTORY_ATTRIBUTES_OID = (*_CE, 9)
ID_AD_OCSP = (1, 3, 6, 1, 5, 5, 7, 48, 1)
ID_AD_CA_ISSUERS = (1, 3, 6, 1, 5, 5, 7, 48, 2)
ID_AD_TIME_STAMPING = (1, 3, 6, 1, 5, 5, 7, 48, 3)
ID_AD_CA_REPOSITORY = (1, 3, 6, 1, 5, 5, 7, 48, 5)

#: Bit numbers of ``KeyUsage`` (RFC 5280 4.2.1.3); ``contentCommitment`` is the later name for 1.
KEY_USAGE_BITS = {
    "digitalSignature": 0,
    "nonRepudiation": 1,
    "contentCommitment": 1,
    "keyEncipherment": 2,
    "dataEncipherment": 3,
    "keyAgreement": 4,
    "keyCertSign": 5,
    "cRLSign": 6,
    "encipherOnly": 7,
    "decipherOnly": 8,
}

# ReasonFlags (RFC 5280 4.2.1.13). Bit 0 is "unused" in the ASN.1 and is not a reason.
_REASON_FLAG_BITS = {
    "keyCompromise": 1,
    "cACompromise": 2,
    "affiliationChanged": 3,
    "superseded": 4,
    "cessationOfOperation": 5,
    "certificateHold": 6,
    "privilegeWithdrawn": 7,
    "aACompromise": 8,
}

#: CRLReason (RFC 5280 5.3.1, A.2). Value 7 is unassigned.
REASON_CODES = {
    "unspecified": 0,
    "keyCompromise": 1,
    "cACompromise": 2,
    "affiliationChanged": 3,
    "superseded": 4,
    "cessationOfOperation": 5,
    "certificateHold": 6,
    "removeFromCRL": 8,
    "privilegeWithdrawn": 9,
    "aACompromise": 10,
}

Mandate = Literal["critical", "non-critical"]


@dataclass(frozen=True, slots=True)
class ExtensionSpec:
    """One extension, ready to encode: the type, the flag, the DER of its value, and any RFC mandate."""

    oid: tuple[int, ...]
    value: bytes
    critical: bool
    mandate: Mandate | None = None

    @property
    def dotted_oid(self) -> str:
        return ".".join(str(arc) for arc in self.oid)

    def encode(self) -> bytes:
        """``SEQUENCE { extnID, critical DEFAULT FALSE, extnValue }`` with FALSE omitted (X.690 11.5)."""
        return sequence(
            object_identifier(self.oid),
            default(self.critical, False, boolean),
            octet_string(self.value),
        )

    def mandate_problem(self) -> str | None:
        """The RFC 5280 sentence this extension's flag contradicts, or ``None``."""
        if self.mandate == "critical" and not self.critical:
            return f"extension {self.dotted_oid} MUST be marked critical"
        if self.mandate == "non-critical" and self.critical:
            return f"extension {self.dotted_oid} MUST be marked non-critical"
        return None


def extension(
    oid: str | tuple[int, ...],
    value: bytes,
    *,
    critical: bool,
    mandate: Mandate | None = None,
) -> ExtensionSpec:
    """The generic builder: any extension, the caller's DER for its value, an explicit flag."""
    if not isinstance(critical, bool):
        raise TypeError("critical must be a bool; there is no default to fall back on")
    arcs = _arcs(oid)
    try:
        validate_der(value)
    except Asn1Error as exc:
        raise BuildError(
            f"extension {'.'.join(map(str, arcs))}: the value is not one canonical DER element: {exc}",
            rule="extension-value",
        ) from exc
    return ExtensionSpec(arcs, bytes(value), critical, mandate)


def extension_spec_from(parsed: Extension) -> ExtensionSpec:
    """An `ExtensionSpec` for a parsed `cert.Extension`: its OID, its flag and its value, as read.

    The value is the OCTET STRING's content, the nested DER, so ``spec.encode()`` is the
    extension's own octets whenever the original was canonical (an encoded ``critical FALSE`` is
    the one thing DER does not allow, and this drops it). A value that is not one canonical DER
    element is refused as `extension` refuses it.
    """
    return extension(parsed.oid, parsed.value, critical=parsed.critical)


def _arcs(oid: str | tuple[int, ...]) -> tuple[int, ...]:
    if isinstance(oid, tuple):
        return oid
    try:
        return parse_oid_string(oid)
    except (ValueError, Asn1Error) as exc:
        raise BuildError(f"not an object identifier: {exc}", rule="oid") from exc


def _typed(
    oid: tuple[int, ...],
    value: bytes,
    critical: bool | None,
    default_critical: bool,
    mandate: Mandate | None = None,
) -> ExtensionSpec:
    return extension(
        oid, value, critical=default_critical if critical is None else critical, mandate=mandate
    )


def key_identifier_sha1(subject_public_key: bytes) -> bytes:
    """Method (1) of RFC 5280 4.2.1.2: SHA-1 of the subjectPublicKey BIT STRING *value*, "excluding
    the tag, length, and number of unused bits". Pass the key octets, not the BIT STRING."""
    return hashlib.sha1(subject_public_key, usedforsecurity=False).digest()


def subject_key_identifier(key_id: bytes, *, critical: bool | None = None) -> ExtensionSpec:
    return _typed((*_CE, 14), octet_string(key_id), critical, False, "non-critical")


def authority_key_identifier(
    key_id: bytes | None = None,
    *,
    issuer: bytes | None = None,
    serial: int | None = None,
    critical: bool | None = None,
) -> ExtensionSpec:
    """``keyIdentifier [0]``, ``authorityCertIssuer [1]`` (GeneralNames), ``authorityCertSerialNumber [2]``.

    ``issuer`` is the encoded GeneralNames. The ASN.1 comment of RFC 5280 A.2 says issuer and serial
    "MUST both be present or both be absent", and that is enforced.
    """
    if (issuer is None) != (serial is None):
        raise BuildError(
            "authorityCertIssuer and authorityCertSerialNumber MUST both be present or both absent "
            "(RFC 5280 A.2)",
            rule="aki-issuer-serial",
        )
    if key_id is None and issuer is None:
        raise BuildError(
            "an authorityKeyIdentifier with no field identifies nothing", rule="aki-empty"
        )
    body = sequence(
        implicit(0, octet_string(key_id)) if key_id is not None else None,
        implicit(1, issuer) if issuer is not None else None,
        implicit(2, integer(serial)) if serial is not None else None,
    )
    return _typed((*_CE, 35), body, critical, False, "non-critical")


def key_usage(*usages: str | int, critical: bool | None = None) -> ExtensionSpec:
    """``KeyUsage``: names from `KEY_USAGE_BITS` or bit numbers; at least one is required (4.2.1.3
    through the reading rule "at least one bit MUST be set"); trailing zero bits are removed (X.690 11.2.2)."""
    positions: set[int] = set()
    for usage in usages:
        if isinstance(usage, str):
            if usage not in KEY_USAGE_BITS:
                raise BuildError(f"no key usage named {usage!r}", rule="key-usage")
            positions.add(KEY_USAGE_BITS[usage])
        elif isinstance(usage, int) and not isinstance(usage, bool) and 0 <= usage <= 8:
            positions.add(usage)
        else:
            raise BuildError(f"bad key usage {usage!r}", rule="key-usage")
    if not positions:
        raise BuildError("keyUsage with no bit set carries no information", rule="key-usage-empty")
    return _typed((*_CE, 15), named_bit_string(positions), critical, True)


def extended_key_usage(
    *purposes: str | tuple[int, ...], critical: bool | None = None
) -> ExtensionSpec:
    if not purposes:
        raise BuildError("ExtKeyUsageSyntax is SIZE (1..MAX)", rule="eku-empty")
    return _typed((*_CE, 37), sequence(*(object_identifier(p) for p in purposes)), critical, False)


def basic_constraints(
    ca: bool = False, path_len: int | None = None, *, critical: bool | None = None
) -> ExtensionSpec:
    """``BasicConstraints``: ``cA`` is a DEFAULT FALSE and so absent when false. ``pathLenConstraint``
    needs ``cA`` (4.2.1.9: "CAs MUST NOT include the pathLenConstraint field unless the cA boolean
    is asserted"; the key-usage half of that sentence is the certificate's to check)."""
    if path_len is not None:
        if not ca:
            raise BuildError(
                "pathLenConstraint without cA TRUE (RFC 5280 4.2.1.9)", rule="path-len"
            )
        if not isinstance(path_len, int) or isinstance(path_len, bool) or path_len < 0:
            raise BuildError("pathLenConstraint is an integer of at least zero", rule="path-len")
    body = sequence(
        default(ca, False, boolean),
        integer(path_len) if path_len is not None else None,
    )
    return _typed((*_CE, 19), body, critical, ca)


def subject_alt_name(*names: bytes, critical: bool | None = None) -> ExtensionSpec:
    return _typed((*_CE, 17), general_names(*names), critical, False)


def issuer_alt_name(*names: bytes, critical: bool | None = None) -> ExtensionSpec:
    return _typed((*_CE, 18), general_names(*names), critical, False)


def general_subtree(base: bytes) -> bytes:
    """``GeneralSubtree`` with the only form the profile allows: ``minimum`` is zero (a DEFAULT,
    omitted) and ``maximum`` is absent (RFC 5280 4.2.1.10)."""
    return sequence(base)


def name_constraints(
    permitted: Iterable[bytes] = (),
    excluded: Iterable[bytes] = (),
    *,
    critical: bool | None = None,
) -> ExtensionSpec:
    """``NameConstraints``: GeneralNames in each list, wrapped as GeneralSubtrees. "Either the
    permittedSubtrees field or the excludedSubtrees MUST be present" (4.2.1.10), and each is SIZE (1..MAX)."""
    permitted_trees = [general_subtree(base) for base in permitted]
    excluded_trees = [general_subtree(base) for base in excluded]
    if not permitted_trees and not excluded_trees:
        raise BuildError(
            "an empty NameConstraints (RFC 5280 4.2.1.10)", rule="name-constraints-empty"
        )
    body = sequence(
        implicit(0, sequence(*permitted_trees)) if permitted_trees else None,
        implicit(1, sequence(*excluded_trees)) if excluded_trees else None,
    )
    return _typed((*_CE, 30), body, critical, True, "critical")


def policy_information(
    policy: str | tuple[int, ...],
    *,
    cps_uri: str | None = None,
    qualifiers: Iterable[bytes] = (),
) -> bytes:
    """``PolicyInformation``: the policy OID and, if any are given, ``policyQualifiers``.

    ``qualifiers`` are `PolicyQualifierInfo` values from `cps_qualifier` and `user_notice_qualifier`,
    kept in the order given (the field is a SEQUENCE OF). ``cps_uri`` is shorthand for a leading
    `cps_qualifier`. With neither, the OPTIONAL field is absent: "SIZE (1..MAX)" (RFC 5280 4.2.1.4)
    leaves no room for an empty one.
    """
    built = [cps_qualifier(cps_uri)] if cps_uri is not None else []
    built.extend(qualifiers)
    return sequence(object_identifier(policy), sequence(*built) if built else None)


def cps_qualifier(uri: str) -> bytes:
    """``PolicyQualifierInfo { id-qt-cps, CPSuri }`` with ``CPSuri ::= IA5String`` (RFC 5280 4.2.1.4)."""
    return sequence(object_identifier(ID_QT_CPS), ia5_string(uri))


DisplayTextEncoding = Literal["utf8", "ia5", "visible", "bmp"]
_DISPLAY_TEXT = {
    "utf8": utf8_string,
    "ia5": ia5_string,
    "visible": visible_string,
    "bmp": bmp_string,
}


def _display_text(text: str, encoding: DisplayTextEncoding, what: str) -> bytes:
    """``DisplayText``: a CHOICE of four string types, each ``SIZE (1..200)`` (RFC 5280 4.2.1.4)."""
    if encoding not in _DISPLAY_TEXT:
        raise BuildError(
            f"{what}: DisplayText is utf8, ia5, visible or bmp, not {encoding!r}",
            rule="display-text-encoding",
        )
    if not isinstance(text, str):
        raise TypeError(f"{what} needs a str, got {type(text).__name__}")
    # SIZE counts characters; a BMPString character is one UTF-16 code unit, which for the BMP-only
    # text bmp_string accepts is one code point, so len() is the count for every alternative.
    if not 1 <= len(text) <= 200:
        raise BuildError(
            f"{what}: DisplayText is SIZE (1..200), got {len(text)} characters",
            rule="display-text-size",
        )
    return _DISPLAY_TEXT[encoding](text)


def user_notice_qualifier(
    explicit_text: str | None = None,
    *,
    organization: str | None = None,
    notice_numbers: Iterable[int] | None = None,
    encoding: DisplayTextEncoding = "utf8",
    organization_encoding: DisplayTextEncoding = "utf8",
) -> bytes:
    """``PolicyQualifierInfo { id-qt-unotice, UserNotice }`` (RFC 5280 4.2.1.4).

    ``UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL, explicitText DisplayText OPTIONAL }``
    and ``NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers SEQUENCE OF INTEGER }``.
    ``organization`` makes the noticeRef; ``notice_numbers`` without it has nowhere to go and is
    refused. RFC 5280 says conforming CAs "SHOULD NOT use the noticeRef option" - a SHOULD, so it is
    built when asked for.

    For ``explicitText`` the RFC says "Conforming CAs SHOULD use the UTF8String encoding for
    explicitText, but MAY use IA5String. Conforming CAs MUST NOT encode explicitText as VisibleString
    or BMPString", so ``encoding`` is ``"utf8"`` or ``"ia5"``. The text is not normalised: the NFC and
    no-control-character SHOULDs are the caller's, and a builder that rewrote text would sign
    something other than what it was given.
    """
    if encoding in ("visible", "bmp"):
        raise BuildError(
            "explicitText MUST NOT be VisibleString or BMPString (RFC 5280 4.2.1.4)",
            rule="explicit-text-encoding",
        )
    notice_ref = None
    if organization is not None:
        numbers = list(notice_numbers or ())
        for number in numbers:
            if not isinstance(number, int) or isinstance(number, bool):
                raise TypeError(f"noticeNumbers are INTEGERs, got {number!r}")
        notice_ref = sequence(
            _display_text(organization, organization_encoding, "organization"),
            sequence(*(integer(number) for number in numbers)),
        )
    elif notice_numbers is not None:
        raise BuildError(
            "noticeNumbers belong to a NoticeReference, which needs an organization",
            rule="notice-reference",
        )
    text = None if explicit_text is None else _display_text(explicit_text, encoding, "explicitText")
    return sequence(object_identifier(ID_QT_UNOTICE), sequence(notice_ref, text))


def certificate_policies(*policies: bytes, critical: bool | None = None) -> ExtensionSpec:
    if not policies:
        raise BuildError("CertificatePolicies is SIZE (1..MAX)", rule="policies-empty")
    return _typed((*_CE, 32), sequence(*policies), critical, False)


def policy_mappings(
    *pairs: tuple[str | tuple[int, ...], str | tuple[int, ...]], critical: bool | None = None
) -> ExtensionSpec:
    """``PolicyMappings``: (issuerDomainPolicy, subjectDomainPolicy) pairs, neither anyPolicy (4.2.1.5)."""
    if not pairs:
        raise BuildError("PolicyMappings is SIZE (1..MAX)", rule="policy-mappings-empty")
    built = []
    for issuer_policy, subject_policy in pairs:
        if _arcs(issuer_policy) == ANY_POLICY or _arcs(subject_policy) == ANY_POLICY:
            raise BuildError(
                "neither issuerDomainPolicy nor subjectDomainPolicy can be anyPolicy (RFC 5280 4.2.1.5)",
                rule="policy-mapping-any-policy",
            )
        built.append(sequence(object_identifier(issuer_policy), object_identifier(subject_policy)))
    return _typed((*_CE, 33), sequence(*built), critical, True)


def policy_constraints(
    require_explicit_policy: int | None = None,
    inhibit_policy_mapping: int | None = None,
    *,
    critical: bool | None = None,
) -> ExtensionSpec:
    """``PolicyConstraints``: at least one of the two SkipCerts fields (4.2.1.11)."""
    if require_explicit_policy is None and inhibit_policy_mapping is None:
        raise BuildError(
            "an empty PolicyConstraints (RFC 5280 4.2.1.11)", rule="policy-constraints-empty"
        )
    for value in (require_explicit_policy, inhibit_policy_mapping):
        if value is not None and (
            not isinstance(value, int) or isinstance(value, bool) or value < 0
        ):
            raise BuildError("SkipCerts is INTEGER (0..MAX)", rule="skip-certs")
    body = sequence(
        implicit(0, integer(require_explicit_policy))
        if require_explicit_policy is not None
        else None,
        implicit(1, integer(inhibit_policy_mapping))
        if inhibit_policy_mapping is not None
        else None,
    )
    return _typed((*_CE, 36), body, critical, True, "critical")


def inhibit_any_policy(skip_certs: int, *, critical: bool | None = None) -> ExtensionSpec:
    if not isinstance(skip_certs, int) or isinstance(skip_certs, bool) or skip_certs < 0:
        raise BuildError("SkipCerts is INTEGER (0..MAX)", rule="skip-certs")
    return _typed((*_CE, 54), integer(skip_certs), critical, True, "critical")


#: RFC 9608 §2 and its ASN.1 module: ``id-ce-noRevAvail ::= { id-ce 56 }``.
NO_REV_AVAIL_OID = (*_CE, 56)


def no_rev_avail(*, critical: bool | None = None) -> ExtensionSpec:
    """The noRevAvail extension (RFC 9608 §2): "syntax NULL (i.e. '0500'H is the DER encoding)",
    "criticality MUST be FALSE". It tells a relying party that no revocation information will be
    published, so it must not appear in a CA certificate or beside a CRL or OCSP pointer; those
    cross-checks are made by `certificate.tbs_certificate`, which can see the other extensions."""
    return _typed(NO_REV_AVAIL_OID, null(), critical, False, "non-critical")


def private_key_usage_period(
    *,
    not_before: datetime.datetime | None = None,
    not_after: datetime.datetime | None = None,
    critical: bool | None = None,
) -> ExtensionSpec:
    """``PrivateKeyUsagePeriod ::= SEQUENCE { notBefore [0] GeneralizedTime OPTIONAL, notAfter [1]
    GeneralizedTime OPTIONAL }``, implicitly tagged (RFC 5280 A.2, "DEFINITIONS IMPLICIT TAGS").

    RFC 5280 removed the section that described it ("Use of this ISO standard extension is neither
    deprecated nor recommended for use in the Internet PKI", 5280 section 1) and kept only the ASN.1,
    so the rules here are RFC 3280 4.2.1.4's: CAs "MUST NOT generate certificates with private key
    usage period extensions unless at least one of the two components is present and the extension
    is non-critical", and the times are GeneralizedTime "as defined in section 4.1.2.5.2" - whole
    seconds, Zulu, which `generalized_time` enforces. An empty value is refused. Non-critical is the
    default but, since RFC 5280 states no mandate, not recorded as one.
    """
    if not_before is None and not_after is None:
        raise BuildError(
            "a PrivateKeyUsagePeriod needs notBefore or notAfter (RFC 3280 4.2.1.4)",
            rule="private-key-usage-period-empty",
        )
    body = sequence(
        implicit(0, generalized_time(not_before)) if not_before is not None else None,
        implicit(1, generalized_time(not_after)) if not_after is not None else None,
    )
    return _typed(PRIVATE_KEY_USAGE_PERIOD_OID, body, critical, False)


def subject_directory_attributes(*attributes: bytes, critical: bool | None = None) -> ExtensionSpec:
    """``SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute`` (RFC 5280 4.2.1.8).

    Each argument is one encoded ``Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF
    AttributeValue }`` (build one with `csr_attribute`; the values are the caller's DER, since
    ``AttributeValue ::= ANY DEFINED BY AttributeType``). The attributes stay in the order given: a
    SEQUENCE OF is not sorted by DER, only a SET OF is (X.690 11.6, kept inside each Attribute).

    Refused: no attributes (SIZE (1..MAX)); an attribute that is not that structure; an attribute
    with an empty value SET (RFC 5280 A.1: "at least one value is required"). 4.2.1.8 says
    "Conforming CAs MUST mark this extension as non-critical", so that is the default and the
    recorded mandate.
    """
    if not attributes:
        raise BuildError(
            "SubjectDirectoryAttributes is SIZE (1..MAX) OF Attribute (RFC 5280 4.2.1.8)",
            rule="sda-empty",
        )
    for attr in attributes:
        try:
            node, end = decode(attr, der=True)
        except Asn1Error as exc:
            raise BuildError(
                f"an Attribute is not canonical DER: {exc}", rule="sda-attribute"
            ) from exc
        kids = node.children
        if (
            end != len(attr)
            or node.tag != Tag(16, True, TagClass.universal)
            or kids is None
            or len(kids) != 2
            or kids[0].tag != Tag(6, False, TagClass.universal)
            or kids[1].tag != Tag(17, True, TagClass.universal)
        ):
            raise BuildError(
                "an Attribute is SEQUENCE { type OBJECT IDENTIFIER, values SET OF } (RFC 5280 A.1)",
                rule="sda-attribute",
            )
        if not kids[1].children:
            raise BuildError(
                "an Attribute needs at least one value (RFC 5280 A.1)", rule="sda-attribute-empty"
            )
    return _typed(
        SUBJECT_DIRECTORY_ATTRIBUTES_OID, sequence(*attributes), critical, False, "non-critical"
    )


def _reason_flags(reasons: Iterable[str | int]) -> bytes:
    positions: set[int] = set()
    for reason in reasons:
        if isinstance(reason, str):
            if reason not in _REASON_FLAG_BITS:
                raise BuildError(f"no reason flag named {reason!r}", rule="reason-flags")
            positions.add(_REASON_FLAG_BITS[reason])
        elif isinstance(reason, int) and not isinstance(reason, bool) and 0 <= reason <= 8:
            positions.add(reason)
        else:
            raise BuildError(f"bad reason flag {reason!r}", rule="reason-flags")
    return named_bit_string(positions)


def distribution_point(
    *,
    full_name: bytes | None = None,
    relative_name: bytes | None = None,
    reasons: Iterable[str | int] | None = None,
    crl_issuer: bytes | None = None,
) -> bytes:
    """``DistributionPoint``. ``full_name`` and ``crl_issuer`` are encoded GeneralNames,
    ``relative_name`` an encoded RDN. "A DistributionPoint MUST NOT consist of only the reasons field;
    either distributionPoint or cRLIssuer MUST be present" (4.2.1.13).

    ``distributionPoint`` is ``[0]`` *explicit* around the DistributionPointName CHOICE, whose
    ``fullName [0]`` is an implicitly tagged GeneralNames; ``reasons`` and ``cRLIssuer`` are implicit.
    """
    if full_name is not None and relative_name is not None:
        raise BuildError(
            "a DistributionPointName is fullName or nameRelativeToCRLIssuer, not both",
            rule="dp-name",
        )
    if full_name is None and relative_name is None and crl_issuer is None:
        raise BuildError(
            "a DistributionPoint with neither distributionPoint nor cRLIssuer (RFC 5280 4.2.1.13)",
            rule="dp-empty",
        )
    point = None
    if full_name is not None:
        point = explicit(0, implicit(0, full_name))
    elif relative_name is not None:
        point = explicit(0, implicit(1, relative_name))
    return sequence(
        point,
        implicit(1, _reason_flags(reasons)) if reasons is not None else None,
        implicit(2, crl_issuer) if crl_issuer is not None else None,
    )


def crl_distribution_points(*points: bytes, critical: bool | None = None) -> ExtensionSpec:
    if not points:
        raise BuildError("CRLDistributionPoints is SIZE (1..MAX)", rule="crldp-empty")
    return _typed((*_CE, 31), sequence(*points), critical, False)


def freshest_crl(*points: bytes, critical: bool | None = None) -> ExtensionSpec:
    if not points:
        raise BuildError("FreshestCRL is SIZE (1..MAX)", rule="crldp-empty")
    return _typed((*_CE, 46), sequence(*points), critical, False, "non-critical")


def access_description(method: str | tuple[int, ...], location: bytes) -> bytes:
    """``AccessDescription ::= SEQUENCE { accessMethod OID, accessLocation GeneralName }``."""
    return sequence(object_identifier(method), location)


def authority_info_access(*descriptions: bytes, critical: bool | None = None) -> ExtensionSpec:
    if not descriptions:
        raise BuildError("AuthorityInfoAccessSyntax is SIZE (1..MAX)", rule="aia-empty")
    return _typed((*_PE, 1), sequence(*descriptions), critical, False, "non-critical")


def subject_info_access(*descriptions: bytes, critical: bool | None = None) -> ExtensionSpec:
    if not descriptions:
        raise BuildError("SubjectInfoAccessSyntax is SIZE (1..MAX)", rule="sia-empty")
    return _typed((*_PE, 11), sequence(*descriptions), critical, False, "non-critical")


# -- CRL and CRL entry extensions ---------------------------------------------------------------


def _crl_number_value(number: int, what: str) -> bytes:
    if not isinstance(number, int) or isinstance(number, bool) or number < 0:
        raise BuildError(f"{what} is INTEGER (0..MAX)", rule="crl-number")
    encoded = integer(number)
    if len(encoded) - 2 > 20:
        raise BuildError(
            f"{what} is longer than 20 octets; conforming CRL issuers MUST NOT (RFC 5280 B)",
            rule="crl-number-length",
        )
    return encoded


def crl_number(number: int, *, critical: bool | None = None) -> ExtensionSpec:
    return _typed(
        (*_CE, 20), _crl_number_value(number, "cRLNumber"), critical, False, "non-critical"
    )


def delta_crl_indicator(base_crl_number: int, *, critical: bool | None = None) -> ExtensionSpec:
    return _typed(
        (*_CE, 27), _crl_number_value(base_crl_number, "BaseCRLNumber"), critical, True, "critical"
    )


def issuing_distribution_point(
    *,
    full_name: bytes | None = None,
    relative_name: bytes | None = None,
    only_contains_user_certs: bool = False,
    only_contains_ca_certs: bool = False,
    only_some_reasons: Iterable[str | int] | None = None,
    indirect_crl: bool = False,
    only_contains_attribute_certs: bool = False,
    critical: bool | None = None,
    profile: Profile = "rfc5280",
) -> ExtensionSpec:
    """``IssuingDistributionPoint``. Each BOOLEAN is ``DEFAULT FALSE`` and implicitly tagged, so FALSE
    is omitted and TRUE is ``8n 01 FF``. "At most one of onlyContainsUserCerts, onlyContainsCACerts,
    and onlyContainsAttributeCerts may be set to TRUE" (the ASN.1 comment in RFC 5280 A.2).

    Under ``profile="rfc5280"`` (5.2.5) "Conforming CRLs issuers MUST NOT issue CRLs where the DER
    encoding of the issuing distribution point extension is an empty sequence", so with every flag
    FALSE either ``full_name``/``relative_name`` or ``only_some_reasons`` is required, and
    "Conforming CRLs issuers MUST set the onlyContainsAttributeCerts boolean to FALSE".
    """
    check_profile(profile)
    if sum((only_contains_user_certs, only_contains_ca_certs, only_contains_attribute_certs)) > 1:
        raise BuildError(
            "at most one onlyContains* flag may be TRUE (RFC 5280 A.2)", rule="idp-only-contains"
        )
    if profile == "rfc5280":
        if only_contains_attribute_certs:
            raise BuildError(
                "conforming CRL issuers MUST set onlyContainsAttributeCerts to FALSE (RFC 5280 5.2.5)",
                rule="idp-attribute-certs",
            )
        if not (
            full_name is not None
            or relative_name is not None
            or only_some_reasons is not None
            or only_contains_user_certs
            or only_contains_ca_certs
            or indirect_crl
        ):
            raise BuildError(
                "an empty IssuingDistributionPoint MUST NOT be issued (RFC 5280 5.2.5)",
                rule="idp-empty",
            )
    if full_name is not None and relative_name is not None:
        raise BuildError(
            "a DistributionPointName is fullName or nameRelativeToCRLIssuer, not both",
            rule="dp-name",
        )
    point = None
    if full_name is not None:
        point = explicit(0, implicit(0, full_name))
    elif relative_name is not None:
        point = explicit(0, implicit(1, relative_name))

    def flag(number: int, value: bool) -> bytes | None:
        return default(value, False, lambda v: implicit(number, boolean(v)))

    body = sequence(
        point,
        flag(1, only_contains_user_certs),
        flag(2, only_contains_ca_certs),
        implicit(3, _reason_flags(only_some_reasons)) if only_some_reasons is not None else None,
        flag(4, indirect_crl),
        flag(5, only_contains_attribute_certs),
    )
    return _typed((*_CE, 28), body, critical, True)


def reason_code(code: str | int, *, critical: bool | None = None) -> ExtensionSpec:
    """``CRLReason`` ENUMERATED for a CRL entry. The unassigned value 7 and anything above 10 are refused."""
    if isinstance(code, str):
        if code not in REASON_CODES:
            raise BuildError(f"no reason code named {code!r}", rule="reason-code")
        value = REASON_CODES[code]
    elif isinstance(code, int) and not isinstance(code, bool) and code in REASON_CODES.values():
        value = code
    else:
        raise BuildError(
            f"{code!r} is not an assigned CRLReason (RFC 5280 5.3.1)", rule="reason-code"
        )
    return _typed((*_CE, 21), enumerated(value), critical, False, "non-critical")


def invalidity_date(when: datetime.datetime, *, critical: bool | None = None) -> ExtensionSpec:
    """``InvalidityDate ::= GeneralizedTime`` (always GeneralizedTime, whatever the year)."""
    return _typed((*_CE, 24), generalized_time(when), critical, False, "non-critical")


def certificate_issuer(*names: bytes, critical: bool | None = None) -> ExtensionSpec:
    return _typed((*_CE, 29), general_names(*names), critical, True, "critical")
