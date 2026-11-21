"""PKCS #10 certification requests, read: RFC 2986 §4, with the signed region kept as stored.

``CertificationRequest ::= SEQUENCE { certificationRequestInfo, signatureAlgorithm, signature BIT
STRING }`` is the same outer shape as a certificate or a CRL, so the signed region and the signature
come from `x509.signed_document_parts` and `certification_request_info` is the stored TLV: "The value
of the certificationRequestInfo component is DER encoded, yielding an octet string" that is signed
(§4.2), which is what a verifier hashes and why it is not rebuilt from the parsed fields.

What is checked, each from the ASN.1 of §4.1 in a module that is ``IMPLICIT TAGS``:

* ``version INTEGER { v1(0) } (v1,...)`` is **not a DEFAULT**, so it must be present, and a request
  whose version is anything but 0 is refused: the extension marker names no later version, and
  guessing at one is how a parser comes to accept a document it cannot read. (rule ``csr-version``)
* ``attributes [0] Attributes`` is **not OPTIONAL**: a request without the ``[0]`` slot is malformed
  (rule ``csr-attributes-missing``), and one with no attributes is ``a0 00``.
* each ``Attribute`` is ``SEQUENCE { type OID, values SET SIZE(1..MAX) }``; an empty set is refused
  (rule ``csr-attribute-values``).

Attribute values are returned as the stored TLVs, uninterpreted, except by the two readers this layer
has. `requested_extensions` reads ``extensionRequest`` (RFC 2985 §5.4.2, 1.2.840.113549.1.9.14) and
`challenge_password` reads ``challengePassword`` (RFC 2985 §5.4.1, 1.2.840.113549.1.9.7). Whether the
request's *signature verifies*, and whether those attributes may be honoured, are the issuer's
decisions and not made here.
"""

from __future__ import annotations

from dataclasses import dataclass

from .cert import Extension, parse_extensions
from .errors import CertificateError
from .name import Name, parse_name
from .name import _attribute as _directory_string
from .node import Defect, Node, decode
from .oid import decode_oid
from .tag import Tag, TagClass
from .x509 import signed_document_parts

__all__ = [
    "ID_PKCS9_CHALLENGE_PASSWORD",
    "ID_PKCS9_EXTENSION_REQUEST",
    "ID_PKCS9_UNSTRUCTURED_ADDRESS",
    "ID_PKCS9_UNSTRUCTURED_NAME",
    "CertificationRequest",
    "RequestAttribute",
    "challenge_password",
    "parse_csr",
    "requested_extensions",
    "unstructured_address",
    "unstructured_name",
]

#: RFC 2985 Appendix A: ``pkcs-9-at-challengePassword OBJECT IDENTIFIER ::= {pkcs-9 7}``.
ID_PKCS9_CHALLENGE_PASSWORD = (1, 2, 840, 113549, 1, 9, 7)

#: RFC 2985: ``pkcs-9-at-extensionRequest ::= {pkcs-9 14}``.
ID_PKCS9_EXTENSION_REQUEST = (1, 2, 840, 113549, 1, 9, 14)

#: RFC 2985: ``pkcs-9-at-unstructuredName ::= {pkcs-9 2}``.
ID_PKCS9_UNSTRUCTURED_NAME = (1, 2, 840, 113549, 1, 9, 2)

#: RFC 2985: ``pkcs-9-at-unstructuredAddress ::= {pkcs-9 8}``.
ID_PKCS9_UNSTRUCTURED_ADDRESS = (1, 2, 840, 113549, 1, 9, 8)

# RFC 2985 Appendix A: ``pkcs-9-ub-challengePassword``, ``-unstructuredName`` and
# ``-unstructuredAddress`` are each ``pkcs-9-ub-pkcs9String ::= 255``.
_CHALLENGE_PASSWORD_UB = 255
_UNSTRUCTURED_UB = 255

# X.520 §6 ``DirectoryString``: TeletexString, PrintableString, BMPString, UniversalString, UTF8String.
# Tag numbers are X.680 Table 8, the same map `name.py` decodes.
_DIRECTORY_STRING_TAGS = frozenset({12, 19, 20, 28, 30})

# RFC 2985 5.2.2: ``PKCS9String`` is a CHOICE of IA5String (tag 22) and DirectoryString.
_PKCS9_STRING_TAGS = _DIRECTORY_STRING_TAGS | {22}

_SEQUENCE = Tag(16, True, TagClass.universal)
_SET = Tag(17, True, TagClass.universal)
_INTEGER = Tag(2, False, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)
_ATTRIBUTES_SLOT = Tag(0, True, TagClass.context)


@dataclass(frozen=True, slots=True)
class RequestAttribute:
    """One ``Attribute``: its type and each value as the stored TLV."""

    oid: tuple[int, ...]
    values: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class CertificationRequest:
    """A parsed request. ``certification_request_info`` is the signed octets, as stored."""

    raw: bytes
    certification_request_info: bytes
    version: int
    subject: Name
    subject_public_key_info: bytes
    attributes: tuple[RequestAttribute, ...]
    signature_algorithm: tuple[int, ...]
    signature_algorithm_raw: bytes
    signature_value: bytes
    defects: tuple[Defect, ...] = ()


def parse_csr(
    buffer: bytes, *, der: bool = True, lenient_values: bool = False
) -> CertificationRequest:
    """Read a DER certification request, locating each field by the grammar of RFC 2986 §4.1.

    Raises:
        CertificateError: the shape is not §4's: wrong field count, version not 0, no ``[0]`` slot,
            an attribute without a value. ``rule`` names the finding where there is a stable name.
        DerViolation, TruncatedError, DecodeError: from the codec.
    """
    document = signed_document_parts(
        buffer, der=der, label="certification request", lenient_values=lenient_values
    )
    info = document.tbs
    if len(info.children) != 4:
        raise CertificateError(
            f"a CertificationRequestInfo has four fields (version, subject, subjectPKInfo, "
            f"attributes), found {len(info.children)}",
            rule="csr-shape",
        )
    version_node, subject_node, spki_node, attributes_node = info.children
    if version_node.tag != _INTEGER or version_node.payload is None:
        raise CertificateError(
            f"version is an INTEGER, found tag {version_node.tag!r}", rule="csr-version"
        )
    version = int.from_bytes(version_node.payload, "big", signed=True)
    if version != 0:
        raise CertificateError(
            f"version {version} is not v1(0), the only version RFC 2986 4.1 defines",
            rule="csr-version",
        )
    if subject_node.tag != _SEQUENCE:
        raise CertificateError(f"subject is a Name, found tag {subject_node.tag!r}")
    if spki_node.tag != _SEQUENCE:
        raise CertificateError(f"subjectPKInfo is a SEQUENCE, found tag {spki_node.tag!r}")
    if attributes_node.tag != _ATTRIBUTES_SLOT:
        raise CertificateError(
            "attributes [0] is not OPTIONAL in RFC 2986 4.1 and is missing "
            f"(found tag {attributes_node.tag!r})",
            rule="csr-attributes-missing",
        )

    algorithm, _ = decode(document.signature_algorithm, der=der)
    if not algorithm.children or algorithm.children[0].tag != _OID:
        raise CertificateError("signatureAlgorithm is a SEQUENCE starting with an OID")
    algorithm_oid = algorithm.children[0].payload
    if algorithm_oid is None:
        raise CertificateError("signatureAlgorithm starts with a primitive OID")

    return CertificationRequest(
        raw=document.raw,
        certification_request_info=document.to_be_signed,
        version=version,
        subject=parse_name(subject_node),
        subject_public_key_info=spki_node.raw,
        attributes=tuple(_attribute(node) for node in attributes_node.children),
        signature_algorithm=decode_oid(algorithm_oid),
        signature_algorithm_raw=document.signature_algorithm,
        signature_value=document.signature_value,
        defects=document.defects,
    )


def _attribute(node: Node) -> RequestAttribute:
    if node.tag != _SEQUENCE or len(node.children) != 2:
        raise CertificateError(
            "an Attribute is SEQUENCE { type, values }", rule="csr-attribute-shape"
        )
    oid_node, values_node = node.children
    if oid_node.tag != _OID or oid_node.payload is None:
        raise CertificateError(
            f"an attribute type is an OID, found tag {oid_node.tag!r}", rule="csr-attribute-shape"
        )
    if values_node.tag != _SET:
        raise CertificateError(
            f"an attribute's values are a SET, found tag {values_node.tag!r}",
            rule="csr-attribute-shape",
        )
    if not values_node.children:
        raise CertificateError(
            "an attribute's values are SET SIZE(1..MAX) and this one is empty",
            rule="csr-attribute-values",
        )
    return RequestAttribute(
        oid=decode_oid(oid_node.payload),
        values=tuple(child.raw for child in values_node.children),
    )


def requested_extensions(request: CertificationRequest) -> tuple[Extension, ...]:
    """The extensions asked for by an ``extensionRequest`` attribute, or ``()`` when there is none.

    RFC 2985 §5.4.2 makes it single-valued, so a second value, or a second attribute of the type,
    is refused rather than merged: two lists of requested extensions have no defined union.
    """
    found = [a for a in request.attributes if a.oid == ID_PKCS9_EXTENSION_REQUEST]
    if not found:
        return ()
    if len(found) > 1 or len(found[0].values) != 1:
        raise CertificateError(
            "extensionRequest is SINGLE VALUE (RFC 2985 5.4.2)", rule="csr-extension-request"
        )
    node, _ = decode(found[0].values[0], der=True)
    return parse_extensions(node)


def challenge_password(request: CertificationRequest) -> str | None:
    """The ``challengePassword`` string, or ``None`` when the request does not carry one.

    RFC 2985 §5.4.1 defines one value, ``DirectoryString {pkcs-9-ub-challengePassword}`` (255
    characters, Appendix A), and says a challenge-password attribute must have a single attribute
    value. A second attribute, a second value, an empty value set, and a value that is not one of
    the DirectoryString alternatives are refused.
    """
    found = [
        attribute
        for attribute in request.attributes
        if attribute.oid == ID_PKCS9_CHALLENGE_PASSWORD
    ]
    if not found:
        return None
    if len(found) > 1:
        raise CertificateError(
            "challengePassword appears twice and is SINGLE VALUE (RFC 2985 5.4.1)",
            rule="csr-challenge-password",
        )
    values = found[0].values
    if not values:
        raise CertificateError(
            "challengePassword values are a SET and this one is empty",
            rule="csr-challenge-password",
        )
    if len(values) != 1:
        raise CertificateError(
            "challengePassword is SINGLE VALUE (RFC 2985 5.4.1)",
            rule="csr-challenge-password",
        )
    return _string_value(
        values[0],
        "challengePassword",
        "csr-challenge-password",
        _DIRECTORY_STRING_TAGS,
        _CHALLENGE_PASSWORD_UB,
        "DirectoryString {pkcs-9-ub-challengePassword}",
    )


def unstructured_name(request: CertificationRequest) -> tuple[str, ...]:
    """The ``unstructuredName`` strings, or ``()`` when the request does not carry the attribute.

    RFC 2985 §5.2.2 gives the syntax ``PKCS9String {pkcs-9-ub-unstructuredName}``, a CHOICE of
    IA5String and DirectoryString, of 1 to 255 characters (Appendix A), and says the attribute
    "can have multiple attribute values": it is not SINGLE VALUE, so every value is returned, in
    the order stored. A second Attribute of the type, an empty value set, a value outside the six
    string alternatives, trailing octets and a value outside the bound are refused.
    """
    return _string_values(
        request,
        ID_PKCS9_UNSTRUCTURED_NAME,
        "unstructuredName",
        "csr-unstructured-name",
        _PKCS9_STRING_TAGS,
        "PKCS9String {pkcs-9-ub-unstructuredName}",
    )


def unstructured_address(request: CertificationRequest) -> tuple[str, ...]:
    """The ``unstructuredAddress`` strings, or ``()`` when the request does not carry the attribute.

    RFC 2985 §5.2.3 gives the syntax ``DirectoryString {pkcs-9-ub-unstructuredAddress}`` (1 to 255
    characters, Appendix A) and says the attribute "can have multiple attribute values", so every
    value is returned. The refusals are those of `unstructured_name`, except that IA5String is not
    an alternative here.
    """
    return _string_values(
        request,
        ID_PKCS9_UNSTRUCTURED_ADDRESS,
        "unstructuredAddress",
        "csr-unstructured-address",
        _DIRECTORY_STRING_TAGS,
        "DirectoryString {pkcs-9-ub-unstructuredAddress}",
    )


def _string_values(
    request: CertificationRequest,
    oid: tuple[int, ...],
    label: str,
    rule: str,
    tags: frozenset[int],
    syntax: str,
) -> tuple[str, ...]:
    found = [attribute for attribute in request.attributes if attribute.oid == oid]
    if not found:
        return ()
    if len(found) > 1:
        # The RFC lets one attribute carry many values; it defines no merge of two entries.
        raise CertificateError(f"{label} appears twice; its values belong in one SET", rule=rule)
    if not found[0].values:
        raise CertificateError(f"{label} values are a SET and this one is empty", rule=rule)
    return tuple(
        _string_value(value, label, rule, tags, _UNSTRUCTURED_UB, syntax)
        for value in found[0].values
    )


def _string_value(
    value: bytes, label: str, rule: str, tags: frozenset[int], bound: int, syntax: str
) -> str:
    node, end = decode(value, der=True)
    if (
        end != len(value)
        or node.tag.tag_class is not TagClass.universal
        or node.tag.number not in tags
    ):
        raise CertificateError(f"{label} is a {syntax}, found tag {node.tag!r}", rule=rule)
    try:
        _kind, text = _directory_string(node)
    except CertificateError as exc:
        raise CertificateError(f"{label} is a {syntax}: {exc}", rule=rule) from exc
    if not 1 <= len(text) <= bound:
        raise CertificateError(
            f"{label} is {syntax} (SIZE (1..{bound})), found {len(text)} character(s)", rule=rule
        )
    return text
