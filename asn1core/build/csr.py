"""PKCS #10 certification requests: `CertificationRequestInfo` and `CertificationRequest` (RFC 2986 §4).

``CertificationRequestInfo ::= SEQUENCE { version INTEGER { v1(0) } (v1,...), subject Name,
subjectPKInfo SubjectPublicKeyInfo, attributes [0] Attributes }`` (§4.1), in a module that is
``IMPLICIT TAGS``. Three consequences, each the opposite of what a certificate teaches:

* **version is not a DEFAULT.** It is written as ``02 01 00`` every time. A builder that copied the
  certificate habit of omitting the default version would produce a request no other implementation
  reads.
* **attributes is not OPTIONAL.** The ASN.1 has no ``OPTIONAL`` after ``[0] Attributes``, so a request
  with no attributes still carries ``a0 00``: an implicit ``[0]`` over an empty ``SET OF``.
* **each attribute's values are ``SET SIZE(1..MAX)``**, so an attribute with no value is refused,
  and the values and the attributes themselves are SET OF and therefore DER-sorted.

The ``extensionRequest`` attribute (RFC 2985 §5.4.2, ``pkcs-9-at-extensionRequest`` = ``pkcs-9 14``
= 1.2.840.113549.1.9.14) carries an ``Extensions`` value, which is how a request asks for a subjectAltName
and the rest. It uses the same `ExtensionSpec` as a certificate, so the critical flag is decided in
the same one place.

The signature is over the DER of the ``certificationRequestInfo`` (§4.2, "The value of the
certificationRequestInfo component is DER encoded, yielding an octet string"), and as everywhere
here the caller makes it: `certification_request_info` returns the octets to sign.

PEM: RFC 7468 §7 says generators "MUST generate ``CERTIFICATE REQUEST`` labels" (``NEW CERTIFICATE
REQUEST`` is a legacy spelling parsers MAY accept); ``asn1core.pem.encode(der, "CERTIFICATE REQUEST")``
does the armour.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..errors import Asn1Error, BuildError
from ..node import decode
from ._checks import SEQUENCE, check_algorithm, check_der_element
from .extensions import ExtensionSpec
from .primitives import bit_string, implicit, integer, object_identifier, sequence, set_of

__all__ = [
    "ID_PKCS9_EXTENSION_REQUEST",
    "certification_request",
    "certification_request_info",
    "csr_attribute",
    "extension_request",
]

#: RFC 2985 §5.4.2 / A: ``pkcs-9-at-extensionRequest ::= {pkcs-9 14}``, ``pkcs-9`` = 1.2.840.113549.1.9.
ID_PKCS9_EXTENSION_REQUEST = (1, 2, 840, 113549, 1, 9, 14)


def csr_attribute(attribute_type: str | tuple[int, ...], *values: bytes) -> bytes:
    """``Attribute ::= SEQUENCE { type OID, values SET SIZE(1..MAX) OF value }``."""
    if not values:
        raise BuildError(
            "an Attribute carries at least one value (SET SIZE(1..MAX))", rule="attribute-empty"
        )
    return sequence(object_identifier(attribute_type), set_of(*values))


def extension_request(extensions: Sequence[ExtensionSpec]) -> bytes:
    """The ``extensionRequest`` attribute: one value, an ``Extensions`` SEQUENCE of at least one."""
    if not extensions:
        raise BuildError(
            "ExtensionRequest ::= Extensions is SIZE (1..MAX)", rule="extension-request-empty"
        )
    seen: set[tuple[int, ...]] = set()
    for spec in extensions:
        if not isinstance(spec, ExtensionSpec):
            raise TypeError("extensions are ExtensionSpec values; build one with extension()")
        if spec.oid in seen:
            raise BuildError(
                f"extension {spec.dotted_oid} requested twice", rule="extension-duplicate"
            )
        seen.add(spec.oid)
    return csr_attribute(
        ID_PKCS9_EXTENSION_REQUEST, sequence(*(spec.encode() for spec in extensions))
    )


def certification_request_info(
    *,
    subject: bytes,
    subject_public_key_info: bytes,
    attributes: Sequence[bytes] = (),
) -> bytes:
    """The DER of a `CertificationRequestInfo`: what the requester signs.

    ``attributes`` are encoded `Attribute` values (see `csr_attribute`, `extension_request`); none
    is allowed and still writes ``a0 00``.
    """
    check_der_element(subject, "subject", SEQUENCE)
    check_der_element(subject_public_key_info, "subjectPKInfo", SEQUENCE)
    for attribute in attributes:
        check_der_element(attribute, "attribute", SEQUENCE)
    return sequence(
        integer(0),
        subject,
        subject_public_key_info,
        implicit(0, set_of(*attributes)),
    )


def certification_request(info: bytes, signature_algorithm: bytes, signature: bytes) -> bytes:
    """``CertificationRequest ::= SEQUENCE { certificationRequestInfo, signatureAlgorithm, signature BIT STRING }``."""
    check_algorithm(signature_algorithm, "signatureAlgorithm")
    try:
        node, end = decode(info, der=True)
    except Asn1Error as exc:
        raise BuildError(
            f"certificationRequestInfo is not canonical DER: {exc}", rule="not-der"
        ) from exc
    if end != len(info) or node.tag != SEQUENCE or len(node.children) != 4:
        raise BuildError("certificationRequestInfo has four fields", rule="info-shape")
    return sequence(info, signature_algorithm, bit_string(signature, 0))
