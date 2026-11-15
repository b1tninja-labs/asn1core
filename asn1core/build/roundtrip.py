"""Rebuild a TBSCertificate from a parsed `Certificate`, with any field replaced.

RFC 5280 A.1 defines ``Version ::= INTEGER { v1(0), v2(1), v3(2) }`` and 4.1.2.1 calls the
certificates v1, v2 and v3. `Certificate.version` is the wire INTEGER; `tbs_certificate(version=)`
takes the certificate version. `tbs_certificate_from` is the one place that applies the offset
(through `Certificate.x509_version`), so a caller editing a field and re-signing adds no ``+ 1``.
"""

from __future__ import annotations

import datetime

from ..cert import Certificate
from ..errors import BuildError
from ..node import decode
from ..tag import TagClass
from .certificate import tbs_certificate
from .extensions import ExtensionSpec, extension_spec_from
from .names import name_from_parsed

__all__ = ["tbs_certificate_from"]

_UNIQUE_ID_NUMBERS = (1, 2)


def _unique_ids(cert: Certificate) -> dict[int, tuple[bytes, int]]:
    """The ``[1]`` / ``[2]`` BIT STRING contents of the original TBS, keyed by tag number."""
    node, _ = decode(cert.tbs_certificate)
    found: dict[int, tuple[bytes, int]] = {}
    for child in node.children:
        if (
            child.tag.tag_class == TagClass.context
            and child.tag.number in _UNIQUE_ID_NUMBERS
            and not child.tag.constructed
        ):
            payload = child.payload
            if not payload:
                raise BuildError(
                    "a unique identifier carries no BIT STRING content", rule="unique-id"
                )
            found[child.tag.number] = (payload[1:], payload[0])
    return found


def tbs_certificate_from(cert: Certificate, **overrides: object) -> bytes:
    """The DER of ``cert``'s TBSCertificate rebuilt field by field; keyword overrides replace fields.

    Keywords are those of `tbs_certificate` (``serial``, ``version``, ``signature_algorithm``,
    ``issuer``, ``subject``, ``not_before``, ``not_after``, ``subject_public_key_info``,
    ``extensions``, ``issuer_unique_id``, ``subject_unique_id``, ``profile``). ``version`` is the
    certificate version 1, 2 or 3, never the wire integer. For a canonical original the result is
    byte-for-byte ``cert.tbs_certificate``.

    The default profile is ``"der"``: the point of a rebuild is to reproduce what a certificate
    already says, and the ``"rfc5280"`` profile refuses documents that exist (version 1 and 2
    certificates, unique identifiers, zero or oversized serials, extension combinations 4.2 forbids).
    Pass ``profile="rfc5280"`` to hold the rebuilt certificate to the profile.
    """
    not_before: datetime.datetime | bytes
    not_after: datetime.datetime | bytes
    validity, _ = decode(cert.validity.raw, der=True)
    not_before, not_after = (child.raw for child in validity.children)
    unique = _unique_ids(cert)
    extensions: list[ExtensionSpec] = [extension_spec_from(ext) for ext in cert.extensions]
    fields: dict[str, object] = {
        "serial": cert.serial,
        "version": cert.x509_version,
        "signature_algorithm": cert.signature_algorithm_raw,
        "issuer": name_from_parsed(cert.issuer),
        "not_before": not_before,
        "not_after": not_after,
        "subject": name_from_parsed(cert.subject),
        "subject_public_key_info": cert.subject_public_key_info,
        "extensions": extensions,
        "issuer_unique_id": unique.get(1),
        "subject_unique_id": unique.get(2),
        "profile": "der",
    }
    unknown = set(overrides) - set(fields)
    if unknown:
        raise TypeError(f"unknown TBSCertificate field(s): {', '.join(sorted(unknown))}")
    fields.update(overrides)
    return tbs_certificate(**fields)  # type: ignore[arg-type]
