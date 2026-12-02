"""Builders for the two Certificate Transparency certificate extensions (row ``dk.build-ct``).

Read from RFC 6962 (Experimental):

* Section 3.1: a Precertificate is the certificate to be issued with "a special critical poison
  extension (OID 1.3.6.1.4.1.11129.2.4.3, whose extnValue OCTET STRING contains ASN.1 NULL data
  (0x05 0x00))". The RFC says "critical", so `ct_poison` records the mandate; a non-critical poison
  would let a standard X.509v3 client validate a precertificate, which is what the extension is for.
* Section 3.3 paragraph 4 (the embedded list): the SignedCertificateTimestampList structure is
  encoded "as an ASN.1 OCTET STRING" and inserted "as an X.509v3 certificate extension (OID
  1.3.6.1.4.1.11129.2.4.2)". Its contents are ``opaque SerializedSCT<1..2^16-1>; struct {
  SerializedSCT sct_list <1..2^16-1>; }``: each SCT behind a two-octet length, the whole list behind
  another, and "At least one SCT MUST be included". The RFC states no criticality for this
  extension, so no mandate is recorded and the default is non-critical, as every certificate
  extension that is not meant to change path validation is.

The SCT bytes are taken as already serialized and are never read: their structure (RFC 6962 section
3.2) belongs to ctspy. RFC 9162 section 7.1 (TransparencyInformationSyntax, OID 1.3.101.75) is a
different extension carrying a TransItemList, not this list; there is no reader for it here, so
there is no builder.
"""

from __future__ import annotations

from ..errors import BuildError
from .extensions import ExtensionSpec, _typed
from .primitives import null, octet_string

__all__ = ["CT_POISON_OID", "CT_SCT_LIST_OID", "ct_poison", "sct_list"]

#: RFC 6962 section 3.1.
CT_POISON_OID = (1, 3, 6, 1, 4, 1, 11129, 2, 4, 3)
#: RFC 6962 section 3.3 paragraph 4.
CT_SCT_LIST_OID = (1, 3, 6, 1, 4, 1, 11129, 2, 4, 2)

_MAX_VECTOR = 2**16 - 1  # the upper bound of both <1..2^16-1> vectors, and so of a two-octet prefix


def ct_poison(*, critical: bool | None = None) -> ExtensionSpec:
    """The precertificate poison: critical, with an extnValue of ASN.1 NULL (``05 00``)."""
    return _typed(CT_POISON_OID, null(), critical, True, "critical")


def sct_list(*serialized_scts: bytes, critical: bool | None = None) -> ExtensionSpec:
    """The embedded SCT list extension from already-serialized SCTs, in the order given.

    Each argument is one ``SerializedSCT``. Refusals, each a rule of RFC 6962 section 3.3: no SCT
    at all (``sct-list-empty``), an empty one (``sct-empty``), one over 65535 octets
    (``sct-length``), and a list whose prefixed SCTs total over 65535 octets
    (``sct-list-length``).
    """
    if not serialized_scts:
        raise BuildError(
            "an SCT list holds at least one SCT (RFC 6962 3.3: SerializedSCT sct_list <1..2^16-1>)",
            rule="sct-list-empty",
        )
    body = bytearray()
    for index, sct in enumerate(serialized_scts):
        if not isinstance(sct, (bytes, bytearray, memoryview)):
            raise TypeError(f"SCT {index} must be bytes, not {type(sct).__name__}")
        sct = bytes(sct)
        if not sct:
            raise BuildError(
                f"SCT {index} is empty; SerializedSCT is <1..2^16-1>", rule="sct-empty"
            )
        if len(sct) > _MAX_VECTOR:
            raise BuildError(
                f"SCT {index} is {len(sct)} octets; SerializedSCT is at most {_MAX_VECTOR}",
                rule="sct-length",
            )
        body += len(sct).to_bytes(2, "big") + sct
    if len(body) > _MAX_VECTOR:
        raise BuildError(
            f"the SCT list is {len(body)} octets; sct_list is at most {_MAX_VECTOR}",
            rule="sct-list-length",
        )
    tls_list = len(body).to_bytes(2, "big") + bytes(body)
    return _typed(CT_SCT_LIST_OID, octet_string(tls_list), critical, False)
