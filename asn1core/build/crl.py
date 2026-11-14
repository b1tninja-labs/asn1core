"""CRLs: `TBSCertList`, its entries, and the `CertificateList` wrapper (RFC 5280 §5.1).

The same division as `certificate.py`: the caller signs the bytes `tbs_cert_list` returns and
`certificate_list` joins the signature on. What differs is the shape of the optional parts, each
read from the ASN.1 of §5.1:

* **version** is ``Version OPTIONAL`` ("if present, MUST be v2"), not a DEFAULT, so it is *present*
  as ``02 01 01`` whenever the CRL has any extension (§5.1.2.1: "When extensions are used ... this
  field MUST be present and MUST specify version 2") and *absent* only for a v1 CRL with no
  extensions at all. That is the opposite of a certificate's v1, where the field is a DEFAULT and
  omitted.
* **nextUpdate** is optional in the ASN.1, but "Conforming CRL issuers MUST include the nextUpdate
  field in all CRLs" (§5.1.2.5), and §5.1.2 adds that this profile requires the CRL number and
  authority key identifier extensions "in all CRLs issued". Under ``profile="rfc5280"`` all three
  are required.
* **revokedCertificates** is absent, never an empty SEQUENCE, "when there are no revoked
  certificates" (§5.1.2.6). `tbs_cert_list` omits it for an empty list.
* **thisUpdate, nextUpdate and revocationDate** are UTCTime through 2049 and GeneralizedTime from
  2050 (§5.1.2.4, §5.1.2.6), chosen by `primitives.time`.
* **crlExtensions** are ``[0] EXPLICIT Extensions``; **crlEntryExtensions** are a bare
  ``Extensions`` SEQUENCE as the third field of the entry. The two are easy to swap, and the
  reader's own comment on it is the reason both are tested against the reader here.

The entry serial number is a `CertificateSerialNumber`, the same type as in a certificate, with the
same 20-octet limit under the profile.
"""

from __future__ import annotations

import datetime
from collections.abc import Sequence

from ..errors import Asn1Error, BuildError
from ..node import Node, decode
from ..tag import Tag, TagClass
from ._checks import SEQUENCE, check_algorithm, check_der_element, encode_time
from .extensions import ExtensionSpec
from .names import Profile, check_profile
from .primitives import bit_string, explicit, integer, sequence

__all__ = ["certificate_list", "revoked_entry", "tbs_cert_list"]

_ID_CE_CRL_NUMBER = (2, 5, 29, 20)
_ID_CE_AKI = (2, 5, 29, 35)


def _serial(serial: int, profile: Profile) -> bytes:
    if profile == "rfc5280":
        octets = (serial.bit_length() + 8) // 8 if isinstance(serial, int) else 0
        if serial <= 0:
            raise BuildError(
                "a revoked certificate's serial number is a positive integer (RFC 5280 4.1.2.2)",
                rule="serial-not-positive",
            )
        if octets > 20:
            raise BuildError(
                f"serial number is {octets} octets; conforming CAs MUST NOT use more than 20",
                rule="serial-too-long",
            )
    return integer(serial)


def _check_extensions(extensions: Sequence[ExtensionSpec], profile: Profile) -> None:
    seen: set[tuple[int, ...]] = set()
    for spec in extensions:
        if not isinstance(spec, ExtensionSpec):
            raise TypeError("extensions are ExtensionSpec values; build one with extension()")
        if profile == "rfc5280":
            if spec.oid in seen:
                raise BuildError(
                    f"extension {spec.dotted_oid} appears twice", rule="extension-duplicate"
                )
            problem = spec.mandate_problem()
            if problem:
                raise BuildError(problem, rule="extension-criticality")
        seen.add(spec.oid)


def revoked_entry(
    serial: int,
    revocation_date: datetime.datetime | bytes,
    extensions: Sequence[ExtensionSpec] = (),
    *,
    profile: Profile = "rfc5280",
) -> bytes:
    """One ``SEQUENCE { userCertificate, revocationDate, crlEntryExtensions Extensions OPTIONAL }``.

    The entry extensions are *not* tagged. An entry that has any makes the CRL version 2, which
    `tbs_cert_list` works out from the entries it is given.
    """
    check_profile(profile)
    _check_extensions(extensions, profile)
    return sequence(
        _serial(serial, profile),
        encode_time(revocation_date, "revocationDate", profile),
        sequence(*(spec.encode() for spec in extensions)) if extensions else None,
    )


def _entry_has_extensions(entry: bytes) -> bool:
    node, _ = decode(entry)
    return len(node.children) == 3


def tbs_cert_list(
    *,
    signature_algorithm: bytes,
    issuer: bytes,
    this_update: datetime.datetime | bytes,
    next_update: datetime.datetime | bytes | None = None,
    revoked: Sequence[bytes] = (),
    extensions: Sequence[ExtensionSpec] = (),
    version: int | None = None,
    profile: Profile = "rfc5280",
) -> bytes:
    """The DER of a `TBSCertList`, to be signed by the caller.

    ``revoked`` are entries from `revoked_entry`, written in the order given (RFC 5280 does not
    sort a CRL). ``version`` is the CRL's version, 1 or 2, or ``None`` for "2 when anything needs
    it, otherwise absent".
    """
    check_profile(profile)
    check_algorithm(signature_algorithm, "signature")
    check_der_element(issuer, "issuer", SEQUENCE)
    _check_extensions(extensions, profile)
    needs_v2 = bool(extensions) or any(_entry_has_extensions(entry) for entry in revoked)
    chosen = version if version is not None else (2 if needs_v2 else 1)
    if chosen not in (1, 2):
        raise BuildError(f"a CRL's version is 1 or 2, not {chosen!r}", rule="version")
    if needs_v2 and chosen != 2:
        raise BuildError(
            "extensions are used, so the CRL version MUST be 2 (RFC 5280 5.1.2.1)",
            rule="version-extensions",
        )
    if profile == "rfc5280":
        if issuer == sequence():
            raise BuildError(
                "the CRL issuer MUST be a non-empty DN (RFC 5280 5.1.2.3)", rule="issuer-empty"
            )
        if next_update is None:
            raise BuildError(
                "conforming CRL issuers MUST include nextUpdate (RFC 5280 5.1.2.5)",
                rule="next-update",
            )
        oids = {spec.oid for spec in extensions}
        for required, label in (
            (_ID_CE_CRL_NUMBER, "cRLNumber"),
            (_ID_CE_AKI, "authorityKeyIdentifier"),
        ):
            if required not in oids:
                raise BuildError(
                    f"this profile requires the {label} extension in all CRLs (RFC 5280 5.1.2)",
                    rule="crl-extension-required",
                )
    for entry in revoked:
        try:
            node, end = decode(entry, der=True)
        except Asn1Error as exc:
            raise BuildError(
                f"a revoked entry is not canonical DER: {exc}", rule="not-der"
            ) from exc
        if end != len(entry) or node.tag != SEQUENCE:
            raise BuildError("a revoked entry is one SEQUENCE", rule="revoked-entry")
    return sequence(
        integer(chosen - 1) if chosen == 2 else None,
        signature_algorithm,
        issuer,
        encode_time(this_update, "thisUpdate", profile),
        encode_time(next_update, "nextUpdate", profile) if next_update is not None else None,
        sequence(*revoked) if revoked else None,
        explicit(0, sequence(*(spec.encode() for spec in extensions))) if extensions else None,
    )


def certificate_list(tbs: bytes, signature_algorithm: bytes, signature: bytes) -> bytes:
    """``CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue BIT STRING }``.

    "This field MUST contain the same algorithm identifier as the signatureAlgorithm field in the
    sequence CertificateList" (RFC 5280 §5.1.2.2): checked against the TBS given.
    """
    check_algorithm(signature_algorithm, "signatureAlgorithm")
    try:
        node, end = decode(tbs, der=True)
    except Asn1Error as exc:
        raise BuildError(f"the TBS is not canonical DER: {exc}", rule="not-der") from exc
    children = list(node.children)
    if children and children[0].tag == Tag(2, False, TagClass.universal):
        children.pop(0)
    if end != len(tbs) or not children:
        raise BuildError("tbsCertList has too few fields", rule="tbs-shape")
    first: Node = children[0]
    if first.raw != signature_algorithm:
        raise BuildError(
            "TBSCertList.signature and CertificateList.signatureAlgorithm differ (RFC 5280 5.1.2.2)",
            rule="signature-algorithm-mismatch",
        )
    return sequence(tbs, signature_algorithm, bit_string(signature, 0))
