"""Certificates: `TBSCertificate`, the `Certificate` wrapper, and the unsigned form of RFC 9925.

This module builds the bytes a signature is made over and puts a signature on the outside. It does
not sign: ``tbs_certificate`` returns the to-be-signed DER, the caller signs those exact octets with
whatever key and library it trusts, and ``certificate`` joins the two. That division is the whole
point. A builder that held a private key would be a CA, and one that took a callback would hide the
step where "the signature is over the DER encoding of the TBSCertificate" (RFC 5280 §4.1.1.3 and the
reason `Node.raw` exists) is the contract.

``TBSCertificate`` (RFC 5280 §4.1, A.1) is written here field by field, with every ``DEFAULT``
and ``OPTIONAL`` decided in the open:

* **version** is ``[0] EXPLICIT INTEGER DEFAULT v1``, so version 1 is *absent* (X.690 §11.5) and
  versions 2 and 3 are ``a0 03 02 01 01`` and ``a0 03 02 01 02``. Left as ``None`` the version is
  chosen as §4.1.2.1 says: 3 when there are extensions, 2 with a unique identifier only, 1 with
  basic fields only.
* **serialNumber** under ``profile="rfc5280"`` is positive and at most 20 octets (§4.1.2.2:
  "MUST be a positive integer ... Conforming CAs MUST NOT use serialNumber values longer than 20
  octets"; erratum 3200, held, argues for "positive non-zero" and the text's own note calls zero
  and negative serials non-conforming, so zero is refused). The octet count is of the DER content,
  so a 160-bit value with its high bit set is 21 octets and refused, which is the case
  Appendix B warns about.
* **signature** must be byte-identical to the outer ``signatureAlgorithm`` (§4.1.2.3, checked in
  `certificate`).
* **issuer** must be non-empty (§4.1.2.4). **subject** may be empty only with a *critical*
  subjectAltName (§4.1.2.6, §4.2.1.6).
* **validity** is UTCTime through 2049 and GeneralizedTime from 2050 (§4.1.2.5), chosen by
  `primitives.time`; a pre-encoded Time is checked against the same rule.
* **issuerUniqueID / subjectUniqueID** are refused outright by the profile ("CAs conforming to this
  profile MUST NOT generate certificates with unique identifiers", §4.1.2.8) and, outside it,
  need version 2 or 3.
* **extensions** are ``[3] EXPLICIT SEQUENCE SIZE (1..MAX) OF Extension``; an empty list means the
  field is *absent*, because SIZE (1..MAX) forbids the empty one.

The profile cross-checks that need two extensions at once are the ones a hand-written test
certificate gets wrong by accident: ``keyCertSign`` without ``cA`` (§4.2.1.9), a CA certificate
with no subjectKeyIdentifier (§4.2.1.2) or no keyUsage (§4.2.1.3), a ``pathLenConstraint`` against
a keyUsage that lacks ``keyCertSign``, and a basicConstraints with ``cA`` that is not critical
where it validates certificates. ``profile="der"`` turns all of those and every other RFC 5280 rule
off, leaving only what DER and the grammar require, so a test can build the certificate a validator
is supposed to refuse.

**Unsigned certificates (RFC 9925).** ``unsigned_tbs_certificate`` writes the TBS with
``id-alg-unsigned`` ({1 3 6 1 5 5 7 6 36}, parameters absent) in ``signature`` and
``unsigned_certificate`` wraps it with ``signatureAlgorithm`` the same and ``signatureValue`` "a BIT
STRING of length zero" (``03 01 00``). The issuer is the subject when one is given, or the
placeholder ``1.3.6.1.5.5.7.25.1=#0C00`` (§3.2); the issuerUniqueID, authorityKeyIdentifier and
issuerAltName are refused (§3.2 "MUST omit" for the first, §3.3 "SHOULD omit" for the other two, which
this builder holds to). Nothing here makes such a certificate *acceptable*: §4 says a verifier "MUST
reject id-alg-unsigned" and that is `pkix`'s to do, not this package's.
"""

from __future__ import annotations

import datetime
from collections.abc import Sequence

from ..errors import Asn1Error, BuildError
from ..extensions import parse_access_descriptions, parse_basic_constraints, parse_key_usage
from ..node import Node, decode
from ._checks import SEQUENCE, check_algorithm, check_der_element, encode_time
from .extensions import ID_AD_OCSP, NO_REV_AVAIL_OID, ExtensionSpec
from .names import Profile, check_profile, unsigned_issuer
from .primitives import (
    bit_string,
    default,
    explicit,
    implicit,
    integer,
    null,
    object_identifier,
    sequence,
)

__all__ = [
    "ID_ALG_UNSIGNED",
    "algorithm_identifier",
    "certificate",
    "dsa_public_key",
    "ec_public_key",
    "okp_public_key",
    "rsa_public_key",
    "subject_public_key_info",
    "tbs_certificate",
    "unsigned_certificate",
    "unsigned_tbs_certificate",
]

#: RFC 9925 §3.1: ``id-alg-unsigned OBJECT IDENTIFIER ::= {1 3 6 1 5 5 7 6 36}``.
ID_ALG_UNSIGNED = (1, 3, 6, 1, 5, 5, 7, 6, 36)

_EC_PUBLIC_KEY = (1, 2, 840, 10045, 2, 1)
_EC_ALGORITHMS = {
    "id-ecPublicKey": _EC_PUBLIC_KEY,
    "id-ecDH": (1, 3, 132, 1, 12),  # RFC 5480 2.1.2
    "id-ecMQV": (1, 3, 132, 1, 13),  # RFC 5480 2.1.2
}
_ID_DSA = (1, 2, 840, 10040, 4, 1)
_RSA_ENCRYPTION = (1, 2, 840, 113549, 1, 1, 1)
_ID_CE_SKI = (2, 5, 29, 14)
_ID_CE_KU = (2, 5, 29, 15)
_ID_CE_SAN = (2, 5, 29, 17)
_ID_CE_IAN = (2, 5, 29, 18)
_ID_CE_BC = (2, 5, 29, 19)
_ID_CE_AKI = (2, 5, 29, 35)
_ID_CE_CRLDP = (2, 5, 29, 31)
_ID_CE_FRESHEST = (2, 5, 29, 46)
_ID_PE_AIA = (1, 3, 6, 1, 5, 5, 7, 1, 1)
_KEY_CERT_SIGN = 5


def algorithm_identifier(
    algorithm: str | tuple[int, ...], parameters: bytes | None = None
) -> bytes:
    """``AlgorithmIdentifier``. ``parameters=None`` leaves the field *absent*; ``null()`` makes it a NULL.

    The two are different encodings and different algorithms' requirements: RFC 8410 §3 ("the
    parameters MUST be absent") and RFC 5758 §3.2 ("the encoding MUST omit the parameters field") want
    them absent, and RFC 4055 §1.2 wants NULL in an rsaEncryption key ("the parameters field MUST
    contain NULL"). The builder never chooses one for the caller.
    """
    return sequence(object_identifier(algorithm), parameters)


def subject_public_key_info(algorithm: bytes, key: bytes, unused: int = 0) -> bytes:
    """``SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }``."""
    return sequence(algorithm, bit_string(key, unused))


def rsa_public_key(modulus: int, exponent: int) -> bytes:
    """An RSA SPKI: rsaEncryption with NULL parameters and ``RSAPublicKey`` inside (RFC 3279 2.3.1,
    RFC 4055 1.2). Both integers are positive."""
    if modulus <= 0 or exponent <= 0:
        raise BuildError("an RSAPublicKey carries a positive modulus and exponent", rule="rsa-key")
    return subject_public_key_info(
        algorithm_identifier(_RSA_ENCRYPTION, null()),
        sequence(integer(modulus), integer(exponent)),
    )


def ec_public_key(
    curve: str | tuple[int, ...],
    point: bytes,
    *,
    algorithm: str | tuple[int, ...] = _EC_PUBLIC_KEY,
) -> bytes:
    """An EC SPKI: an EC algorithm with the curve's OID as ``namedCurve`` and the point octets as the
    key (RFC 5480 2.1.1, 2.2). The point is the caller's encoding (uncompressed ``04 || X || Y`` for
    the curves the reader checks); no arithmetic is done on it.

    ``algorithm`` is id-ecPublicKey (the default, so a call without it is byte-for-byte what it always
    was), or one of the two "restricted" identifiers of RFC 5480 2.1.2, id-ecDH (1.3.132.1.12) and
    id-ecMQV (1.3.132.1.13), given as an OID tuple or by the names ``"id-ecPublicKey"``, ``"id-ecDH"``
    and ``"id-ecMQV"``. For all three "the parameters are always ECParameters and they MUST always be
    present", so the namedCurve is written whichever is chosen. Any other algorithm is refused with
    rule ``ec-algorithm``."""
    oid = _EC_ALGORITHMS.get(algorithm) if isinstance(algorithm, str) else algorithm
    if oid is None or oid not in _EC_ALGORITHMS.values():
        raise BuildError(
            f"{algorithm!r} is not an EC key algorithm; RFC 5480 2.1 defines id-ecPublicKey, "
            "id-ecDH and id-ecMQV",
            rule="ec-algorithm",
        )
    return subject_public_key_info(algorithm_identifier(oid, object_identifier(curve)), point)


def dsa_public_key(
    y: int, p: int | None = None, q: int | None = None, g: int | None = None
) -> bytes:
    """A DSA SPKI: id-dsa and ``DSAPublicKey ::= INTEGER`` as the subjectPublicKey (RFC 3279 2.3.2).

    With ``p``, ``q`` and ``g`` all given the parameters are ``Dss-Parms ::= SEQUENCE { p INTEGER,
    q INTEGER, g INTEGER }`` (2.3.2 paragraphs 4-5). With none given the parameters are *absent*,
    never NULL: "When omitted, the parameters component MUST be omitted entirely. That is, the
    AlgorithmIdentifier MUST be a SEQUENCE of one component: the OBJECT IDENTIFIER id-dsa"
    (paragraph 3), the form whose domain parameters are inherited from the issuer (paragraph 6).
    "The DSA public key MUST be ASN.1 DER encoded as an INTEGER" (paragraph 7), as the content of
    the BIT STRING. A partial set has no encoding and is refused. All integers are positive.
    """
    given = [value for value in (p, q, g) if value is not None]
    if given and len(given) != 3:
        raise BuildError("Dss-Parms carries p, q and g together or not at all", rule="dsa-key")
    if y <= 0 or any(value <= 0 for value in given):
        raise BuildError("DSA y, p, q and g are positive integers", rule="dsa-key")
    parameters = None
    if p is not None and q is not None and g is not None:
        parameters = sequence(integer(p), integer(q), integer(g))
    return subject_public_key_info(algorithm_identifier(_ID_DSA, parameters), integer(y))


def okp_public_key(algorithm: str | tuple[int, ...], key: bytes) -> bytes:
    """An Ed25519, Ed448, X25519 or X448 SPKI: the algorithm OID alone, parameters absent (RFC 8410 3)."""
    return subject_public_key_info(algorithm_identifier(algorithm), key)


def _serial(serial: int, profile: Profile) -> bytes:
    encoded = integer(serial)
    if profile == "rfc5280":
        if serial <= 0:
            raise BuildError(
                "the serial number MUST be a positive integer (RFC 5280 4.1.2.2; erratum 3200)",
                rule="serial-not-positive",
            )
        octets = (serial.bit_length() + 8) // 8
        if octets > 20:
            raise BuildError(
                f"serial number is {octets} octets; conforming CAs MUST NOT use more than 20 "
                "(RFC 5280 4.1.2.2)",
                rule="serial-too-long",
            )
    return encoded


def _extension_checks(extensions: Sequence[ExtensionSpec], subject_empty: bool) -> None:
    seen: set[tuple[int, ...]] = set()
    for spec in extensions:
        if spec.oid in seen:
            raise BuildError(
                f'extension {spec.dotted_oid} appears twice (RFC 5280 4.2: "MUST NOT include more than one '
                'instance of a particular extension")',
                rule="extension-duplicate",
            )
        seen.add(spec.oid)
        problem = spec.mandate_problem()
        if problem:
            raise BuildError(problem, rule="extension-criticality")
    by_oid = {spec.oid: spec for spec in extensions}
    if subject_empty:
        san = by_oid.get(_ID_CE_SAN)
        if san is None:
            raise BuildError(
                "an empty subject needs a subjectAltName (RFC 5280 4.1.2.6)", rule="empty-subject"
            )
        if not san.critical:
            raise BuildError(
                "with an empty subject the subjectAltName MUST be critical (RFC 5280 4.2.1.6)",
                rule="empty-subject-san-critical",
            )
    bc = by_oid.get(_ID_CE_BC)
    ku = by_oid.get(_ID_CE_KU)
    ca = False
    path_len = None
    if bc is not None:
        parsed = parse_basic_constraints(bc.value)
        ca = parsed.ca
        path_len = parsed.path_len
    key_cert_sign = False
    if ku is not None:
        key_cert_sign = _KEY_CERT_SIGN in parse_key_usage(ku.value).bits
    if key_cert_sign and not ca:
        raise BuildError(
            'keyCertSign without cA TRUE: "If the cA boolean is not asserted, then the keyCertSign '
            'bit in the key usage extension MUST NOT be asserted" (RFC 5280 4.2.1.9)',
            rule="key-cert-sign-without-ca",
        )
    if path_len is not None and ku is not None and not key_cert_sign:
        raise BuildError(
            "pathLenConstraint with a keyUsage that lacks keyCertSign (RFC 5280 4.2.1.9)",
            rule="path-len-without-key-cert-sign",
        )
    if ca:
        if _ID_CE_SKI not in by_oid:
            raise BuildError(
                "a CA certificate MUST carry subjectKeyIdentifier (RFC 5280 4.2.1.2)",
                rule="ca-needs-ski",
            )
        if ku is None:
            raise BuildError(
                "keyUsage MUST be included where the key validates certificates (RFC 5280 4.2.1.3)",
                rule="ca-needs-key-usage",
            )
        if bc is not None and not bc.critical and key_cert_sign:
            raise BuildError(
                "basicConstraints MUST be critical in a CA certificate whose key validates "
                "certificates (RFC 5280 4.2.1.9)",
                rule="ca-bc-critical",
            )
    if NO_REV_AVAIL_OID in by_oid:
        _no_rev_avail_checks(by_oid, ca)


def _no_rev_avail_checks(by_oid: dict[tuple[int, ...], ExtensionSpec], ca: bool) -> None:
    """RFC 9608 §3: a certificate with noRevAvail names no revocation source and is not a CA's."""
    if ca:
        raise BuildError(
            "certificates for CAs MUST NOT include the noRevAvail extension (RFC 9608 3)",
            rule="no-rev-avail-ca",
        )
    for oid, label in (
        (_ID_CE_CRLDP, "CRL Distribution Points"),
        (_ID_CE_FRESHEST, "Freshest CRL"),
    ):
        if oid in by_oid:
            raise BuildError(
                f"a certificate with noRevAvail MUST NOT include {label} (RFC 9608 3)",
                rule="no-rev-avail-with-revocation-source",
            )
    aia = by_oid.get(_ID_PE_AIA)
    if aia is not None and any(
        d.method == ID_AD_OCSP for d in parse_access_descriptions(aia.value)
    ):
        raise BuildError(
            "authorityInfoAccess with noRevAvail MUST NOT include an id-ad-ocsp accessMethod "
            "(RFC 9608 3)",
            rule="no-rev-avail-with-revocation-source",
        )


def _unique_id(value: tuple[bytes, int] | None, number: int) -> bytes | None:
    if value is None:
        return None
    data, unused = value
    return implicit(number, bit_string(data, unused))


def tbs_certificate(
    *,
    serial: int,
    signature_algorithm: bytes,
    issuer: bytes,
    not_before: datetime.datetime | bytes,
    not_after: datetime.datetime | bytes,
    subject: bytes,
    subject_public_key_info: bytes,
    extensions: Sequence[ExtensionSpec] = (),
    version: int | None = None,
    issuer_unique_id: tuple[bytes, int] | None = None,
    subject_unique_id: tuple[bytes, int] | None = None,
    profile: Profile = "rfc5280",
) -> bytes:
    """The DER of a `TBSCertificate`: the exact octets to hand to the signer.

    ``version`` is 1, 2 or 3 as the *certificate's* version (the INTEGER on the wire is one less);
    ``None`` chooses per RFC 5280 §4.1.2.1. See the module docstring for what ``profile="rfc5280"``
    enforces and what ``"der"`` leaves alone.
    """
    check_profile(profile)
    check_algorithm(signature_algorithm, "signature")
    check_der_element(issuer, "issuer", SEQUENCE)
    check_der_element(subject, "subject", SEQUENCE)
    check_der_element(subject_public_key_info, "subjectPublicKeyInfo", SEQUENCE)
    for spec in extensions:
        if not isinstance(spec, ExtensionSpec):
            raise TypeError("extensions are ExtensionSpec values; build one with extension()")
    has_unique = issuer_unique_id is not None or subject_unique_id is not None
    chosen = version
    if chosen is None:
        chosen = 3 if extensions else 2 if has_unique else 1
    if chosen not in (1, 2, 3):
        raise BuildError(f"version is 1, 2 or 3, not {chosen!r}", rule="version")
    if profile == "rfc5280":
        if extensions and chosen != 3:
            raise BuildError(
                "extensions are used, so version MUST be 3 (RFC 5280 4.1.2.1, 4.1.2.9)",
                rule="version-extensions",
            )
        if has_unique:
            raise BuildError(
                "CAs conforming to this profile MUST NOT generate certificates with unique "
                "identifiers (RFC 5280 4.1.2.8)",
                rule="unique-id-forbidden",
            )
        if issuer == sequence():
            raise BuildError(
                "the issuer field MUST be a non-empty DN (RFC 5280 4.1.2.4)", rule="issuer-empty"
            )
        _extension_checks(extensions, subject == sequence())
    elif has_unique and chosen == 1:
        raise BuildError(
            "unique identifiers need version 2 or 3 (RFC 5280 4.1.2.8)", rule="version-unique-id"
        )
    elif extensions and chosen != 3:
        raise BuildError("extensions need version 3 (RFC 5280 4.1.2.9)", rule="version-extensions")
    version_field = default(chosen, 1, lambda v: explicit(0, integer(v - 1)))
    validity = sequence(
        encode_time(not_before, "notBefore", profile), encode_time(not_after, "notAfter", profile)
    )
    extension_field = (
        explicit(3, sequence(*(spec.encode() for spec in extensions))) if extensions else None
    )
    return sequence(
        version_field,
        _serial(serial, profile),
        signature_algorithm,
        issuer,
        validity,
        subject,
        subject_public_key_info,
        _unique_id(issuer_unique_id, 1),
        _unique_id(subject_unique_id, 2),
        extension_field,
    )


def certificate(tbs: bytes, signature_algorithm: bytes, signature: bytes) -> bytes:
    """``Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }``.

    ``signature`` is the signature octets as the algorithm defines them (a DER ECDSA-Sig-Value is
    those DER octets, not a number); they become a whole-octet BIT STRING. RFC 5280 §4.1.2.3 requires
    the TBS ``signature`` field to be "the same algorithm identifier as the signatureAlgorithm
    field", and that is checked here, against the TBS bytes actually given.
    """
    check_algorithm(signature_algorithm, "signatureAlgorithm")
    node, end = _decode_tbs(tbs)
    fields = [child for child in node.children if not child.tag.is_context(0)]
    if len(fields) < 2 or end != len(tbs):
        raise BuildError("tbsCertificate has too few fields", rule="tbs-shape")
    if fields[1].raw != signature_algorithm:
        raise BuildError(
            "TBSCertificate.signature and Certificate.signatureAlgorithm differ (RFC 5280 4.1.2.3)",
            rule="signature-algorithm-mismatch",
        )
    return sequence(tbs, signature_algorithm, bit_string(signature, 0))


def _decode_tbs(tbs: bytes) -> tuple[Node, int]:
    try:
        return decode(tbs, der=True)
    except Asn1Error as exc:
        raise BuildError(f"the TBS is not canonical DER: {exc}", rule="not-der") from exc


def unsigned_tbs_certificate(
    *,
    serial: int,
    not_before: datetime.datetime | bytes,
    not_after: datetime.datetime | bytes,
    subject: bytes,
    subject_public_key_info: bytes,
    issuer: bytes | None = None,
    extensions: Sequence[ExtensionSpec] = (),
    profile: Profile = "rfc5280",
) -> bytes:
    """The TBS of an RFC 9925 unsigned certificate.

    ``issuer=None`` uses the placeholder ``1.3.6.1.5.5.7.25.1=#0C00``; passing the subject makes the
    certificate look self-signed "as a placeholder", which §3.2 allows when the subject is not empty.
    The issuerUniqueID is not offered (§3.2: "Senders MUST omit"). An authorityKeyIdentifier or an
    issuerAltName is refused because §3.3 says senders "SHOULD omit" them and this builder follows it.
    """
    for spec in extensions:
        if spec.oid in (_ID_CE_AKI, _ID_CE_IAN):
            raise BuildError(
                f"extension {spec.dotted_oid} names an issuer an unsigned certificate does not have "
                "(RFC 9925 3.3)",
                rule="unsigned-issuer-extension",
            )
    return tbs_certificate(
        serial=serial,
        signature_algorithm=algorithm_identifier(ID_ALG_UNSIGNED),
        issuer=unsigned_issuer() if issuer is None else issuer,
        not_before=not_before,
        not_after=not_after,
        subject=subject,
        subject_public_key_info=subject_public_key_info,
        extensions=extensions,
        profile=profile,
    )


def unsigned_certificate(tbs: bytes) -> bytes:
    """Wrap an unsigned TBS: ``signatureAlgorithm`` equal to the TBS's, ``signatureValue`` ``03 01 00``.

    RFC 9925 §3.1: "The parameters for id-alg-unsigned MUST be omitted. The Certificate's
    signatureValue field MUST be a BIT STRING of length zero." A TBS whose signature is anything else
    is refused rather than wrapped.
    """
    algorithm = algorithm_identifier(ID_ALG_UNSIGNED)
    node, _ = _decode_tbs(tbs)
    fields = [child for child in node.children if not child.tag.is_context(0)]
    if len(fields) < 2 or fields[1].raw != algorithm:
        raise BuildError(
            "the TBS signature field is not id-alg-unsigned with absent parameters (RFC 9925 3.1)",
            rule="not-unsigned",
        )
    return sequence(tbs, algorithm, bit_string(b"", 0))
