"""Certificate structure: the parts a verifier asks for, as the octets that arrived.

RFC 5280 §4.1.1.3 verifies a CA signature over the DER encoding of `tbsCertificate`, and a log
that pins a key pins the encoding of its `SubjectPublicKeyInfo`. Both need the codec to hand
back the bytes it parsed rather than an equivalent it produced - invariant I3 in
`certledger/TRUST-MODEL.md` - and this module is where that invariant becomes usable.

Two rules shape the walk, and one of them is the reason this file exists:

**The version is optional.** `TBSCertificate` opens with `version [0] EXPLICIT INTEGER DEFAULT
v1`, and DEFAULT means *absent* in DER. Every field after it shifts by one position when the
version is missing. `tests/fixtures/root-rsa.der` - a root certificate shipped in a live trust
store - is exactly that document, so reading `tbs.children[6]` for the key returns the wrong
object on real input. The version is skipped by tag, never by index.

**A shape mismatch stops the walk.** If a slot holds an unexpected tag the walk raises rather
than looking further ahead. Continuing would return some later child as a public key, which
pins the wrong key and trusts the wrong issuer without a sound.

There is no signature verification here, and no path building: those belong to `pkix`. The
SHA-256 helper below is an identifier, not a security check.
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass

from .errors import CertificateError
from .length import encode_length
from .name import Name, parse_name
from .node import Defect, Node, decode, iter_defects
from .oid import decode_oid, parse_oid_string
from .tag import Tag, TagClass, encode_tag
from .time import UTC_TIME_CEILING_YEAR, UTC_TIME_FLOOR_YEAR, check_generalized_time, check_utc_time

__all__ = [
    "CertificateParts",
    "Validity",
    "certificate_parts",
    "issuer",
    "signature_algorithm",
    "spki_sha256",
    "subject",
    "subject_public_key_info",
    "tbs_certificate",
    "tbs_without_extension",
    "validity",
    "validity_encoding_issue",
]

_SEQUENCE = Tag(16, True, TagClass.universal)
_INTEGER = Tag(2, False, TagClass.universal)
_BIT_STRING = Tag(3, False, TagClass.universal)
_UTC_TIME = Tag(23, False, TagClass.universal)
_GENERALIZED_TIME = Tag(24, False, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)
_EXTENSIONS_SLOT = Tag(3, True, TagClass.context)

# RFC 5280 §4.1.2.1 defines v1, v2 and v3. A v4 document is not "newer than this library": the
# fields below it may mean something else, so guessing at its structure is refused.
_DEFINED_VERSIONS = frozenset({0, 1, 2})

# The required prefix of TBSCertificate after the optional version. issuer, validity and subject
# are all SEQUENCEs by construction - Name is a CHOICE with one alternative, RDNSequence.
_TBS_FIELDS = (
    ("serialNumber", _INTEGER),
    ("signature AlgorithmIdentifier", _SEQUENCE),
    ("issuer", _SEQUENCE),
    ("validity", _SEQUENCE),
    ("subject", _SEQUENCE),
    ("subjectPublicKeyInfo", _SEQUENCE),
)


@dataclass(frozen=True, slots=True)
class CertificateParts:
    """The pieces an X.509 verifier needs, each one a slice of the document it was parsed from.

    ``raw`` is the whole certificate. ``tbs_certificate`` and ``subject_public_key_info`` are
    stored TLVs - tag and length octets included, because that is what a signature and a key
    hash are computed over. ``signature_value`` is the key octets alone: the BIT STRING's
    leading unused-bits octet is stripped, since handing it back would prepend a zero byte to
    every signature and make verification fail in a way that reads like a bad key.
    """

    raw: bytes
    tbs_certificate: bytes
    signature_algorithm: bytes
    signature_value: bytes
    subject_public_key_info: bytes
    validity: bytes
    issuer: bytes
    subject: bytes
    version: int | None
    defects: tuple[Defect, ...] = ()


@dataclass(frozen=True, slots=True)
class SignedDocument:
    """The outer shape X.509 reuses: `SEQUENCE { to-be-signed, AlgorithmIdentifier, BIT STRING }`.

    `Certificate` and `CertificateList` are both written this way, so slicing off the signed region
    and the signature needs no knowledge of which one is being read. `to_be_signed` carries the
    generic name for exactly that reason: `certificate_parts` knows the first field as
    tbsCertificate and a CRL knows it as tbsCertList, and the checks here care about neither.

    ``tbs`` is the parsed node, not just its bytes, so a caller can walk its own grammar without
    decoding the same object twice.
    """

    raw: bytes
    to_be_signed: bytes
    signature_algorithm: bytes
    signature_value: bytes
    tbs: Node
    defects: tuple[Defect, ...] = ()


def signed_document_parts(
    buffer: bytes, *, der: bool = True, label: str = "document", lenient_values: bool = False
) -> SignedDocument:
    """Split any X.509 signed document into the signed region, the algorithm, and the signature.

    The signature's unused-bits octet is stripped on the way out. A signature is always whole
    octets, so a non-zero count means the document is not what it claims to be - and returning it
    verbatim would prepend a zero byte to every signature and make verification fail in a way that
    reads like a bad key rather than a bad parse.

    Raises:
        CertificateError: the outer shape is wrong, or trailing bytes follow the document.
    """
    node, end = decode(buffer, der=der, lenient_values=lenient_values)
    if end != len(buffer):
        raise CertificateError(
            f"{len(buffer) - end} byte(s) follow the {label}; a document is one object"
        )
    if node.tag != _SEQUENCE:
        raise CertificateError(f"a {label} is a SEQUENCE, found tag {node.tag!r}")
    if len(node.children) != 3:
        raise CertificateError(f"a {label} has three fields, found {len(node.children)}")

    tbs, algorithm, signature = node.children
    if tbs.tag != _SEQUENCE:
        raise CertificateError(f"the signed region is a SEQUENCE, found tag {tbs.tag!r}")
    if algorithm.tag != _SEQUENCE:
        raise CertificateError(f"signatureAlgorithm is a SEQUENCE, found tag {algorithm.tag!r}")
    if signature.tag != _BIT_STRING:
        raise CertificateError(f"signatureValue is a BIT STRING, found tag {signature.tag!r}")
    content = signature.payload
    if not content:
        raise CertificateError("signatureValue is an empty BIT STRING")
    if content[0] != 0:
        raise CertificateError(
            f"signatureValue declares {content[0]} unused bits; a signature is whole octets"
        )

    return SignedDocument(
        raw=buffer[:end],
        to_be_signed=tbs.raw,
        signature_algorithm=algorithm.raw,
        signature_value=content[1:],
        tbs=tbs,
        defects=iter_defects(node),
    )


def certificate_parts(
    buffer: bytes, *, der: bool = True, lenient_values: bool = False
) -> CertificateParts:
    """Split a certificate into the four things consumers key and verify on.

    ``der=True`` is the default and the safe one: a verifier handed a BER spelling is being
    handed bytes no CA ever signed. With ``der=False`` the framing is still enforced and every
    returned slice is still the original octets, so the same key comes out either way - which is
    what makes the tolerant path usable for inventory rather than for trust.

    ``lenient_values=True`` is the middle road for reading certificates that were issued: DER spelling
    rules are still enforced, but a value outside its type's alphabet (a ``&`` in a PrintableString)
    is kept and listed in ``defects`` rather than refused. Check ``defects`` before trusting a name.

    Raises:
        CertificateError: not the documented structure - the wrong shape, a version RFC 5280
            does not define, a slot holding the wrong tag, trailing bytes, or a signature value
            with unused bits.
        TruncatedError, DecodeError: from the codec, for framing and encoding faults.
        DerViolation: legal BER presented on the DER path.
    """
    document = signed_document_parts(
        buffer, der=der, label="certificate", lenient_values=lenient_values
    )

    fields = list(document.tbs.children)
    version: int | None = None
    if fields and fields[0].tag.is_context(0):
        version = _read_version(fields.pop(0))

    if len(fields) < len(_TBS_FIELDS):
        raise CertificateError(
            f"tbsCertificate stops after {len(fields)} field(s); reaching subjectPublicKeyInfo "
            f"needs all {len(_TBS_FIELDS)}"
        )
    for (name, expected), field in zip(_TBS_FIELDS, fields[: len(_TBS_FIELDS)], strict=True):
        if field.tag != expected:
            raise CertificateError(f"{name} should carry tag {expected!r}, found {field.tag!r}")

    return CertificateParts(
        raw=document.raw,
        tbs_certificate=document.to_be_signed,
        signature_algorithm=document.signature_algorithm,
        signature_value=document.signature_value,
        subject_public_key_info=fields[len(_TBS_FIELDS) - 1].raw,
        validity=fields[3].raw,  # serialNumber, signature, issuer, validity
        issuer=fields[2].raw,
        subject=fields[4].raw,
        version=version,
        defects=document.defects,
    )


def tbs_without_extension(
    buffer: bytes, oid: str | tuple[int, ...], *, der: bool = True, lenient_values: bool = False
) -> bytes:
    """The certificate's TBSCertificate with exactly the extension ``oid`` deleted.

    RFC 6962 section 3.2 paragraph 9: a log signs the precertificate's TBSCertificate "without the
    signature and the poison extension", and the same TBSCertificate is rebuilt from the final
    certificate "by extracting the TBSCertificate from it and deleting the SCT extension". The log hashed
    a re-encoding, so the Extensions SEQUENCE, its ``[3]`` wrapper and the TBSCertificate get fresh
    definite lengths; every other octet is the input's own.

    A certificate without the extension gets its TBSCertificate back unchanged. Two refusals, each a
    `CertificateError` with a ``rule``: ``duplicate-extension`` when ``oid`` occurs more than once
    (which copy a log deleted is not this layer's guess; RFC 5280 4.2 forbids the duplicate), and
    ``only-extension`` when it is the sole extension (RFC 5280 4.1 gives Extensions ``SIZE (1..MAX)``,
    so an empty list is not an encoding, and dropping the field instead would be a second guess).
    """
    target = parse_oid_string(oid) if isinstance(oid, str) else tuple(oid)
    document = signed_document_parts(
        buffer, der=der, label="certificate", lenient_values=lenient_values
    )
    tbs = document.tbs
    slots = [index for index, field in enumerate(tbs.children) if field.tag == _EXTENSIONS_SLOT]
    if not slots:
        return tbs.raw
    if len(slots) > 1:
        raise CertificateError("tbsCertificate carries more than one [3] extensions field")
    slot = tbs.children[slots[0]]
    if len(slot.children) != 1 or slot.children[0].tag != _SEQUENCE:
        raise CertificateError("extensions is [3] EXPLICIT wrapping a SEQUENCE")
    entries = slot.children[0].children
    matches = []
    for index, entry in enumerate(entries):
        if entry.tag != _SEQUENCE or not entry.children or entry.children[0].tag != _OID:
            raise CertificateError("an Extension is a SEQUENCE that starts with an OID")
        if decode_oid(entry.children[0].payload or b"") == target:
            matches.append(index)
    if not matches:
        return tbs.raw
    dotted = ".".join(map(str, target))
    if len(matches) > 1:
        raise CertificateError(
            f"extension {dotted} appears {len(matches)} times", rule="duplicate-extension"
        )
    if len(entries) == 1:
        raise CertificateError(
            f"extension {dotted} is the only extension; removing it leaves no encoding",
            rule="only-extension",
        )
    kept = b"".join(entry.raw for index, entry in enumerate(entries) if index != matches[0])
    sequence = _wrap(_SEQUENCE, kept)
    wrapper = _wrap(_EXTENSIONS_SLOT, sequence)
    body = b"".join(
        wrapper if index == slots[0] else field.raw for index, field in enumerate(tbs.children)
    )
    return _wrap(tbs.tag, body)


def _wrap(tag: Tag, content: bytes) -> bytes:
    return encode_tag(tag) + encode_length(len(content)) + content


def _read_version(slot: Node) -> int:
    """Read `[0] EXPLICIT INTEGER`. EXPLICIT means an INTEGER sits inside, not a bare value."""
    if len(slot.children) != 1:
        raise CertificateError(
            f"the version slot holds {len(slot.children)} objects, expected one INTEGER"
        )
    (integer,) = slot.children
    payload = integer.payload
    if integer.tag != _INTEGER or not payload:
        raise CertificateError(f"the certificate version is an INTEGER, found {integer.tag!r}")
    value = int.from_bytes(payload, "big", signed=True)
    if value not in _DEFINED_VERSIONS:
        raise CertificateError(f"certificate version {value} is not one of v1, v2 or v3")
    return value


def tbs_certificate(buffer: bytes, *, der: bool = True, lenient_values: bool = False) -> bytes:
    """The stored `tbsCertificate` TLV - the bytes a CA signature is made over."""
    return certificate_parts(buffer, der=der, lenient_values=lenient_values).tbs_certificate


def subject_public_key_info(
    buffer: bytes, *, der: bool = True, lenient_values: bool = False
) -> bytes:
    """The stored `SubjectPublicKeyInfo` TLV, which is what a pin is computed from."""
    return certificate_parts(buffer, der=der, lenient_values=lenient_values).subject_public_key_info


def signature_algorithm(buffer: bytes, *, der: bool = True, lenient_values: bool = False) -> bytes:
    """The stored outer `AlgorithmIdentifier` TLV, the third input to a signature check."""
    return certificate_parts(buffer, der=der, lenient_values=lenient_values).signature_algorithm


def spki_sha256(buffer: bytes, *, der: bool = True, lenient_values: bool = False) -> str:
    """Lowercase hex SHA-256 of the stored SPKI: an identifier, not a verification.

    This is the fingerprint `certledger` keys observations on. It is deliberately taken over the
    stored bytes: hashing a re-encoding gives a different value for any input that is not
    canonical, and one key occupying two pins is the bug this package exists to prevent.
    """
    return hashlib.sha256(
        subject_public_key_info(buffer, der=der, lenient_values=lenient_values)
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class Validity:
    """The validity window, plus the TLVs that carried it.

    The raw forms travel alongside the instants because a verifier that re-encodes a certificate
    to compare dates would be comparing bytes no CA signed - and because a date that arrives as
    GeneralizedTime when the profile expects UTCTime is only visible if the spelling is kept.
    """

    not_before: datetime.datetime
    not_after: datetime.datetime
    raw: bytes
    not_before_raw: bytes
    not_after_raw: bytes


def validity(buffer: bytes, *, der: bool = True) -> Validity:
    """Read the two dates a certificate is valid between, from the stored TLVs."""
    parts, low, high = _validity_nodes(buffer, der=der)
    return Validity(
        not_before=_time_of(low),
        not_after=_time_of(high),
        raw=parts.validity,
        not_before_raw=low.raw,
        not_after_raw=high.raw,
    )


def validity_encoding_issue(buffer: bytes, *, der: bool = True) -> str | None:
    """Whether the window is spelled the way §4.1.2.5 tells a CA to spell it, or None.

    The rule reads: "CAs conforming to this profile MUST always encode certificate validity dates
    through the year 2049 as UTCTime; certificate validity dates in 2050 or later MUST be encoded
    as GeneralizedTime." It constrains issuance, not decoding, so it is answered here as a
    description rather than raised as an error - the choice that the retracted OID row would have
    forced the other way, and a decoder that rejects documents real CAs have issued is worse than
    useless.

    Only one direction can fire. UTCTime cannot express a year outside 1950-2049 once §4.1.2.5.1
    is applied, so "UTCTime where GeneralizedTime is required" has no encoding; and a year before
    1950 has no UTCTime spelling either, so a GeneralizedTime there is the only option available
    and not a violation.
    """
    _document, low, high = _validity_nodes(buffer, der=der)
    for label, node in (("notBefore", low), ("notAfter", high)):
        if node.tag != _GENERALIZED_TIME:
            continue
        year = _time_of(node).year
        if UTC_TIME_FLOOR_YEAR <= year <= UTC_TIME_CEILING_YEAR:
            return (
                f"{label} is GeneralizedTime for {year:04d}; §4.1.2.5 requires UTCTime for "
                f"validity dates through {UTC_TIME_CEILING_YEAR}"
            )
    return None


def _validity_nodes(buffer: bytes, *, der: bool) -> tuple[CertificateParts, Node, Node]:
    """The certificate, and the two children of its Validity SEQUENCE."""
    parts = certificate_parts(buffer, der=der)
    node, end = decode(parts.validity, der=der)
    if node.tag != _SEQUENCE or end != len(parts.validity):
        raise CertificateError(f"Validity is a SEQUENCE of two times, found tag {node.tag!r}")
    if len(node.children) != 2:
        raise CertificateError(f"Validity has two fields, found {len(node.children)}")
    low, high = node.children
    return parts, low, high


def _time_of(node: Node) -> datetime.datetime:
    """Read one Validity member, dispatching on which time type carried it."""
    for tag, check, label in (
        (_UTC_TIME, check_utc_time, "UTCTime"),
        (_GENERALIZED_TIME, check_generalized_time, "GeneralizedTime"),
    ):
        if node.tag == tag:
            content = node.payload
            if content is None:
                raise CertificateError(f"{label} carries no content octets")
            return check(content)
    raise CertificateError(f"Validity holds a UTCTime or GeneralizedTime, found tag {node.tag!r}")


def issuer(buffer: bytes, *, der: bool = True, lenient_values: bool = False) -> Name:
    """The issuer DN, as structure rather than as a byte slice."""
    parts = certificate_parts(buffer, der=der, lenient_values=lenient_values)
    return _name_of(parts.issuer, der=der, lenient_values=lenient_values)


def subject(buffer: bytes, *, der: bool = True, lenient_values: bool = False) -> Name:
    """The subject DN."""
    parts = certificate_parts(buffer, der=der, lenient_values=lenient_values)
    return _name_of(parts.subject, der=der, lenient_values=lenient_values)


def _name_of(raw: bytes, *, der: bool, lenient_values: bool = False) -> Name:
    node, end = decode(raw, der=der, lenient_values=lenient_values)
    if end != len(raw):
        raise CertificateError(f"{len(raw) - end} byte(s) follow a Name; a Name is one object")
    return parse_name(node)
