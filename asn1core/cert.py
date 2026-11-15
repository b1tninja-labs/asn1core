"""Certificate contents: RFC 5280 §4.1 read as structure, with the fields a validator wants.

`x509.certificate_parts()` answers "which bytes are which". This module answers "what does the
document say" - serial, names, validity, extensions - while keeping the stored TLV beside every
answer, so a verifier can hash what arrived and a log can record what it saw.

Two places this walk could go wrong by index and goes right by tag:

**Unique identifiers.** `TBSCertificate` carries optional `issuerUniqueID [1]` and
`subjectUniqueID [2]` between the key and the extensions. They appear in v2 certificates, which are
rare enough that code reading `tbs.children[9]` for extensions has never met one - and then breaks
on one. Extensions are found by their `[3]` tag, so whatever sits in between does not matter.

**Extension defaults.** `critical` has `DEFAULT FALSE`, which in DER means the field is *absent*,
not written as `FALSE`. An extension with two children is not malformed; it is not critical.
"""

from __future__ import annotations

import datetime
from collections.abc import Callable
from dataclasses import dataclass

from .errors import CertificateError
from .name import Name, parse_name
from .node import Defect, Node, decode
from .oid import decode_oid
from .tag import Tag, TagClass
from .time import check_generalized_time, check_utc_time
from .x509 import Validity, certificate_parts

__all__ = ["Certificate", "Extension", "parse_certificate", "parse_extensions"]

_SEQUENCE = Tag(16, True, TagClass.universal)
_OCTET_STRING = Tag(4, False, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)
_INTEGER = Tag(2, False, TagClass.universal)
_BIT_STRING = Tag(3, False, TagClass.universal)
_BOOLEAN = Tag(1, False, TagClass.universal)
_EXTENSIONS_SLOT = Tag(3, True, TagClass.context)
_VERSION_SLOT = Tag(0, True, TagClass.context)
_UNIQUE_ID_SLOTS = (Tag(1, False, TagClass.context), Tag(2, False, TagClass.context))

# Extension OIDs named here only so a caller can ask "have I seen this one before" without a
# literal. Recognising an extension is not the same as validating it - that is `pkix`'s work - and
# nothing in this module interprets an extension payload.
_KNOWN_EXTENSIONS = frozenset(
    {
        (2, 5, 29, 14),  # subjectKeyIdentifier
        (2, 5, 29, 15),  # keyUsage
        (2, 5, 29, 17),  # subjectAltName
        (2, 5, 29, 19),  # basicConstraints
        (2, 5, 29, 21),  # crlReason, also used in CRL entry extensions
        (2, 5, 29, 32),  # certificatePolicies
        (2, 5, 29, 35),  # authorityKeyIdentifier
        (2, 5, 29, 46),  # fcpi-forbid
    }
)


@dataclass(frozen=True, slots=True)
class Extension:
    """One extension: its type, whether it is critical, and its unparsed payload.

    ``value`` is the OCTET STRING's content - the nested DER, not the wrapper - and ``raw`` is the
    whole `Extension` SEQUENCE as it arrived. Leaving the payload unparsed is deliberate: a codec
    that dropped what it did not recognise would defeat the reason it exists.
    """

    oid: tuple[int, ...]
    critical: bool
    value: bytes
    raw: bytes

    @property
    def dotted_oid(self) -> str:
        return ".".join(str(part) for part in self.oid)

    @property
    def recognised(self) -> bool:
        return self.oid in _KNOWN_EXTENSIONS


@dataclass(frozen=True, slots=True)
class Certificate:
    """A parsed certificate. Every field keeps the bytes it was decoded from."""

    raw: bytes
    tbs_certificate: bytes
    serial: int
    version: int
    signature_algorithm: tuple[int, ...]
    signature_algorithm_raw: bytes
    signature_value: bytes
    issuer: Name
    subject: Name
    validity: Validity
    subject_public_key_info: bytes
    extensions: tuple[Extension, ...]
    defects: tuple[Defect, ...] = ()

    @property
    def x509_version(self) -> int:
        """The certificate version 1, 2 or 3 (RFC 5280 4.1.2.1); ``version`` is the wire INTEGER.

        A.1: ``Version ::= INTEGER { v1(0), v2(1), v3(2) }``, so this is ``version + 1``, the number
        ``build.tbs_certificate(version=)`` takes.
        """
        return self.version + 1

    @property
    def critical_extensions(self) -> tuple[Extension, ...]:
        return tuple(ext for ext in self.extensions if ext.critical)

    @property
    def unrecognised_critical(self) -> tuple[Extension, ...]:
        """Extensions this package does not know, which the certificate says must not be ignored.

        RFC 5280 §4.2: a certificate whose critical extension cannot be understood must be
        rejected. Listing them is this layer's job; deciding is `pkix`'s.
        """
        return tuple(ext for ext in self.extensions if ext.critical and not ext.recognised)

    @property
    def duplicate_extensions(self) -> tuple[tuple[int, ...], ...]:
        """OIDs that appear more than once, which RFC 5280 4.2 paragraph 2 forbids.

        Non-empty only for a certificate read with ``lenient_values=True``; strict reading refuses.
        """
        return _duplicated(self.extensions)

    def extension(self, dotted_oid: str) -> Extension | None:
        """The one extension with this OID, or None.

        Raises `CertificateError` (rule ``duplicate-extension``) when the OID appears more than
        once: no copy is more authoritative than another, so none is picked. Read ``extensions``
        to see them all.
        """
        target = tuple(int(part) for part in dotted_oid.split("."))
        matches = [ext for ext in self.extensions if ext.oid == target]
        if len(matches) > 1:
            raise CertificateError(
                f"extension {dotted_oid} appears {len(matches)} times (RFC 5280 4.2)",
                rule="duplicate-extension",
            )
        return matches[0] if matches else None

    @property
    def self_issued(self) -> bool:
        return self.issuer == self.subject


def parse_certificate(
    buffer: bytes, *, der: bool = True, lenient_values: bool = False
) -> Certificate:
    """Read a certificate's contents, locating fields by tag rather than by position.

    ``lenient_values=True`` keeps a value outside its type's alphabet and lists it in ``defects``
    (see ``certificate_parts``); DER spelling rules still apply.

    Raises:
        CertificateError: the document is not a certificate, or a field it requires holds
            something else - a non-INTEGER serial, a version slot with no INTEGER inside, an
            extension list that is not a SEQUENCE of well-formed `Extension`.
        DerViolation, TruncatedError, DecodeError: from the codec, as usual.
    """
    parts = certificate_parts(buffer, der=der, lenient_values=lenient_values)
    tbs, _ = decode(parts.tbs_certificate, der=der, lenient_values=lenient_values)

    findings: list[Defect] = list(parts.defects)

    def finding(rule: str, message: str) -> None:
        """A DER-path fault that is reported when ``lenient_values`` and refused otherwise."""
        if not der:
            return
        if not lenient_values:
            raise CertificateError(message, rule=rule)
        findings.append(Defect(rule=rule, message=message, offset=None))

    fields = list(tbs.children)
    version = 0
    if fields and fields[0].tag == _VERSION_SLOT:
        version = _read_version(fields.pop(0))
        if version == 0:
            # X.690 11.5 (clause number from the review that found this; X.690 was not readable
            # when it was written): a DEFAULT value is not encoded under DER. v1 is the default.
            finding("default-encoded", "version v1 is the DEFAULT and DER omits it (X.690 11.5)")

    required = (
        "serialNumber",
        "signature",
        "issuer",
        "validity",
        "subject",
        "subjectPublicKeyInfo",
    )
    if len(fields) < len(required):
        raise CertificateError(
            f"tbsCertificate stops after {len(fields)} field(s), needs all {len(required)}"
        )
    head, rest = fields[: len(required)], fields[len(required) :]
    if head[0].tag != _INTEGER or head[0].payload is None:
        raise CertificateError(f"serialNumber is an INTEGER, found tag {head[0].tag!r}")
    for name, node in zip(required[1:], head[1:], strict=True):
        if node.tag != _SEQUENCE:
            raise CertificateError(f"{name} is a SEQUENCE, found tag {node.tag!r}")

    # `rest` may hold issuerUniqueID [1], subjectUniqueID [2] and the [3] extensions slot, in any
    # combination. Anything else in that tail is a shape this grammar does not describe.
    for node in rest:
        if node.tag in _UNIQUE_ID_SLOTS or node.tag == _EXTENSIONS_SLOT:
            continue
        raise CertificateError(
            f"unexpected field after subjectPublicKeyInfo: tag {node.tag!r} "
            "(only issuerUniqueID, subjectUniqueID and extensions may follow it)"
        )

    if any(node.tag == _EXTENSIONS_SLOT for node in rest) and version < 2:
        finding(
            "version-extensions",
            f"extensions appear in a version {version + 1} certificate; RFC 5280 4.1.2.9 "
            "allows them only in v3",
        )
    if any(node.tag in _UNIQUE_ID_SLOTS for node in rest) and version == 0:
        finding(
            "version-unique-id",
            "unique identifiers appear in a version 1 certificate; RFC 5280 4.1.2.8 forbids it",
        )

    _check_algorithm_identifier(head[1], "tbsCertificate.signature")
    _check_spki(head[5])

    algorithm_node, _ = decode(parts.signature_algorithm, der=der)
    if algorithm_node.tag != _SEQUENCE or not algorithm_node.children:
        raise CertificateError("signatureAlgorithm is a SEQUENCE starting with an OID")
    _check_algorithm_identifier(algorithm_node, "signatureAlgorithm")
    algorithm_oid = algorithm_node.children[0].payload
    if algorithm_oid is None:
        raise CertificateError("signatureAlgorithm starts with a primitive OID")

    extensions = _read_extensions(rest, finding)
    repeated = _duplicated(extensions)
    if repeated:
        # RFC 5280 4.2 paragraph 2: "A certificate MUST NOT include more than one instance of a
        # particular extension." A profile rule rather than a DER spelling, so it applies on the
        # BER path too. Sections 5.2 and 5.3 (CRL and CRL entry extensions) state no such rule,
        # which is why this is not in `parse_extensions`.
        message = (
            "extension(s) "
            + ", ".join(".".join(map(str, oid)) for oid in repeated)
            + " appear more than once (RFC 5280 4.2)"
        )
        if not lenient_values:
            raise CertificateError(message, rule="duplicate-extension")
        findings.append(Defect(rule="duplicate-extension", message=message, offset=None))

    return Certificate(
        raw=parts.raw,
        tbs_certificate=parts.tbs_certificate,
        serial=int.from_bytes(head[0].payload, "big", signed=True),
        version=version,
        signature_algorithm=decode_oid(algorithm_oid),
        signature_algorithm_raw=parts.signature_algorithm,
        signature_value=parts.signature_value,
        issuer=parse_name(head[2]),
        subject=parse_name(head[4]),
        validity=_read_validity(head[3]),
        subject_public_key_info=parts.subject_public_key_info,
        extensions=extensions,
        defects=tuple(findings),
    )


def _check_algorithm_identifier(node: Node, what: str) -> None:
    """``AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`` (RFC 5280 4.1.1.2).

    The parameters are ``ANY``, so their content is the algorithm's business and only the frame is
    checked here: a SEQUENCE of one or two elements whose first is a primitive OID.
    """
    if node.tag != _SEQUENCE or not 1 <= len(node.children) <= 2:
        raise CertificateError(
            f"{what} is a SEQUENCE of an OID and optional parameters, "
            f"found tag {node.tag!r} with {len(node.children)} element(s)",
            rule="algorithm-identifier-shape",
        )
    algorithm = node.children[0]
    if algorithm.tag != _OID or algorithm.payload is None:
        raise CertificateError(
            f"{what} starts with an OID, found {algorithm.tag!r}",
            rule="algorithm-identifier-shape",
        )


def _check_spki(node: Node) -> None:
    """``SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }``."""
    if len(node.children) != 2:
        raise CertificateError(
            f"subjectPublicKeyInfo has two elements, found {len(node.children)}",
            rule="spki-shape",
        )
    algorithm, key = node.children
    _check_algorithm_identifier(algorithm, "subjectPublicKeyInfo.algorithm")
    if key.tag != _BIT_STRING or key.payload is None:
        raise CertificateError(
            f"subjectPublicKey is a BIT STRING, found tag {key.tag!r}", rule="spki-shape"
        )


def _read_version(slot: Node) -> int:
    if len(slot.children) != 1 or slot.children[0].tag != _INTEGER:
        raise CertificateError("the version slot must hold exactly one INTEGER")
    payload = slot.children[0].payload
    if not payload:
        raise CertificateError("the version carries no content")
    value = int.from_bytes(payload, "big", signed=True)
    if value not in (0, 1, 2):
        raise CertificateError(f"version {value} is not one of v1, v2 or v3")
    return value


def _read_validity(node: Node) -> Validity:
    if len(node.children) != 2:
        raise CertificateError(f"Validity has two fields, found {len(node.children)}")
    low, high = node.children
    return Validity(
        not_before=_read_time(low),
        not_after=_read_time(high),
        raw=node.raw,
        not_before_raw=low.raw,
        not_after_raw=high.raw,
    )


def _read_time(node: Node) -> datetime.datetime:
    """Read a `Time`: UTCTime or GeneralizedTime, both defined in RFC 5280 §4.1.2.5."""
    content = node.payload
    if node.tag.number == 23 and content is not None:
        return check_utc_time(content)
    if node.tag.number == 24 and content is not None:
        return check_generalized_time(content)
    raise CertificateError(f"a Time is UTCTime or GeneralizedTime, found tag {node.tag!r}")


def _duplicated(extensions: tuple[Extension, ...]) -> tuple[tuple[int, ...], ...]:
    seen: set[tuple[int, ...]] = set()
    repeated: list[tuple[int, ...]] = []
    for ext in extensions:
        if ext.oid in seen and ext.oid not in repeated:
            repeated.append(ext.oid)
        seen.add(ext.oid)
    return tuple(repeated)


def _read_extensions(
    fields: list[Node], finding: Callable[[str, str], None]
) -> tuple[Extension, ...]:
    """Find the `[3]` slot wherever it sits, and read the list inside it."""
    for node in fields:
        if node.tag == _EXTENSIONS_SLOT:
            if len(node.children) != 1 or node.children[0].tag != _SEQUENCE:
                raise CertificateError("extensions is [3] EXPLICIT wrapping a SEQUENCE")
            return parse_extensions(node.children[0], finding=finding)
    return ()


def parse_extensions(
    node: Node,
    *,
    der: bool = True,
    finding: Callable[[str, str], None] | None = None,
) -> tuple[Extension, ...]:
    """Read `SEQUENCE OF Extension`, honouring the `DEFAULT FALSE` that makes `critical` absent.

    Shared with `crl.py`: CRL extensions and CRL entry extensions use the same structure, and
    reading them a second time by a slightly different implementation is how the two drift apart.

    An explicit ``01 01 00`` is an encoded DEFAULT, which X.690 11.5 forbids under DER (row
    ``dk.critical-default``). With ``der=True`` it raises `CertificateError` with rule
    ``default-encoded``; ``finding(rule, message)``, when given, is called instead and decides (it is
    how `parse_certificate` turns the refusal into a defect under ``lenient_values``). ``der=False``
    reads it as BER does, as non-critical.
    """
    if node.tag != _SEQUENCE:
        raise CertificateError(f"an Extensions list is a SEQUENCE, found tag {node.tag!r}")
    out: list[Extension] = []
    for child in node.children:
        if child.tag != _SEQUENCE:
            raise CertificateError(f"an Extension is a SEQUENCE, found tag {child.tag!r}")
        if len(child.children) not in (2, 3):
            raise CertificateError(
                f"an Extension has two or three fields, found {len(child.children)}"
            )
        oid_node = child.children[0]
        if oid_node.tag != _OID or oid_node.payload is None:
            raise CertificateError(f"an extension id is an OID, found tag {oid_node.tag!r}")
        value_node = child.children[1]
        critical = False
        if len(child.children) == 3:
            flag = child.children[1]
            if flag.tag != _BOOLEAN or flag.payload not in (b"\xff", b"\x00"):
                raise CertificateError("an extension's critical flag is a canonical BOOLEAN")
            critical = flag.payload == b"\xff"
            if not critical:
                message = (
                    "an extension's critical flag is DEFAULT FALSE and DER omits it (X.690 11.5)"
                )
                if finding is not None:
                    finding("default-encoded", message)
                elif der:
                    raise CertificateError(message, rule="default-encoded")
            value_node = child.children[2]
        if value_node.tag != _OCTET_STRING or value_node.payload is None:
            raise CertificateError(
                f"an extension value is an OCTET STRING, found tag {value_node.tag!r}"
            )
        out.append(
            Extension(
                oid=decode_oid(oid_node.payload),
                critical=critical,
                value=value_node.payload,
                raw=child.raw,
            )
        )
    return tuple(out)
