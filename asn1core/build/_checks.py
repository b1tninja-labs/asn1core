"""Checks shared by the certificate, CRL and request builders: given an encoded field, is it one?

Each takes bytes the caller built (or took from elsewhere) and either returns or raises
`BuildError`. They exist so that a malformed `AlgorithmIdentifier` or a `Name` that is not a SEQUENCE
is refused where it enters the builder, not discovered when a reader chokes on the finished
document.
"""

from __future__ import annotations

import datetime

from ..der import validate_der
from ..errors import Asn1Error, BuildError
from ..node import decode
from ..tag import Tag, TagClass
from ..time import check_generalized_time, check_utc_time
from .names import Profile
from .primitives import time

SEQUENCE = Tag(16, True, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)


def check_algorithm(encoded: bytes, what: str) -> None:
    """``AlgorithmIdentifier``: one canonical SEQUENCE of an OID and at most one parameters element."""
    try:
        node, end = decode(encoded, der=True)
    except Asn1Error as exc:
        raise BuildError(
            f"{what} is not canonical DER: {exc}", rule="algorithm-identifier"
        ) from exc
    if end != len(encoded) or node.tag != SEQUENCE or not node.children:
        raise BuildError(f"{what} is a SEQUENCE starting with an OID", rule="algorithm-identifier")
    if node.children[0].tag != _OID or len(node.children) > 2:
        raise BuildError(
            f"{what} is a SEQUENCE of an OID and optional parameters", rule="algorithm-identifier"
        )


def check_der_element(encoded: bytes, what: str, tag: Tag) -> None:
    """One canonical DER element carrying ``tag``."""
    try:
        node = validate_der(encoded)
    except Asn1Error as exc:
        raise BuildError(f"{what} is not one canonical DER element: {exc}", rule="not-der") from exc
    if node.tag != tag:
        raise BuildError(f"{what} should carry tag {tag!r}, found {node.tag!r}", rule="wrong-tag")


def encode_time(value: datetime.datetime | bytes, what: str, profile: Profile) -> bytes:
    """A `Time`: a datetime encoded per RFC 5280 4.1.2.5, or pre-encoded bytes checked against it.

    Under ``profile="rfc5280"`` a pre-encoded value must also use the right choice for its year
    ("through the year 2049 as UTCTime ... 2050 or later as GeneralizedTime"); under ``"der"`` any
    canonical Time is accepted.
    """
    if isinstance(value, datetime.datetime):
        return time(value)
    try:
        node = validate_der(value)
    except Asn1Error as exc:
        raise BuildError(f"{what} is not canonical DER: {exc}", rule="not-der") from exc
    if node.tag.tag_class is not TagClass.universal or node.tag.number not in (23, 24):
        raise BuildError(f"{what} is a Time: UTCTime or GeneralizedTime", rule="wrong-tag")
    if profile == "rfc5280":
        content = node.payload or b""
        moment = (
            check_utc_time(content) if node.tag.number == 23 else check_generalized_time(content)
        )
        expected = 23 if moment.year < 2050 else 24
        if node.tag.number != expected:
            raise BuildError(
                f"{what}: dates through 2049 are UTCTime and 2050 or later GeneralizedTime "
                "(RFC 5280 4.1.2.5)",
                rule="time-choice",
            )
    return value
