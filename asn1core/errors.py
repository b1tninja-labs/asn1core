"""The exception hierarchy, and why the distinctions exist.

A parser for untrusted bytes has to answer three different questions, and collapsing them is
how callers end up guessing:

* **TruncatedError** - the buffer ended before the encoding did. Nothing is wrong with the
  document's *rules*, only with its length.
* **DerViolation** - the encoding is legal BER but not legal DER. The bytes are meaningful;
  they are merely not canonical. This is a policy answer, not a parse failure, which is why
  it is not a subclass of TruncatedError.
* **DecodeError** - the encoding breaks X.690 itself: a reserved length form, a non-minimal
  tag number, a universal tag with no defined content.

`IndexError`, `struct.error` and `UnicodeDecodeError` are deliberately **not** in this
hierarchy: the corpus rule is that they never escape the decoder, and the truncation tests
assert exactly that. Every one of them is a base `Exception` leak that turns a bounds check
into whatever the interpreter happened to notice.
"""

from __future__ import annotations


class Asn1Error(Exception):
    """Base for every error this package raises."""


class DecodeError(Asn1Error):
    """The byte stream is not valid BER at all.

    ``offset`` is the position the decoder was at when it gave up, which is the one piece of
    diagnostic information that makes a hostile-input bug report actionable. It is the offset
    *within the buffer passed in*, not within any parent object.
    """

    def __init__(self, message: str, *, offset: int | None = None) -> None:
        super().__init__(message if offset is None else f"{message} (at offset {offset})")
        self.offset = offset


class TruncatedError(DecodeError):
    """The buffer ended before the encoding did."""


class DepthExceeded(DecodeError):
    """Nesting passed the decoder's limit.

    Raised instead of letting the interpreter exhaust its stack: a parser reachable from the
    network must not turn a small packet into a crash, and RecursionError is not this
    package's error to leak.
    """


class NodeLimitExceeded(DecodeError):
    """The document holds more objects than the decoder's node-count limit allows.

    A SEQUENCE of a million INTEGERs is three megabytes and seven seconds; the cap turns that into a
    prompt, named refusal. Raise it with ``Limits(max_nodes=...)`` for a legitimately large CRL.
    """


class CertificateError(DecodeError):
    """Well-formed ASN.1, but not the structure RFC 5280 describes.

    Kept distinct from `DerViolation`, which means "legal BER, forbidden spelling", and from
    `TruncatedError`, which means "the buffer ran out". A project caching keys by public key
    needs all three apart: one is a document to reject, one is a document to store as-is, and
    one is an attack to log.

    ``rule`` names the finding where the refusal has a stable name (``default-encoded``,
    ``spki-shape``, ...), in the same vocabulary ``der_violations`` uses; it is None for the
    older, unnamed structural refusals.
    """

    def __init__(self, message: str, *, offset: int | None = None, rule: str | None = None) -> None:
        super().__init__(message if rule is None else f"{message} [{rule}]", offset=offset)
        self.rule = rule


class DerViolation(Asn1Error):
    """Legal BER that DER forbids: non-minimal length or integer, indefinite length,
    non-zero unused bits, an out-of-order SET OF, and so on.

    Carries the rule name so a caller can log *which* restriction was hit rather than
    "parse failed" - the difference between a diagnosable rejection and a mystery.
    """

    def __init__(self, message: str, *, rule: str | None = None, offset: int | None = None) -> None:
        suffix = "" if rule is None else f" [{rule}]"
        if offset is not None:
            suffix += f" (at offset {offset})"
        super().__init__(f"{message}{suffix}")
        self.rule = rule
        self.offset = offset


class RestrictionViolation(DecodeError):
    """Legal BER that the caller's protocol forbids (`BerRestrictions`).

    RFC 3417 section 8 refuses the indefinite length and the constructed form of simple types in SNMP;
    RFC 4511 section 5.1 does the same for LDAP. Neither restriction is X.690's, so this is not a
    `DerViolation`; it is a `DecodeError` because the protocol defines such a message as malformed.
    ``rule`` uses the `DerViolation` vocabulary (``indefinite-length``, ``constructed-string``).
    """

    def __init__(self, message: str, *, rule: str, offset: int | None = None) -> None:
        super().__init__(f"{message} [{rule}]", offset=offset)
        self.rule = rule


class BuildError(Asn1Error):
    """The builder was asked for something it will not encode.

    The encoder's counterpart of `DerViolation`: where the decoder names the rule a document
    breaks, this names the rule the *requested* document would break, so a caller that fed it a
    BIT STRING with a stray unused bit learns that, not "invalid argument". It is raised for values
    that have no canonical DER (non-zero unused bits, a PrintableString with an underscore) and for
    profile rules the caller asked to have enforced (RFC 5280's 20-octet serial number). A wrong
    *type* is a ``TypeError``, as elsewhere in the package.

    ``rule`` is a stable lowercase name, in the vocabulary of `DerViolation.rule` where the same
    rule is checked on the reading side.
    """

    def __init__(self, message: str, *, rule: str | None = None) -> None:
        super().__init__(message if rule is None else f"{message} [{rule}]")
        self.rule = rule


class StringPrepError(Asn1Error):
    """A string the RFC 4518 profile refuses at its Prohibit step (§2.4).

    Not a `DecodeError`: the bytes decoded fine, and the document is intact. What failed is a
    matching rule, which is why this does not inherit from the parse-error branch - a caller
    inventorying certificates must still be able to read a name that no comparison rule will accept.

    ``issues`` carries one description per refused code point, in the order they appear, so the
    caller can report every problem instead of only the first.
    """

    def __init__(self, message: str, *, issues: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.issues = issues


class ArmourError(DecodeError):
    """The RFC 7468 container is malformed: no matching boundary, base64 outside its alphabet, padding in the
    middle of a line, a label that opens one block and closes another.

    It is a `DecodeError` and not a `DerViolation` because nothing here is a question of canonical spelling -
    the payload is not even looked at. The distinction is the whole point of keeping the container separate: a
    document whose *armour* is broken may still hold perfect DER, and a document whose armour is beautiful may
    hold garbage. A caller triaging a trust store needs to know which of the two failed, because only one of
    them is evidence about the certificate.
    """
