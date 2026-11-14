"""DER primitives: every function returns one complete TLV, canonical by construction.

The decoder's job is to tolerate and to name what it refuses. The encoder's is the opposite: it has
no tolerance to offer, because the bytes it returns are what somebody else will verify a signature
over. So each function here either produces the one encoding X.690 §11 and §10 allow for the value
or raises `BuildError` naming the rule it would have broken. Nothing is clamped, padded or
"tidied": a BIT STRING whose unused bits are not zero is refused rather than masked, because a
caller who passed those bits meant something by them.

What this module does *not* know is any schema. `sequence` takes already-encoded children and does not
check what they are; whether a `TBSCertificate` has its fields in the right order is the job of
`certificate.py`. The primitives guarantee that each *element* is canonical DER and that the two
constructions with an ordering rule (SET OF) are ordered.

Three rules from X.690 worth knowing before reading the code, each read from Rec. ITU-T X.690
(02/2021) rather than recalled:

* **§8.3.2 / §8.3.3, INTEGER.** Two's complement in the fewest octets. The size is computed from the
  magnitude of the value (``~value`` for a negative one), which is why ``-128`` takes one octet and
  ``128`` takes two. Sizing a negative number from ``value.bit_length()`` gives ``FF 80`` for -128,
  a non-minimal encoding, and is the obvious way to get it wrong.
* **§11.5, DEFAULT.** "The encoding of a set value or sequence value shall not include an encoding
  for any component value which is equal to its default value." `default` is the one helper that
  makes that a call rather than an `if` the caller can forget.
* **§11.6, SET OF.** Components in ascending order of their encodings, "compared as octet strings
  with the shorter components being padded at their trailing end with 0-octets". TLV encodings are
  prefix-free, so no component is a proper prefix of another and the padded comparison and plain
  bytewise comparison order any real SET OF identically. `set_of` still pads, so the code says what
  the clause says.
"""

from __future__ import annotations

import datetime
from collections.abc import Callable, Iterable

from ..der import PRINTABLE_ALPHABET
from ..errors import Asn1Error, BuildError
from ..length import decode_length, encode_length
from ..node import decode
from ..oid import encode_oid, parse_oid_string
from ..tag import Tag, TagClass, decode_tag, encode_tag
from ..time import encode_generalized_time, encode_utc_time, time_tag_for

__all__ = [
    "bit_string",
    "bmp_string",
    "boolean",
    "default",
    "enumerated",
    "explicit",
    "generalized_time",
    "generalized_time_fraction",
    "ia5_string",
    "implicit",
    "integer",
    "named_bit_string",
    "null",
    "numeric_string",
    "object_identifier",
    "octet_string",
    "printable_string",
    "raw",
    "sequence",
    "set_by_tag",
    "set_of",
    "time",
    "tlv",
    "utc_time",
    "utf8_string",
    "visible_string",
]

_UNIVERSAL = TagClass.universal


def _tag(number: int, *, constructed: bool = False) -> Tag:
    return Tag(number, constructed, _UNIVERSAL)


def tlv(tag: Tag, content: bytes) -> bytes:
    """Identifier, definite minimal length, content. The one place those three are joined."""
    if not isinstance(tag, Tag):
        raise TypeError(f"tag must be a Tag, got {type(tag).__name__}")
    if not isinstance(content, bytes | bytearray | memoryview):
        raise TypeError(f"content must be bytes, got {type(content).__name__}")
    return encode_tag(tag) + encode_length(len(content)) + bytes(content)


def raw(encoded: bytes) -> bytes:
    """Admit bytes the caller already holds, after checking they are exactly one TLV.

    The escape hatch, and the only one: it exists so a test can hand the builder a value the
    builder would refuse to make (a non-minimal INTEGER, an unsorted SET OF) and see what a reader does
    with it. The framing is checked as BER, the canonicality is not, and that is the whole point -
    so nothing built from `raw` carries a guarantee of DER, and the name says so.
    """
    if not isinstance(encoded, bytes | bytearray | memoryview):
        raise TypeError(f"raw needs bytes, got {type(encoded).__name__}")
    data = bytes(encoded)
    try:
        _, end = decode(data)
    except Asn1Error as exc:
        raise BuildError(
            f"raw bytes are not one well-framed TLV: {exc}", rule="raw-framing"
        ) from exc
    if end != len(data):
        raise BuildError(
            f"raw bytes carry {len(data) - end} octets after the first TLV", rule="raw-framing"
        )
    return data


def boolean(value: bool) -> bytes:
    """``01 01 FF`` or ``01 01 00`` (X.690 §11.1). Whether FALSE may appear is the schema's call:
    see `default`."""
    if not isinstance(value, bool):
        raise TypeError(f"boolean needs a bool, got {type(value).__name__}")
    return tlv(_tag(1), b"\xff" if value else b"\x00")


def integer(value: int) -> bytes:
    """Minimal two's complement (X.690 §8.3.2, §8.3.3)."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"integer needs an int, got {type(value).__name__}")
    magnitude = value if value >= 0 else ~value
    size = (magnitude.bit_length() + 8) // 8
    return tlv(_tag(2), value.to_bytes(size, "big", signed=True))


def enumerated(value: int) -> bytes:
    """ENUMERATED: the same contents as INTEGER under universal tag 10 (X.690 §8.4)."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"enumerated needs an int, got {type(value).__name__}")
    magnitude = value if value >= 0 else ~value
    size = (magnitude.bit_length() + 8) // 8
    return tlv(_tag(10), value.to_bytes(size, "big", signed=True))


def null() -> bytes:
    return tlv(_tag(5), b"")


def object_identifier(arcs: str | tuple[int, ...] | list[int]) -> bytes:
    """An OID from a dotted string or from arcs; the arc rules are `encode_oid`'s."""
    if isinstance(arcs, str):
        try:
            arcs = parse_oid_string(arcs)
        except (ValueError, Asn1Error) as exc:
            raise BuildError(f"not an object identifier: {exc}", rule="oid") from exc
    try:
        content = encode_oid(arcs)
    except (ValueError, TypeError, Asn1Error) as exc:
        raise BuildError(f"not an object identifier: {exc}", rule="oid") from exc
    return tlv(_tag(6), content)


def octet_string(data: bytes) -> bytes:
    """Always the primitive form (X.690 §10.2)."""
    if not isinstance(data, bytes | bytearray | memoryview):
        raise TypeError(f"octet_string needs bytes, got {type(data).__name__}")
    return tlv(_tag(4), bytes(data))


def bit_string(data: bytes, unused: int = 0) -> bytes:
    """A BIT STRING of ``len(data) * 8 - unused`` bits.

    The unused bits must be zero (X.690 §11.2.1) and are refused, not cleared, when they are not.
    A string with ``unused`` set needs at least one data octet to have unused bits in.
    """
    if not isinstance(data, bytes | bytearray | memoryview):
        raise TypeError(f"bit_string needs bytes, got {type(data).__name__}")
    body = bytes(data)
    if not isinstance(unused, int) or isinstance(unused, bool):
        raise TypeError("unused must be an int")
    if not 0 <= unused <= 7:
        raise BuildError(f"a BIT STRING has 0 to 7 unused bits, not {unused}", rule="bit-string")
    if unused and not body:
        raise BuildError("unused bits declared with no data octet", rule="bit-string")
    if unused and body[-1] & ((1 << unused) - 1):
        raise BuildError(
            "the unused bits of a BIT STRING must be zero (X.690 11.2.1)", rule="bit-string"
        )
    return tlv(_tag(3), bytes([unused]) + body)


def named_bit_string(positions: Iterable[int]) -> bytes:
    """A BIT STRING defined with a named bit list, encoded as X.690 §11.2.2 requires.

    ``positions`` are the bit numbers that are 1 (bit 0 is the most significant bit of the first
    octet, X.680 §22.2). Trailing zero bits are removed and the unused count says how many are left
    in the last octet; "NOTE 2" of §11.2.2 settles the empty value as ``03 01 00``, which is what
    comes back for no positions. Whether an empty value is *meaningful* (KeyUsage says it is not) is
    the caller's rule, not this one.
    """
    wanted = sorted(set(positions))
    for position in wanted:
        if not isinstance(position, int) or isinstance(position, bool) or position < 0:
            raise BuildError(f"bit positions are non-negative integers, got {position!r}")
    if not wanted:
        return tlv(_tag(3), b"\x00")
    length = wanted[-1] + 1
    data = bytearray((length + 7) // 8)
    for position in wanted:
        data[position // 8] |= 0x80 >> (position % 8)
    unused = len(data) * 8 - length
    return tlv(_tag(3), bytes([unused]) + bytes(data))


def _string(
    number: int,
    text: str,
    *,
    codec: str,
    kind: str,
    check: Callable[[str], str | None] | None = None,
) -> bytes:
    if not isinstance(text, str):
        raise TypeError(f"{kind} needs a str, got {type(text).__name__}")
    if check is not None:
        problem = check(text)
        if problem:
            raise BuildError(f"{kind}: {problem}", rule=f"{kind.lower()}-alphabet")
    try:
        content = text.encode(codec)
    except UnicodeEncodeError as exc:
        raise BuildError(
            f"{kind}: {exc.reason} at position {exc.start}", rule="string-encoding"
        ) from exc
    return tlv(_tag(number), content)


def utf8_string(text: str) -> bytes:
    """UTF8String. Lone surrogates have no UTF-8 form and are refused."""
    return _string(12, text, codec="utf-8", kind="UTF8String")


def printable_string(text: str) -> bytes:
    """PrintableString, alphabet of X.680 §41.4 Table 10 (the same set the strict reader enforces)."""

    def check(value: str) -> str | None:
        bad = sorted({c for c in value if c not in PRINTABLE_ALPHABET})
        if bad:
            return "characters outside Table 10: " + " ".join(f"U+{ord(c):04X}" for c in bad)
        return None

    return _string(19, text, codec="ascii", kind="PrintableString", check=check)


def ia5_string(text: str) -> bytes:
    """IA5String: the 128 characters of the International Alphabet No. 5 (X.680 §41.4 Table 8)."""

    def check(value: str) -> str | None:
        bad = sorted({c for c in value if ord(c) > 0x7F})
        if bad:
            return "non-ASCII characters: " + " ".join(f"U+{ord(c):04X}" for c in bad)
        return None

    return _string(22, text, codec="ascii", kind="IA5String", check=check)


def numeric_string(text: str) -> bytes:
    """NumericString: digits and SPACE."""

    def check(value: str) -> str | None:
        bad = sorted({c for c in value if c not in "0123456789 "})
        if bad:
            return "characters other than digits and space: " + " ".join(
                f"U+{ord(c):04X}" for c in bad
            )
        return None

    return _string(18, text, codec="ascii", kind="NumericString", check=check)


def visible_string(text: str) -> bytes:
    """VisibleString: the printing ASCII characters and SPACE (0x20 to 0x7E)."""

    def check(value: str) -> str | None:
        bad = sorted({c for c in value if not 0x20 <= ord(c) <= 0x7E})
        if bad:
            return "characters outside 0x20-0x7E: " + " ".join(f"U+{ord(c):04X}" for c in bad)
        return None

    return _string(26, text, codec="ascii", kind="VisibleString", check=check)


def bmp_string(text: str) -> bytes:
    """BMPString: UTF-16BE restricted to the Basic Multilingual Plane, so no surrogate pairs."""

    def check(value: str) -> str | None:
        bad = sorted({c for c in value if ord(c) > 0xFFFF})
        if bad:
            return "characters beyond the Basic Multilingual Plane: " + " ".join(
                f"U+{ord(c):04X}" for c in bad
            )
        return None

    return _string(30, text, codec="utf-16-be", kind="BMPString", check=check)


def utc_time(value: datetime.datetime) -> bytes:
    """UTCTime ``YYMMDDHHMMSSZ`` (X.690 §11.8, RFC 5280 §4.1.2.5.1); the year must fit its window."""
    try:
        return tlv(_tag(23), encode_utc_time(value))
    except (ValueError, TypeError) as exc:
        raise BuildError(str(exc), rule="time") from exc


def generalized_time(value: datetime.datetime) -> bytes:
    """GeneralizedTime ``YYYYMMDDHHMMSSZ`` with seconds and no fraction (X.690 §11.7)."""
    try:
        return tlv(_tag(24), encode_generalized_time(value))
    except (ValueError, TypeError) as exc:
        raise BuildError(str(exc), rule="time") from exc


def generalized_time_fraction(value: datetime.datetime) -> bytes:
    """GeneralizedTime with the fraction of a second the datetime carries, in its one DER form.

    For the places outside a certificate that allow sub-second precision, such as RFC 3161
    ``TSTInfo.genTime`` (RFC 3161 2.4.2: the syntax "can include fraction-of-second details" without
    the RFC 5280 restriction). `generalized_time` keeps refusing a fraction, because RFC 5280
    4.1.2.5.2 says certificate GeneralizedTime "MUST NOT include fractional seconds".

    The DER rules, Rec. ITU-T X.690 (02/2021) §11.7.1-11.7.4: the encoding ends in "Z", the seconds
    element is always present, the decimal point is ".", and "the fractional-seconds elements, if
    present, shall omit all trailing zeros; if the elements correspond to 0, they shall be wholly
    omitted, and the decimal point element also shall be omitted" (§11.7.3). So a datetime with no
    microseconds encodes exactly as `generalized_time` does. Precision is the datetime's: at most six
    fraction digits.
    """
    if not isinstance(value, datetime.datetime):
        raise TypeError(f"GeneralizedTime needs a datetime, got {type(value).__name__}")
    if value.tzinfo is None:
        raise BuildError(
            "GeneralizedTime: a naive datetime has no offset to guess; make it aware first",
            rule="time",
        )
    moment = value.astimezone(datetime.UTC)
    whole = generalized_time(moment.replace(microsecond=0))
    fraction = f"{moment.microsecond:06d}".rstrip("0")
    if not fraction:
        return whole
    stamp = whole[2:-1] + b"." + fraction.encode("ascii") + b"Z"
    return tlv(_tag(24), stamp)


def time(value: datetime.datetime) -> bytes:
    """The `Time` CHOICE of RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050."""
    try:
        number = time_tag_for(value)
    except (ValueError, TypeError) as exc:
        raise BuildError(str(exc), rule="time") from exc
    return utc_time(value) if number == 23 else generalized_time(value)


def _parts(items: Iterable[bytes | None]) -> list[bytes]:
    parts: list[bytes] = []
    for item in items:
        if item is None:
            continue
        if not isinstance(item, bytes | bytearray | memoryview):
            raise TypeError(
                f"a constructed value is built from encoded bytes, got {type(item).__name__}"
            )
        parts.append(bytes(item))
    return parts


def sequence(*items: bytes | None) -> bytes:
    """A SEQUENCE (or SEQUENCE OF) of already-encoded children, skipping ``None``.

    Skipping ``None`` is what lets an OPTIONAL field be written in place: ``sequence(a, b if x
    else None, c)``. It is the only inference made about the children.
    """
    return tlv(_tag(16, constructed=True), b"".join(_parts(items)))


def set_of(*items: bytes) -> bytes:
    """A SET OF, with the components in DER order (X.690 §11.6)."""
    parts = _parts(items)
    width = max((len(part) for part in parts), default=0)
    parts.sort(key=lambda part: part.ljust(width, b"\x00"))
    return tlv(_tag(17, constructed=True), b"".join(parts))


def set_by_tag(*items: bytes) -> bytes:
    """A SET (not a SET OF): components in the canonical order of their tags.

    X.690 (02/2021) 10.3: "The encodings of the component values of a set value shall appear in an
    order determined by their tags as specified in 8.6 of Rec. ITU-T X.680": universal class first,
    then application, then context-specific, then private, and within a class ascending tag number.
    The order is of the outermost tag, so the constructed bit and the length play no part, and a
    high tag number is compared as a number. (`set_of` is the other rule, 11.6: by encoding.) The
    components of a SET have distinct tags; two with one tag are refused. For an untagged CHOICE
    component the tag is that of the alternative being encoded (10.3 NOTE), which is what the
    encoded bytes carry.
    """
    parts = _parts(items)
    keyed: list[tuple[tuple[int, int], bytes]] = []
    seen: set[tuple[int, int]] = set()
    for part in parts:
        try:
            node, end = decode(part)
        except Asn1Error as exc:
            raise BuildError(
                f"a SET component is not one well-framed TLV: {exc}", rule="raw-framing"
            ) from exc
        if end != len(part):
            raise BuildError("a SET component carries octets after its TLV", rule="raw-framing")
        tag = node.tag
        key = (int(tag.tag_class), tag.number)
        if key in seen:
            raise BuildError(
                f"two SET components carry the tag {tag!r}; a SET's tags are distinct",
                rule="set-duplicate-tag",
            )
        seen.add(key)
        keyed.append((key, part))
    keyed.sort(key=lambda entry: entry[0])
    return tlv(_tag(17, constructed=True), b"".join(part for _, part in keyed))


def explicit(number: int, content: bytes, *, tag_class: TagClass = TagClass.context) -> bytes:
    """``[number] EXPLICIT`` around one already-encoded value: a constructed wrapper."""
    if not isinstance(content, bytes | bytearray | memoryview):
        raise TypeError(f"explicit wraps encoded bytes, got {type(content).__name__}")
    return tlv(Tag(number, True, tag_class), bytes(content))


def implicit(number: int, encoded: bytes, *, tag_class: TagClass = TagClass.context) -> bytes:
    """``[number] IMPLICIT``: the same value with its identifier replaced.

    The constructed bit is the original's: tagging an INTEGER yields a primitive ``[n]``, tagging
    a SEQUENCE a constructed one. A CHOICE must not be passed here (X.680 §31.2.9 makes tagging a
    CHOICE explicit whatever the module's default); the builder cannot tell a CHOICE from the
    alternative it holds, so that is the caller's to know.
    """
    data = raw(encoded)
    try:
        node, _ = decode(data, der=True)
    except Asn1Error as exc:
        raise BuildError(f"only canonical DER can be re-tagged: {exc}", rule="implicit") from exc
    _, start = decode_tag(data)
    _, body = decode_length(data, start)
    return tlv(Tag(number, node.tag.constructed, tag_class), data[body:])


def default[T](value: T, default_value: T, encode: Callable[[T], bytes]) -> bytes | None:
    """``None`` when ``value`` equals its DEFAULT (X.690 §11.5), the encoding otherwise.

    The check is ``==``, so ``False`` against a ``DEFAULT FALSE`` and ``0`` against a ``DEFAULT 0``
    both vanish. Pass the result straight into `sequence`.
    """
    if value == default_value:
        return None
    return encode(value)
