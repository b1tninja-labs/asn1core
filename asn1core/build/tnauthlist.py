"""The TN Authorization List extension (RFC 8226 section 9, Appendix A), the builder for `parse_tn_auth_list`.

``id-pe-TNAuthList ::= { id-pe 26 }`` (1.3.6.1.5.5.7.1.26) carries ``TNAuthorizationList ::= SEQUENCE
SIZE (1..MAX) OF TNEntry``, ``TNEntry ::= CHOICE { spc [0] ServiceProviderCode, range [1]
TelephoneNumberRange, one [2] TelephoneNumber }``. The module of Appendix A is DEFINITIONS EXPLICIT TAGS,
so each alternative is a *constructed* context wrapper around its universal IA5String or SEQUENCE
(``a0 06 16 04 ...`` for an spc), never the primitive implicit spelling. RFC 9118 updates RFC 8226 for the
JWT claim constraints and leaves this syntax alone.

Rules, each from section 9:

* The extension is "non-critical" (paragraph 1), recorded as the ``mandate`` as for the RFC 5280 extensions
  that state a flag, so `tbs_certificate` refuses ``critical=True`` under ``profile="rfc5280"``.
* ``SIZE (1..MAX)``: a list needs at least one entry (rule ``tn-empty-list``).
* ``TelephoneNumber ::= IA5String (SIZE (1..15)) (FROM ("0123456789#*"))`` (rule ``tn-number``).
  ``ServiceProviderCode ::= IA5String`` has no stated bound, so only IA5String is enforced.
* ``count INTEGER (2..MAX)`` (rule ``tn-count``), a syntax constraint refused under every profile.
* Paragraph 14: "count MUST NOT make the number increase in length", formally ``TelephoneNumber + count
  MUST be less than 10^D`` for a start of length D, and only for a start without ``*`` or ``#`` ("the count
  field is only applicable to start fields whose values do not include '*' or '#'"). The rule binds the
  CA, so ``profile="rfc5280"`` (the default) refuses it (rule ``tn-range-lengthens``) and
  ``profile="der"`` writes it, so a validator's refusal can be tested; the reader reports the same
  condition as ``TelephoneNumberRange.lengthens``.

A `tn_auth_list` takes the entries as already-encoded bytes and re-reads them with the reader, so an
entry assembled outside this module is held to the same rules (rule ``tn-entry`` when it is not one
TNEntry).
"""

from __future__ import annotations

from ..errors import Asn1Error, BuildError
from ..extensions import (
    ID_PE_TN_AUTH_LIST,
    ExtensionError,
    TelephoneNumberRange,
    TnEntry,
    parse_tn_auth_list,
)
from .extensions import ExtensionSpec, _typed
from .names import Profile, check_profile
from .primitives import explicit, ia5_string, integer, sequence

__all__ = ["ID_PE_TN_AUTH_LIST", "tn_auth_list", "tn_one", "tn_range", "tn_spc"]

_ALPHABET = frozenset("0123456789#*")


def _number(text: object, what: str) -> str:
    if not isinstance(text, str):
        raise TypeError(f"{what} is a str, got {type(text).__name__}")
    if not 1 <= len(text) <= 15:
        raise BuildError(
            f"{what} is IA5String (SIZE (1..15)), got {len(text)} character(s) (RFC 8226 section 9)",
            rule="tn-number",
        )
    if not set(text) <= _ALPHABET:
        raise BuildError(
            f'{what} is FROM ("0123456789#*"), got {text!r} (RFC 8226 section 9)',
            rule="tn-number",
        )
    return text


def _lengthens(start: str, count: int) -> bool:
    # RFC 8226 section 9 paragraph 14: TelephoneNumber + count MUST be less than 10^D.
    return bool(int(start) + count >= 10 ** len(start))


def tn_spc(code: str) -> bytes:
    """``spc [0] ServiceProviderCode``: an OCN, SPID or other identifier, as ``[0] { IA5String }``."""
    if not isinstance(code, str):
        raise TypeError(f"a ServiceProviderCode is a str, got {type(code).__name__}")
    return explicit(0, ia5_string(code))


def tn_one(number: str) -> bytes:
    """``one [2] TelephoneNumber``: a single number, as ``[2] { IA5String }``."""
    return explicit(2, ia5_string(_number(number, "TelephoneNumber")))


def tn_range(start: str, count: int, *, profile: Profile = "rfc5280") -> bytes:
    """``range [1] TelephoneNumberRange``: ``[1] { SEQUENCE { start TelephoneNumber, count INTEGER }}``.

    ``count`` is ``INTEGER (2..MAX)``. Under ``profile="rfc5280"`` a start without ``*`` or ``#`` whose
    ``start + count`` reaches ``10**len(start)`` is refused, as section 9 paragraph 14 requires of the CA;
    ``profile="der"`` writes it.
    """
    check_profile(profile)
    text = _number(start, "TelephoneNumberRange.start")
    if not isinstance(count, int) or isinstance(count, bool):
        raise TypeError(f"count is an int, got {type(count).__name__}")
    if count < 2:
        raise BuildError(
            f"TelephoneNumberRange.count is INTEGER (2..MAX), got {count} (RFC 8226 section 9)",
            rule="tn-count",
        )
    if profile == "rfc5280" and "*" not in text and "#" not in text and _lengthens(text, count):
        raise BuildError(
            f"count {count} would make {text!r} longer than {len(text)} digits; "
            "TelephoneNumber + count MUST be less than 10^D (RFC 8226 section 9 paragraph 14)",
            rule="tn-range-lengthens",
        )
    return explicit(1, sequence(ia5_string(text), integer(count)))


def tn_auth_list(
    *entries: bytes, critical: bool | None = None, profile: Profile = "rfc5280"
) -> ExtensionSpec:
    """``TNAuthorizationList ::= SEQUENCE SIZE (1..MAX) OF TNEntry`` as an extension (RFC 8226 section 9).

    ``entries`` are the results of `tn_spc`, `tn_range` and `tn_one`, in the order given. ``critical``
    ``None`` is the RFC's "non-critical". Each entry is re-read by `parse_tn_auth_list`, so bytes that are
    not one TNEntry are refused (``tn-entry``) and, under ``profile="rfc5280"``, so is a range whose count
    lengthens the number (``tn-range-lengthens``), whoever wrote it.
    """
    check_profile(profile)
    if not entries:
        raise BuildError(
            "TNAuthorizationList is SEQUENCE SIZE (1..MAX) OF TNEntry (RFC 8226 section 9)",
            rule="tn-empty-list",
        )
    for entry in entries:
        if not isinstance(entry, bytes | bytearray | memoryview):
            raise TypeError(f"an entry is encoded bytes, got {type(entry).__name__}")
        read = _read_one(bytes(entry))
        if profile == "rfc5280" and isinstance(read, TelephoneNumberRange) and read.lengthens:
            raise BuildError(
                f"count {read.count} would make {read.start!r} longer than "
                f"{len(read.start)} digits (RFC 8226 section 9 paragraph 14)",
                rule="tn-range-lengthens",
            )
    value = sequence(*(bytes(e) for e in entries))
    return _typed(ID_PE_TN_AUTH_LIST, value, critical, False, "non-critical")


def _read_one(entry: bytes) -> TnEntry:
    try:
        read = parse_tn_auth_list(sequence(entry))
    except (ExtensionError, Asn1Error) as exc:
        raise BuildError(f"not one TNEntry: {exc}", rule="tn-entry") from exc
    if len(read) != 1:
        raise BuildError("an entry is exactly one TNEntry", rule="tn-entry")
    return read[0]
