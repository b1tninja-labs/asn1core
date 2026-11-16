#!/usr/bin/env python3
"""Read trust anchors into an identity artifact: the certificate, its key, and how both were obtained.

This is the reader `trustatlas/PLAN.md`'s SDK table still owes: *"Read a PEM bundle, an NSS
`certdata.txt` object sequence and a Windows export into `(subject, SPKI, serial, validity)` **from
the stored bytes**"*. The armour half landed on 2026-11-05 as `dk.pem`; the `certdata.txt` half is
this file.

Why it lives here and not in `trustatlas`. That project's `AGENTS.md` allows no dependencies and
forbids a second, laxer PKI implementation, and naming a subject or an SPKI means parsing a DER
structure. So the collector that wants those fields asks this package for them. The join key a trust
map needs is **SPKI SHA-256**, because a root and its cross-signed twin share a key while being two
certificates — and joining cross-signs is the whole reason the map exists. `trustatlas`'s own tools
have to stop at certificate SHA-256 for exactly this reason; `ta.spki_key_identity` records the wait.

Three input shapes, one decoder:

* ``--pem PATH``          — RFC 7468 armour, read by `asn1core.pem.certificates`.
* ``--certdata PATH``     — Mozilla's PKCS #11 dump. The DER sits inside as `\\ooo` octal escapes;
  unescaping a text field is not parsing a certificate, and the bytes that come out are handed to
  `asn1core` like everyone else's. Nothing here reads ASN.1 on its own.
* ``--der-dir PATH``      — raw DER files, e.g. `collect_store.py --with-der`.

Every anchor is decoded strictly first: **DER** for the reportable fields, with a tolerant BER pass
kept as a fallback so one non-canonical document cannot silently vanish from a trust set. A refused
anchor is counted and named rather than dropped — the refusal is itself a finding, since real logs
have accepted certificates RFC 5280 forbids.

What this tool does **not** do: it verifies no signature, validates no path, and trusts nothing. It
reports what the bytes say they are. `pkix` decides what to make of that.

Run: ``python tools/collect_anchors.py --program curl --pem C:\\path\\cacert.pem --out out.json``
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asn1core import Asn1Error, Certificate, CertificateError, parse_certificate  # noqa: E402
from asn1core.errors import DerViolation  # noqa: E402 - the "legal BER, forbidden spelling" verdict
from asn1core.extensions import (  # noqa: E402
    parse_basic_constraints,
    parse_extended_key_usage,
    parse_key_usage,
)
from asn1core.pem import ArmourError  # noqa: E402
from asn1core.pem import certificates as armour_certificates  # noqa: E402

# A MULTILINE_OCTAL body is lines of `\ooo` groups; a single-line OCTAL is the same on one line. The
# first alternative is a well-formed escape, the second any *other* backslash so it can be refused by
# name instead of being skipped in silence.
_OCTAL_TOKEN = re.compile(rb"\\([0-7]{3})|(\\)")


def _now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


class OctalEscapeError(ValueError):
    """A `MULTILINE_OCTAL` body carries a backslash that is not a well-formed `\\ooo` escape.

    Kept distinct from the certificate errors because it says the *container* is not what this reader
    believes, before any DER is looked at — the same reason `asn1core` keeps `ArmourError` apart from
    `DerViolation`.
    """


def unescape_octal(block: bytes) -> bytes:
    r"""Decode a PKCS #11 `MULTILINE_OCTAL` body into the octets it escapes.

    Every `\ooo` group is one byte, exactly as `certdata.txt` writes them; line breaks between groups carry no
    value and are skipped. This is text unescaping, not DER parsing: what comes back is handed to `asn1core`,
    which remains the only decoder in this repository.

    **A newline must never sit between a backslash and its three digits.** The first version of this function
    joined an object's lines with `\n` before substituting, and because the digit class also matched a line
    break, `\` + newline + digit was consumed as one escape carrying the newline's own octet (0x0A). Measured
    on Mozilla's dump: GlobalSign Root CA decoded to 944 octets instead of its real 889, with 62 spurious
    `0x0A` bytes woven in — and every one of the 169 anchors then failed to parse. It is defect #5 in
    `PLAN.md` wearing a different hat: scanning for a byte pattern *inside* content rather than at object
    boundaries. So lines are concatenated here, not joined, and any leftover backslash raises rather than being
    skipped — inventing or dropping a byte would hand a wrong certificate to the trust set.

    How that newline got into an escape window at all is worth keeping, because it is not obvious and the fix
    depends on it. NSS's own `certdata.tl` writes a body as `\t\000\000...` — indented, with no space between
    the indentation and the first escape — and the shipped `certdata.txt` has that whitespace stripped. A
    reader must remove indentation before unescaping (see `parse_certdata`), and stripping is what moves the
    dump's 64-character wrapping off the four-character escape alignment, so a line break lands one to three
    characters *inside* an escape group. Concatenating without joining keeps every group whole regardless.
    """

    def _one(match: re.Match[bytes]) -> bytes:
        if match.group(2) is not None:
            raise OctalEscapeError(
                f"malformed octal escape at offset {match.start()}: "
                f"{block[match.start() : match.start() + 5]!r}"
            )
        return bytes((int(match.group(1), 8),))

    return _OCTAL_TOKEN.sub(_one, block)


def parse_certdata(text: str) -> tuple[list[tuple[str, bytes]], list[dict[str, Any]]]:
    """Every `CKA_VALUE` in a PKCS #11 dump, as (label, DER), plus what was refused.

    Each object opens with a CKA_LABEL and, for a certificate, carries a
    CKA_VALUE MULTILINE_OCTAL ... END block. Objects are keyed by that label, not by a separator:
    the dump writes its # Object marker once, inside its own comment header (measured: 1 occurrence
    against 341 labels), so it delimits nothing. Trust-only objects carry a label and no value --
    Mozilla's file holds 341 labels but 169 values, so 172 are trust bits naming a certificate
    elsewhere. Those are skipped here because there is no DER to name; collect_certdata.py in
    trustatlas reads the trust bits.

    A refusal is recorded with its reason instead of being dropped, so the caller can state how many
    anchors it could not read and why. Absence that cannot say which of several reasons it has is the
    failure mode the whole map exists to avoid.
    """
    out: list[tuple[str, bytes]] = []
    refused: list[dict[str, Any]] = []
    label: str | None = None
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        # Attribute lines sit at column 0 in a PKCS #11 dump; the leading-space guard keeps the
        # commented header ('#  CKA_LABEL ... (varies)') from being read as an attribute.
        if line.startswith("CKA_LABEL ") and not line[:1].isspace():
            # The dump quotes the label and prefixes UTF8/ASCII; take what is between the quotes.
            start = line.find('"')
            end = line.rfind('"')
            label = line[start + 1 : end] if start != -1 and end > start else None
        elif line[:9] == "CKA_VALUE" and not line[:1].isspace():
            # Exact prefix, not startswith: CKA_VALUE is a real attribute but CKA_LABEL_ID and
            # friends are not, and neither is the commented-out header line.
            body: list[str] = []
            if "MULTILINE_OCTAL" in line:
                index += 1
                while index < len(lines) and lines[index] != "END":
                    # lstrip, not strip, and never a join: NSS indents a body (`certdata.tl` emits
                    # `\t\000\000...`) and the indentation carries no value, but a trailing space could sit
                    # between a backslash and its digits — which is the byte-inventing bug this reader's own
                    # docstring records. Stripping only the front keeps each escape group whole on its line.
                    body.append(lines[index].lstrip())
                    index += 1
            else:
                # A one-line OCTAL value, which the format also permits.
                body.append(line.partition("OCTAL")[2].strip())
            # Concatenated, never joined with a newline: see unescape_octal's note on why an escape
            # must not be allowed to span a line break. latin-1 maps every byte to one code point and
            # back, so no octet of the escaped DER can be lost or invented by the round trip.
            try:
                der = unescape_octal("".join(body).encode("latin-1", "replace"))
            except OctalEscapeError as exc:
                refused.append({"label": label, "reason": f"octal escape: {exc}"})
                index += 1
                continue
            if not der:
                refused.append({"label": label, "reason": "CKA_VALUE decoded to zero octets"})
            else:
                out.append((label or "", der))
        index += 1
    return out, refused


# What a CA certificate's usage extensions say (row dk.anchors-usage). Section numbers are RFC 5280.
_BASIC_CONSTRAINTS = (2, 5, 29, 19)  # 4.2.1.9
_KEY_USAGE = (2, 5, 29, 15)  # 4.2.1.3
_EXTENDED_KEY_USAGE = (2, 5, 29, 37)  # 4.2.1.12

# 4.2.1.12 paragraphs 11 and 13-18. The serverAuth and clientAuth labels follow verified erratum 5802, which
# removes "WWW" (these purposes are used for servers and clients that are not web applications). Erratum
# 6414 only rewords which key-usage bits are consistent with serverAuth; this collector reports the two
# extensions and asserts no consistency between them, so it changes no output.
_PURPOSES: dict[tuple[int, ...], tuple[str, str]] = {
    (2, 5, 29, 37, 0): ("anyExtendedKeyUsage", "any extended key usage (4.2.1.12 paragraph 11)"),
    (1, 3, 6, 1, 5, 5, 7, 3, 1): ("serverAuth", "TLS server authentication"),
    (1, 3, 6, 1, 5, 5, 7, 3, 2): ("clientAuth", "TLS client authentication"),
    (1, 3, 6, 1, 5, 5, 7, 3, 3): ("codeSigning", "Signing of downloadable executable code"),
    (1, 3, 6, 1, 5, 5, 7, 3, 4): ("emailProtection", "Email protection"),
    (1, 3, 6, 1, 5, 5, 7, 3, 8): ("timeStamping", "Binding the hash of an object to a time"),
    (1, 3, 6, 1, 5, 5, 7, 3, 9): ("OCSPSigning", "Signing OCSP responses"),
}


def _dotted(arcs: tuple[int, ...]) -> str:
    return ".".join(str(arc) for arc in arcs)


def _render_basic_constraints(value: bytes) -> dict[str, Any]:
    decoded = parse_basic_constraints(value)
    return {"ca": decoded.ca, "path_len": decoded.path_len}


def _render_key_usage(value: bytes) -> dict[str, Any]:
    decoded = parse_key_usage(value)
    return {
        "bits": list(decoded.names),
        "unnamed_bits": sorted(bit for bit in decoded.bits if bit > 8),
    }


def _render_extended_key_usage(value: bytes) -> dict[str, Any]:
    purposes = parse_extended_key_usage(value)
    named = [_PURPOSES[arcs][0] for arcs in purposes if arcs in _PURPOSES]
    return {
        "oids": [_dotted(arcs) for arcs in purposes],
        "purposes": named,
        "any_extended_key_usage": (2, 5, 29, 37, 0) in purposes,
        "unrecognised": [_dotted(arcs) for arcs in purposes if arcs not in _PURPOSES],
        "labels": {
            _PURPOSES[arcs][0]: _PURPOSES[arcs][1] for arcs in purposes if arcs in _PURPOSES
        },
    }


def _extension_report(cert: Certificate, oid: tuple[int, ...], render: Any) -> dict[str, Any]:
    """One extension's presence, criticality and decoded value, or the reason it could not be read.

    ``status`` is ``absent``, ``ok``, ``duplicated`` (RFC 5280 4.2 paragraph 2 forbids it; every instance is
    listed, none is picked) or ``undecodable`` (the value is not that extension's structure). A duplicated
    or undecodable extension is reported, never dropped: a trust inventory that silently lost it would
    understate what a store holds.
    """
    found = [ext for ext in cert.extensions if ext.oid == oid]
    report: dict[str, Any] = {"present": bool(found), "critical": None, "count": len(found)}
    if not found:
        return {**report, "status": "absent"}

    def read(ext: Any) -> dict[str, Any]:
        try:
            return {"status": "ok", **render(ext.value)}
        except Asn1Error as exc:
            return {"status": "undecodable", "error": f"{type(exc).__name__}: {str(exc)[:120]}"}

    if len(found) == 1:
        return {**report, "critical": found[0].critical, **read(found[0])}
    instances = [{"critical": ext.critical, **read(ext)} for ext in found]
    for instance in instances:
        instance.pop("status", None)
    return {**report, "status": "duplicated", "instances": instances}


def _usage_extensions(cert: Certificate) -> dict[str, Any]:
    return {
        "basic_constraints": _extension_report(cert, _BASIC_CONSTRAINTS, _render_basic_constraints),
        "key_usage": _extension_report(cert, _KEY_USAGE, _render_key_usage),
        "extended_key_usage": _extension_report(
            cert, _EXTENDED_KEY_USAGE, _render_extended_key_usage
        ),
    }


def _read_certificate(der: bytes, *, strict_der: bool) -> Certificate:
    """`parse_certificate`, except that a repeated extension is kept and recorded instead of refused.

    A certificate whose only fault is a duplicated extension is still a certificate a store may trust, so it
    is read once more with ``lenient_values=True`` and the defect travels with the row (``defects``).
    """
    try:
        return parse_certificate(der, der=strict_der)
    except CertificateError as exc:
        if exc.rule != "duplicate-extension":
            raise
        return parse_certificate(der, der=strict_der, lenient_values=True)


def _identity(der: bytes, *, source: str, label: str | None) -> dict[str, Any]:
    """One anchor's identity from its stored DER, or a refusal record naming the reason.

    Strict DER first; on a `DerViolation` retry tolerantly and mark the row `non_canonical`. A document
    that fails both passes is refused with the error text. The SPKI digest is taken over **stored
    bytes** either way — hashing a re-encoding would give one key two identities, which is invariant I3
    and the reason this package exists.
    """
    flagged = False
    try:
        cert = _read_certificate(der, strict_der=True)
        spelling = "der"
    except DerViolation as first:
        # Legal BER, forbidden spelling. Keep it, but say so: a non-canonical anchor is still the key
        # it is, and silently dropping it would understate what a store trusts.
        try:
            cert = _read_certificate(der, strict_der=False)
        except Asn1Error as retry:
            return {
                "source": source,
                "label": label,
                "refused": f"{type(first).__name__} then {type(retry).__name__}: {str(retry)[:120]}",
            }
        spelling = "ber"
        flagged = True
    except Asn1Error as exc:
        return {
            "source": source,
            "label": label,
            "refused": f"{type(exc).__name__}: {str(exc)[:120]}",
        }

    return {
        "sha256": hashlib.sha256(der).hexdigest(),
        "spki_sha256": hashlib.sha256(cert.subject_public_key_info).hexdigest(),
        "subject": cert.subject.rfc4514(),
        "serial": str(cert.serial),
        "not_before": cert.validity.not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": cert.validity.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_alg_oid": ".".join(str(arc) for arc in cert.signature_algorithm),
        "der_octets": len(der),
        "encoding": spelling,
        "source": source,
        "label": label,
        "expired": cert.validity.not_after < datetime.datetime.now(datetime.UTC),
        "extensions": _usage_extensions(cert),
        **({"non_canonical": True} if flagged else {}),
        **(
            {"defects": [{"rule": d.rule, "message": d.message} for d in cert.defects]}
            if cert.defects
            else {}
        ),
    }


def _load_pem(path: pathlib.Path) -> tuple[list[tuple[str | None, bytes]], list[dict[str, Any]]]:
    """Armour to (label, DER). A container error refuses the whole file rather than a single block."""
    refused: list[dict[str, Any]] = []
    try:
        blocks = armour_certificates(path.read_bytes())
    except ArmourError as exc:
        refused.append({"label": None, "reason": f"armour: {type(exc).__name__}: {str(exc)[:120]}"})
        return [], refused
    return [(None, block.der) for block in blocks], refused


def _load_certdata(
    path: pathlib.Path,
) -> tuple[list[tuple[str | None, bytes]], list[dict[str, Any]]]:
    pairs, refused = parse_certdata(path.read_text(encoding="utf-8", errors="replace"))
    return [(label or None, der) for label, der in pairs], refused


def _load_der_dir(
    path: pathlib.Path,
) -> tuple[list[tuple[str | None, bytes]], list[dict[str, Any]]]:
    """Raw DER files; the filename stem is recorded as a label because it is an identifier, not a name."""
    return [(file.stem, file.read_bytes()) for file in sorted(path.glob("*.der"))], []


def _source_digest(kind: str, path: pathlib.Path, pairs: list[tuple[str, bytes]]) -> str:
    """The digest that stands for one input in the artifact's provenance.

    A file input is its own bytes. A directory input (``der-dir``) has no bytes of its own: reading it as
    a file raises PermissionError on Windows and IsADirectoryError elsewhere, which is what this used to
    do. It is the files the loader read instead: each name with the digest of its content, in sorted
    order, so one more file, one fewer or one changed changes the digest and the same files give the same
    one.
    """
    if kind != "der-dir":
        return hashlib.sha256(path.read_bytes()).hexdigest()
    outer = hashlib.sha256()
    for label, der in sorted(pairs, key=lambda pair: pair[0]):
        outer.update(label.encode("utf-8") + b"\x00" + hashlib.sha256(der).digest())
    return outer.hexdigest()


_LOADERS = {"pem": _load_pem, "certdata": _load_certdata, "der-dir": _load_der_dir}


def _command(args: argparse.Namespace) -> str:
    parts = [f"python tools/collect_anchors.py --program {args.program}"]
    for flag, values in (
        ("--pem", args.pem),
        ("--certdata", args.certdata),
        ("--der-dir", args.der_dir),
    ):
        parts += [f" {flag} {v}" for v in values]
    parts.append(f" --out {args.out}")
    return "".join(parts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--program", default="anchors", help="name written into the artifact")
    parser.add_argument("--pem", action="append", default=[], help="PEM bundle path (repeatable)")
    parser.add_argument(
        "--certdata", action="append", default=[], help="NSS certdata.txt path (repeatable)"
    )
    parser.add_argument(
        "--der-dir", action="append", default=[], help="directory of *.der files (repeatable)"
    )
    parser.add_argument("--out", required=True, metavar="PATH", help="where to write the artifact")
    args = parser.parse_args(argv)

    requested = [("pem", p) for p in args.pem]
    requested += [("certdata", c) for c in args.certdata]
    requested += [("der-dir", d) for d in args.der_dir]
    if not requested:
        print("no input given; nothing to read", file=sys.stderr)
        return 2

    rows: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    sources: dict[str, str] = {}

    for kind, location in requested:
        path = pathlib.Path(location)
        if not path.exists():
            print(f"input does not exist: {location}", file=sys.stderr)
            refused.append({"from": location, "reason": "path does not exist"})
            continue
        try:
            pairs, rejects = _LOADERS[kind](path)
        except OSError as exc:
            print(f"cannot read {location}: {exc}", file=sys.stderr)
            refused.append({"from": location, "reason": f"read: {type(exc).__name__}"})
            continue
        sources[location] = _source_digest(kind, path, pairs)
        refused.extend({"from": location, **r} for r in rejects)
        rows.extend(_identity(der, source=location, label=label) for label, der in pairs)

    accepted = [r for r in rows if "sha256" in r]
    failed = [r for r in rows if "refused" in r]
    # Deduplicate on certificate SHA-256: a bundle can repeat an anchor and two files can hold one
    # document. Counted apart from refusals so the reader knows what happened to each input.
    unique: dict[str, dict[str, Any]] = {}
    duplicates = 0
    for row in accepted:
        if row["sha256"] in unique:
            duplicates += 1
            continue
        unique[row["sha256"]] = row

    counts = {
        "anchors": len(unique),
        "distinct_keys": len({r["spki_sha256"] for r in unique.values()}),
        "duplicate_certificates": duplicates,
        "refused_decode": len(failed),
        "container_refusals": sum(1 for r in refused if "from" in r and "reason" in r),
        "non_canonical": sum(1 for r in unique.values() if r.get("non_canonical")),
        "expired": sum(1 for r in unique.values() if r.get("expired")),
    }
    doc = {
        "artifact": "trustatlas.anchor.identity",
        "version": 1,
        "program": args.program,
        "retrieved_at": _now(),
        "provenance": {
            "command": _command(args),
            "tool": "asn1core/tools/collect_anchors.py",
            "method": (
                "read the container (armour / PKCS #11 octal escapes / raw DER), then asn1core's own "
                "DER decoder for subject, serial, validity and SPKI; digests are over stored bytes"
            ),
            "sources": sources,
            "note": (
                "identity only: no signature is verified and no path is validated. spki_sha256 is the "
                "key-level join key that connects a root to its cross-signed twin; sha256 is the "
                "certificate-level one. Both come from the bytes as received, never a re-encoding."
            ),
        },
        "counts": counts,
        "certificates": sorted(unique.values(), key=lambda r: str(r["sha256"])),
        "refused_decode": failed,
        "container_refusals": refused,
    }

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes((json.dumps(doc, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))

    print(
        f"{args.program}: {counts['anchors']} anchors, {counts['distinct_keys']} distinct keys, "
        f"{counts['duplicate_certificates']} duplicate certificate(s), "
        f"{counts['refused_decode']} refused on decode, "
        f"{len(refused)} container/path refusal(s) -> {out_path}"
    )
    if counts["anchors"] and counts["distinct_keys"] < counts["anchors"]:
        collapsed = counts["anchors"] - counts["distinct_keys"]
        print(
            f"  {collapsed} certificate(s) share a key with another: this is what the certificate-level "
            "join cannot see, and why SPKI SHA-256 exists"
        )
    for row in failed[:10]:
        print(f"  refused: {row.get('label') or row['source'][:24]} :: {row['refused'][:90]}")
    return 0 if counts["anchors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
