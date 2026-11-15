"""Verify the fixture's anchors against `cryptography`, not against this package.

Run from this project's root: ``python tests/check_certdata_identity.py``.

`check_certdata_fragment.py` proves the fixture has the right *shape*; this proves its *identity*. The
distinction is the whole reason to-do 5 can assert anything about SPKI SHA-256, which is the join key
`trustatlas` waits on: a root and its cross-signed twin share a key while being two certificates, so an
identity claim that only agrees with `asn1core` proves nothing. Every expectation here was frozen from
`cryptography` by `sdk-forge/make_certdata_fragment.py`, and this script re-derives each field from the
fixture's own bytes and compares - a second implementation checking the first, which is the method every
corpus file in this repository uses and the reason `dk.corpus` still names vectors from one as outstanding.

What is deliberately NOT here: any use of `asn1core` to produce an expected value. The fixture's DER comes
from `tools/collect_anchors.py`, because that is the reader under test, but digests and subjects come only
from `cryptography`. If the two ever disagree, the disagreement is the finding.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import sys
from typing import Any

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "certdata-fragment.txt"
EXPECTED = pathlib.Path(__file__).parent / "fixtures" / "certdata-fragment.expected.json"
TOOL = pathlib.Path(__file__).resolve().parents[1] / "tools" / "collect_anchors.py"

FIELDS = ("der_octets", "sha256", "spki_sha256", "subject")


def load_reader() -> Any:
    """The reader under test, imported by path: `tools/` is not a package."""
    if not TOOL.is_file():
        raise SystemExit(f"the reader under test is not there: {TOOL}")
    spec = importlib.util.spec_from_file_location("collect_anchors_identity", TOOL)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot import {TOOL}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def independent_identity(der: bytes) -> dict[str, object]:
    """Length, certificate digest, SPKI digest and RFC 4514 subject - from `cryptography` alone.

    The SPKI is serialised by `cryptography` rather than sliced out of the document, which is exactly why
    comparing it to this package's slice is a real cross-check: two different code paths reaching one answer.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return {
        "der_octets": len(der),
        "sha256": hashlib.sha256(der).hexdigest(),
        "spki_sha256": hashlib.sha256(spki).hexdigest(),
        "subject": cert.subject.rfc4514_string(),
    }


def check() -> list[str]:
    """Every frozen field, re-derived. Empty means the fixture's identity holds against `cryptography`."""
    failures: list[str] = []
    for path in (FIXTURE, EXPECTED):
        if not path.is_file():
            return [f"{path} is missing; regenerate with sdk-forge/make_certdata_fragment.py"]

    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    reader = load_reader()
    pairs, refused = reader.parse_certdata(FIXTURE.read_text(encoding="utf-8"))
    by_label = dict(pairs)

    # The expectations must name anchors the fixture actually carries, and vice versa: a stale table would
    # otherwise verify nothing while still printing a green line.
    missing = sorted(set(expected["anchors"]) - set(by_label))
    if missing:
        failures.append(f"expectations name anchors absent from the fixture: {missing}")
    extra = sorted(
        label for label in by_label if label not in expected["anchors"] and "witness" not in label
    )
    if extra:
        failures.append(f"fixture carries anchors with no frozen expectations: {extra}")

    for label, want in expected["anchors"].items():
        der = by_label.get(label)
        if der is None:
            continue
        got = independent_identity(der)
        for field in FIELDS:
            if got[field] != want[field]:
                failures.append(f"{label}: {field} is {got[field]!r}, frozen at {want[field]!r}")

    # The refusal case has to still be a refusal, or the corpus file's fourth case is unverifiable.
    malformed = expected.get("malformed_label")
    if malformed and not any(row.get("label") == malformed for row in refused):
        failures.append(f"{malformed!r} was not refused; refusals were {refused}")

    # SPKI digests are the join key: two anchors sharing one would mean the fixture cannot distinguish a
    # certificate from its cross-signed twin, which is the capability trustatlas is waiting on.
    keys = [str(w["spki_sha256"]) for w in expected["anchors"].values()]
    if len(keys) != len(set(keys)):
        failures.append(
            "the two anchors share an SPKI digest, so the fixture proves nothing about key joins"
        )

    # Certificate-level digests must differ from each other and from every key digest: three identities,
    # three answers. A collision here would mean one of them was derived from the wrong bytes.
    certs = [str(w["sha256"]) for w in expected["anchors"].values()]
    if len(set(certs)) != len(certs):
        failures.append("two anchors share a certificate digest")
    if set(certs) & set(keys):
        failures.append(
            "a certificate digest equals an SPKI digest, which cannot happen for real DER"
        )

    regression = expected["regression"]
    subject = str(regression["subject"])
    if by_label and len(by_label[subject]) != regression["der_octets"]:
        failures.append(
            f"{subject} reads as {len(by_label[subject])} octets, not the frozen "
            f"{regression['der_octets']}"
        )
    return failures


def main() -> int:
    failures = check()
    for note in failures:
        print(f"FAIL: {note}", file=sys.stderr)
    if failures:
        return 1
    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    print(
        f"IDENTITY OK: {len(expected['anchors'])} anchors - length, certificate SHA-256, SPKI SHA-256 and "
        "RFC 4514 subject all agree with cryptography"
    )
    for label, want in expected["anchors"].items():
        print(f"  {label}: {want['der_octets']} octets, spki {str(want['spki_sha256'])[:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
