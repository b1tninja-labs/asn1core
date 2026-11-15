"""Pin the shape of `fixtures/certdata-fragment.txt`, independent of any test that reads it.

Run from this project's root: ``python tests/check_certdata_fragment.py``.

Why a script and not only assertions inside `test_certdata_corpus.py`: the corpus file asks four
questions *of* this fixture, and each is vacuous if the fixture does not carry the data behind it. A
fragment with one certificate object cannot show that a reader walks past an object; one with no
inter-line break cannot reproduce the join-with-newline defect at all; one with no stray backslash has
nothing to refuse. So the preconditions are asserted here, once, in plain terms, and the corpus file can
then be read as claims about behaviour rather than hopes about input.

The digests are pinned rather than recomputed from whatever is on disk. `tests/fixtures/` holds genuine
bytes vendored from Mozilla's NSS dump (see the fragment header), and a fixture that silently drifts turns
every dependent expectation into a statement about the drifted file. Pinning makes an edit fail loudly here
instead of passing somewhere less obvious.
"""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import sys
from types import ModuleType

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "certdata-fragment.txt"
# The reader under test lives in tools/, which is not a package, so it is imported by path.
BODY_MARKER = "# --- vendored objects below; the first line pins their digest ---"
TOOL = pathlib.Path(__file__).resolve().parents[1] / "tools" / "collect_anchors.py"

# Measured when the fragment was vendored by tools/make_certdata_fragment.py. If you regenerate the
# fragment deliberately, update these two numbers in the same commit and say why.
OCTETS = 23643
SHA256 = "dbed65536c9f2a02e6fd4b18ce2e46f3330dda46846f4903184567a25e54effa"

GLOBALSIGN = "GlobalSign Root CA"
# Its true DER length, and the number the join-with-newline defect turned into 944.
GLOBALSIGN_OCTETS = 889
BUGGY_OCTETS = 944


def load_reader() -> ModuleType:
    if not TOOL.is_file():
        raise SystemExit(f"the reader under test is not there: {TOOL}")
    spec = importlib.util.spec_from_file_location("collect_anchors_shape", TOOL)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot import {TOOL}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check() -> list[str]:
    """Every precondition the corpus file depends on. Empty means all of them hold."""
    failures: list[str] = []
    if not FIXTURE.is_file():
        return [f"{FIXTURE} is missing; regenerate it with tools/make_certdata_fragment.py"]

    raw = FIXTURE.read_bytes()
    # The header's first line carries the digest of the file as vendored, so a reader can tell a pinned
    # fixture from an edited one without trusting this script's own constants.
    head = raw.decode("utf-8", "replace").splitlines()[0] if raw else ""
    # The pin covers the vendored objects, not the header that carries it: a file cannot contain its
    # own digest. This is build()'s and stamp_pin_line()'s definition of that region, copied rather
    # than imported so this script still runs if the generator is absent.
    body = raw.decode("utf-8", "replace").split(BODY_MARKER, 1)[1].lstrip("\r\n").encode("utf-8")

    if len(body) != OCTETS:
        failures.append(f"vendored body is {len(body)} octets, pinned at {OCTETS}")
    digest = hashlib.sha256(body).hexdigest()
    if digest != SHA256:
        failures.append(f"fragment sha256 is {digest}, pinned at {SHA256}")

    text = raw.decode("utf-8")
    reader = load_reader()
    pairs, refused = reader.parse_certdata(text)
    by_label = dict(pairs)
    lengths = {label: len(der) for label, der in pairs}

    # Two certificate objects, not one: a single object cannot distinguish "read the file" from
    # "stopped at the first thing that looked like a value".
    if len(pairs) < 3:
        failures.append(
            f"expected at least 3 CKA_VALUE objects (2 anchors + the single-line witness), got {len(pairs)}"
        )
    if GLOBALSIGN not in lengths:
        failures.append(f"{GLOBALSIGN!r} is absent, so the 889-not-944 regression has no subject")
    elif lengths[GLOBALSIGN] != GLOBALSIGN_OCTETS:
        failures.append(
            f"{GLOBALSIGN!r} decodes to {lengths[GLOBALSIGN]} octets, not {GLOBALSIGN_OCTETS}"
        )
    if sum(1 for n in lengths.values() if n == GLOBALSIGN_OCTETS) != 1:
        failures.append(f"exactly one anchor must be {GLOBALSIGN_OCTETS} octets; got {lengths}")

    # Every object a reader returns has to be identifiable, or two anchors collapse into one label.
    if any(not label for label in by_label):
        failures.append("an object carries a CKA_VALUE with no CKA_LABEL")
    if len(by_label) != len(pairs):
        failures.append(f"labels repeat: {[lab for lab, _ in pairs]}")

    # The refusal case: a container that is genuine except for one broken escape.
    if not any("octal escape" in str(row.get("reason", "")) for row in refused):
        failures.append(f"nothing refused for an octal escape; refusals were {refused}")

    # Both spellings of an octal value must be present, or one branch is untested by construction.
    multiline = text.count("CKA_VALUE MULTILINE_OCTAL")
    octal = text.count("CKA_VALUE OCTAL ")
    if multiline < 2:
        failures.append(
            f"{multiline} MULTILINE_OCTAL values; the multi-line case needs at least two"
        )
    if octal < 1:
        failures.append("no single-line CKA_VALUE OCTAL value, so that branch has no input")

    # The regression's precondition, counted on this file rather than asserted from a comment: every
    # inter-line break inside a body leaks one 0x0A octet under the old join-then-substitute spelling,
    # because [0-7] never matches a newline. breaks == lines - 1, and 889 + breaks must be 944.
    breaks = body_breaks(text)
    if not breaks:
        failures.append(
            "no MULTILINE_OCTAL body spans more than one line, so the defect cannot reproduce"
        )
    elif GLOBALSIGN in by_label and len(by_label[GLOBALSIGN]) + breaks[GLOBALSIGN] != BUGGY_OCTETS:
        failures.append(
            f"{GLOBALSIGN!r}: {len(by_label[GLOBALSIGN])} octets + {breaks[GLOBALSIGN]} breaks "
            f"!= {BUGGY_OCTETS}; the two halves of the regression no longer describe one mechanism"
        )

    # Indentation is what exercises parse_certdata's lstrip; flush-left bodies would leave it untouched.
    indented = sum(
        1 for line in text.splitlines() if line[:4] == "    " and line.lstrip().startswith("\\")
    )
    if not indented:
        failures.append(
            "no indented body lines, so the reader's lstrip is never exercised by this fixture"
        )

    if str(OCTETS) not in head or SHA256 not in head:
        failures.append(
            f"header line must record {OCTETS} octets and sha256 {SHA256}; got {head!r}"
        )
    return failures


def body_breaks(text: str) -> dict[str, int]:
    r"""Inter-line breaks inside each labelled object's `CKA_VALUE MULTILINE_OCTAL` body.

    Keyed by label so the count can be compared against that object's own decoded length. A single-line
    `OCTAL` value contributes nothing: it has no break inside it by construction, and counting the newline
    that ends its line would attribute a file boundary to an escape body.
    """
    counts: dict[str, int] = {}
    in_body = False
    labelled = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("CKA_LABEL "):
            first, last = stripped.find('"'), stripped.rfind('"')
            if first != -1 and last > first:
                labelled = stripped[first + 1 : last]
        if stripped.startswith("CKA_VALUE MULTILINE_OCTAL"):
            in_body = True
            continue
        if not in_body:
            continue
        if stripped == "END":
            in_body = False
            continue
        counts[labelled] = counts.get(labelled, 0) + 1
    return {label: n - 1 for label, n in counts.items() if n > 1}


def main() -> int:
    failures = check()
    raw = FIXTURE.read_bytes() if FIXTURE.is_file() else b""
    reader = load_reader()
    pairs, refused = reader.parse_certdata(raw.decode("utf-8")) if raw else ([], [])
    print(
        f"fragment={len(raw)} octets anchors={len(pairs)} "
        f"refusals={len(refused)} breaks={body_breaks(raw.decode('utf-8'))}"
    )
    for note in failures:
        print(f"  FAIL: {note}", file=sys.stderr)
    if failures:
        return 1
    print("SHAPE OK: the fixture carries every case the corpus file asserts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
