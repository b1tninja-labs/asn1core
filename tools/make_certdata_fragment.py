"""Carve a test fixture out of the retained Mozilla NSS dump, and freeze what it must contain.

Why this exists. ``asn1core/tools/collect_anchors.py`` reads PKCS #11 dumps and its docstring records a
defect found in its first version: joining an object's lines with ``\\n`` before substituting let the
digit class match a line break, so ``\\`` + newline + digit was consumed as one escape carrying 0x0A.
Measured on the real dump - GlobalSign Root CA came back **944** octets instead of its true **889**, with
62 spurious newlines woven in, and all 169 anchors then failed to parse. ``asn1core/tests/`` has to assert
that against genuine data, not a hand-written approximation: the dump is the only input where a line break
can land inside an escape at all, and 889 is only meaningful because it is that certificate's real length.

Why the generator lives here and its output lands there. The dump is 1,356,175 octets - far too large to
vendor into a codec repository - so what ships is a fragment. Deciding *which* objects to keep is the part
that must not be hand-done: an object chosen by eye can be chosen for agreeing with the implementation,
which is the failure mode every corpus file in asn1core exists to avoid. So the selection is code, its
reasons are printed, and ``--self-check`` refuses output that cannot reproduce the bug it claims to.

What a fragment has to carry, each item because a case in ``tests/test_certdata_corpus.py`` needs data:

* two certificate objects with ``CKA_VALUE MULTILINE_OCTAL`` bodies - the multi-line case;
* one object whose value is written as a single-line ``CKA_VALUE OCTAL`` - **synthesised**, because the
  format permits that spelling and the dump does not use it (measured: 169 multiline, 0 single-line), so
  nothing real exercises the branch;
* one trust-only object - a ``CKA_LABEL`` with trust bits and no ``CKA_VALUE``, which the reader must skip
  rather than count as an anchor (the dump holds 339 labels against 169 values);
* one malformed body - **synthesised** by deleting one digit from a real escape, so the refusal path is
  exercised by a container that is otherwise genuine.

Both artifacts are written outside every repository. ``D:\\code`` and each project carry a pre-commit hook
that refuses scratch in the tree, and a fixture under construction is scratch until it is vendored; to-do
5 copies these files into ``asn1core/tests/`` and pins their digests at that moment.

Run (from D:\\code, so neither project's hooks see it):
    python asn1core/tools/make_certdata_fragment.py --out "$TMPDIR/certdata-fragment.txt" \\
        --expected "$TMPDIR/certdata-fragment.expected.json" --self-check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

# The dump is not in any repository; it is the retained download of NSS's built-ins. TRUSTATLAS_DATA is
# where trustatlas's own collectors keep their raw fetches, so the two tools agree on one copy.
DUMP_NAME = "raw/mozilla.nss.certdata.txt"
DEFAULT_DUMPS = (pathlib.Path("M:/trustatlas"), pathlib.Path("/data"))

LABEL_LINE = re.compile(r'^CKA_LABEL (?:UTF8|ASCII) "(.*)"\s*$')
TRUST_LINE = re.compile(r"^CKA_TRUST_(\w+) CK_TRUST (CKT_NSS_\w+)")
# A well-formed `\ooo` group, or any other lone backslash so a broken one can be named. Mirrors the token
# in collect_anchors.py on purpose; --self-check proves the two agree rather than trusting this copy.
ESCAPE = re.compile(rb"\\([0-7]{3})|(\\)")

GLOBALSIGN = "GlobalSign Root CA"
# The length that defect produced, recorded so the fragment can be shown to still reproduce it.
BUGGY_OCTETS = 944


def dump_path(candidates: list[str]) -> tuple[pathlib.Path, list[str]]:
    """The retained dump, or a refusal naming every place looked.

    A silent skip here would hand to-do 7 a fixture built from nothing, which is worse than a failure: the
    plan's own rule is that absence must say which of several reasons it has.
    """
    roots = [pathlib.Path(c) for c in candidates] if candidates else list(DEFAULT_DUMPS)
    env = __import__("os").environ.get("TRUSTATLAS_DATA")
    if env:
        roots.insert(0, pathlib.Path(env))
    tried: list[str] = []
    for root in roots:
        path = root / DUMP_NAME if not str(root).endswith(DUMP_NAME) else root
        tried.append(str(path))
        if path.is_file() and path.stat().st_size > 1_000_000:
            return path, tried
    raise SystemExit(
        "the retained NSS dump is not where it was measured; looked at:\n  "
        + "\n  ".join(tried)
        + "\nFetch it with trustatlas/tools/collect_certdata.py --refresh, or pass --dump PATH."
    )


def objects(text: str) -> list[dict[str, object]]:
    """Every labelled PKCS #11 object: its label, whether it carries a CKA_VALUE, and its line span.

    Keyed on the label attribute rather than the ``# Object`` comment, because the dump writes that marker
    once inside its own header (measured: 1 occurrence against 339 labels) so it delimits nothing. The span
    is [comment-start, next-comment-start) so a fragment carries the real ``# Certificate "..."`` header
    beside the attributes - verbatim bytes, not a re-typed approximation of them.
    """
    lines = text.splitlines()
    marks = [i for i, line in enumerate(lines) if LABEL_LINE.match(line)]
    found: list[dict[str, object]] = []
    for position, index in enumerate(marks):
        end = marks[position + 1] if position + 1 < len(marks) else len(lines)
        start = index
        while start > 0 and lines[start - 1].startswith("#"):
            start -= 1
        body = lines[index:end]
        label = LABEL_LINE.match(lines[index]).group(1)
        value_at = next((i for i, line in enumerate(body) if line.startswith("CKA_VALUE")), None)
        found.append(
            {
                "label": label,
                "start": start,
                "end": end,
                "lines": lines[start:end],
                "has_value": value_at is not None,
                "multiline": value_at is not None and "MULTILINE_OCTAL" in body[value_at],
                "trust": [m.group(1) for line in body if (m := TRUST_LINE.match(line))],
            }
        )
    return found


def unescape(block: bytes) -> bytes:
    """The generator's own decoder, kept separate so --self-check can compare it to the tool's.

    If these two ever disagree on the real body, self-check fails and says so. That is the point of writing
    it twice: a fixture generated by a decoder that drifted from the reader under test would encode one
    idea of the format into the expectations and another into the code.
    """
    return b"".join(bytes((int(m.group(1), 8),)) for m in ESCAPE.finditer(block) if m.group(1))


def buggy_length(body_lines: list[str]) -> int:
    r"""What the old code decoded this body to: `\n`-joined, substituted once.

    The mechanism is exact and worth stating plainly, because it is not what one first assumes. The escape
    token's digit class is `[0-7]`, which never matches a line break, so **every** newline inserted by the
    join survives substitution as a literal `0x0A` byte: the inflated length is `correct + (lines - 1)`. No
    line has to end mid-escape — measured on GlobalSign, 0 of its 56 body lines do, and still all 55 breaks
    add bytes. That is why concatenating the same lines (what `unescape_octal` does) gives the true length:
    with no join there are no newlines to leak through.

    Measured on the retained dump: **all 169 anchors** come out longer under that spelling — GlobalSign Root
    CA at 889 → 944 (55 breaks, and its DER legitimately holds 7 `0x0A` octets so the buggy form carries 62),
    Entrust.net 1070 → 1136, Certum Root CA 784 → 832 — and every inflated document then fails to parse. The
    current reader is sound by contrast: strict-DER decodes **169/169** with zero refusals.
    """
    joined = "\n".join(body_lines).encode("latin-1", "replace")
    return len(ESCAPE.sub(_byte, joined))


def _byte(match: re.Match[bytes]) -> bytes:
    if match.group(2) is not None:
        raise OctalEscapeStandIn(str(match.start()))
    return bytes((int(match.group(1), 8),))


class OctalEscapeStandIn(ValueError):
    """A stray backslash reached :func:`buggy_length`, which has no business refusing one.

    The reproduction exists to count what the old code produced, and the old code raised on a stray backslash
    as well — so an escape-broken body must never be handed to it. Only genuine bodies go in.
    """


def value_body(obj: dict[str, object]) -> list[str]:
    r"""The escaped lines of an object's CKA_VALUE, between its MULTILINE_OCTAL header and END.

    Bounded by the terminator rather than filtered for it. An object carries several MULTILINE_OCTAL
    attributes - CKA_SUBJECT, CKA_ISSUER, CKA_SERIAL_NUMBER before CKA_VALUE - and dropping every `END` line
    instead of stopping at the first one makes the slice run past the value into the attributes that follow,
    so their digits get unescaped as extra DER octets. Measured on GlobalSign: 1083 octets with a stray
    `\125\004\013` where the true length is 889, and `ExtraData` from every strict parser that saw it.
    """
    lines: list[str] = obj["lines"]  # type: ignore[assignment]
    start = next(i for i, line in enumerate(lines) if line.startswith("CKA_VALUE"))
    body: list[str] = []
    for line in lines[start + 1 :]:
        if line == "END":
            return body
        body.append(line)
    raise SystemExit(f"{obj['label']!r}: CKA_VALUE is never closed by END")


def indent_bodies(obj_lines: list[str]) -> list[str]:
    r"""One object's lines with `\ooo` bodies indented by four spaces; everything else untouched.

        Why the fixture is not left exactly as the dump writes it, since the plan says "verbatim". NSS's own
        `certdata.tl` template emits a MULTILINE_OCTAL body as `\t\000\000...`: tab-indented, and with **no**
        space between the indentation and the first escape. The retained dump has that whitespace stripped (all
        169 bodies start on column 0; measured: 0 of its 11,509 body lines carry indentation).

        Indentation is not what makes the defect reachable — that was this file's earlier assumption, and it was
        wrong. `
    ` never matches `[0-7]`, so every inter-line break leaks one `0x0A` octet whether or not a group
        is split (see ``buggy_length``), and flush-left data reproduces the bug just as well. Indentation is restored
        for two other reasons: it is what NSS's template actually emits, so the fixture is closer to a real file; and
        it exercises the `.lstrip()` `parse_certdata` now applies to body lines, which flush-left input never reaches.

        So: every byte of DER, every escape group and every line break stays the dump's own; the only change is
        indentation on body lines, and it reproduces what NSS generates rather than inventing a shape.
    """
    out: list[str] = []
    in_body = False
    for line in obj_lines:
        if line.startswith("CKA_VALUE MULTILINE_OCTAL"):
            in_body = True
            out.append(line)
            continue
        if in_body and line == "END":
            in_body = False
            out.append(line)
            continue
        out.append(f"    {line}" if in_body else line)
    return out


def pick(objs: list[dict[str, object]]) -> dict[str, list[dict[str, object]]]:
    """The objects that go in the fragment, chosen by rule.

    Two anchors are the shortest pair that still proves the reader walks past the first object instead of
    stopping at it; GlobalSign is one of them because its 889 octets are the regression's subject. The
    trust-only object is taken as the first one *sharing* a certificate's label, which is exactly how NSS
    spells "these trust bits belong to that certificate" and what a parser misattributes when it flushes on
    the wrong boundary.
    """
    by_label = {str(o["label"]): o for o in objs if o["has_value"]}
    anchors = [by_label[GLOBALSIGN]]
    extra = next((o for o in objs if o["has_value"] and str(o["label"]) != GLOBALSIGN), None)
    if extra is None:
        raise SystemExit(
            "the dump holds no second certificate object; the fragment would prove nothing"
        )
    anchors.append(extra)
    trust_only = next(
        (o for o in objs if not o["has_value"] and o["trust"] and str(o["label"]) == GLOBALSIGN),
        None,
    )
    if trust_only is None:
        raise SystemExit(f"no trust-only object labelled {GLOBALSIGN!r} in the dump")
    return {"anchors": anchors, "trust_only": [trust_only]}


def single_line_value(obj: dict[str, object]) -> list[str]:
    """The same DER written as ``CKA_VALUE OCTAL`` on one line - a spelling the format allows.

    Synthesised by design and labelled as such in the fragment. The dump never emits it (169 MULTILINE_OCTAL
    against 0 others), so without this the single-line branch of ``parse_certdata`` has no test input at all,
    and a reader that only ever sees the multi-line form can be wrong here in silence.
    """
    body = b"".join(line.encode("latin-1", "replace") for line in value_body(obj))
    return [f"CKA_VALUE OCTAL {body.decode('latin-1')}"]


def malformed_value(obj: dict[str, object]) -> list[str]:
    """A real body with one octal digit deleted, so a backslash carries two digits.

    Synthesised, and labelled as such. Taking genuine bytes and breaking exactly one escape keeps the
    container honest: every other byte is what Mozilla ships, so the refusal under test is about the
    escape and not about an invented file that happens to be unreadable for some other reason.
    """
    lines = list(value_body(obj))
    for index, line in enumerate(lines):
        position = line.find("\\36")  # a real group whose last digit can go missing
        if position != -1:
            broken = line[:position] + "\\3" + line[position + 4 :]
            lines[index] = broken
            return ["CKA_VALUE MULTILINE_OCTAL", *lines, "END"]
    raise SystemExit("no escape found to break; the malformed object would be a guess")


def identity(der: bytes) -> dict[str, object]:
    """Subject, digests and length of one anchor, frozen from ``cryptography``.

    The expectations a corpus file needs have to come from a second implementation - that is the stated
    method of every other corpus file in asn1core, and the reason `dk.corpus` still owes vectors from one.
    SPKI SHA-256 is included because it is the join key trustatlas waits on: a root and its cross-signed
    twin share a key while being two certificates.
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
        "not_before": cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


# The fixture's first line records the octet count and SHA-256 of the file as generated, so a reader
# can tell a pinned fragment from an edited one without trusting a check script's own constants. A
# file cannot contain its own digest, so build() emits a plain title line and stamp_pin_line() rewrites
# it once the body exists -- which is also why the substitution must be idempotent: running the
# generator twice has to produce identical bytes, or the pinned digest would move every run.
BODY_MARKER = "# --- vendored objects below; the first line pins their digest ---"
PIN_PREFIX = "# Vendored fragment of Mozilla NSS certdata.txt"
# Matches the pin line whether or not it already carries a suffix, so stamping is idempotent.
PIN_PATTERN = re.compile(r"^" + PIN_PREFIX + r"(?: \(\d+ octets, sha256 [0-9a-f]{64}\))?\.?$", re.M)


def stamp_pin_line(fragment: str) -> tuple[str, int, str]:
    """Record the digest of the vendored body on the first line, and say what was digested.

    A file cannot contain its own SHA-256, so the pin covers everything after BODY_MARKER: the objects
    themselves, which is what a reader consumes. The header states that scope, so a verifier recomputes
    it without guessing. Stamping an already-stamped fragment reproduces the same bytes, which is why a
    pinned digest stays put across regeneration.
    """
    bare = PIN_PATTERN.sub(PIN_PREFIX + ".", fragment)
    body = bare.split(BODY_MARKER, 1)[1].lstrip("\r\n").encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    stamped = PIN_PATTERN.sub(
        f"{PIN_PREFIX} (body: {len(body)} octets, sha256 {digest}).", bare, count=1
    )
    return stamped, len(body), digest


def build(dump: pathlib.Path) -> tuple[str, dict[str, object]]:
    """(fragment text, expectations): the dump's own objects, in their original order, bodies indented.

    Every DER byte and every line break comes from the file; the only edit is body indentation
    (``indent_bodies``), which is what makes the defect reachable at all.
    """
    text = dump.read_text(encoding="utf-8", errors="replace")
    objs = objects(text)
    chosen = pick(objs)
    anchors = chosen["anchors"]
    trust_only = chosen["trust_only"][0]

    payload: list[str] = [
        PIN_PREFIX + ".",
        f"# Source: {dump} ({dump.stat().st_size} octets, "
        f"sha256 {hashlib.sha256(dump.read_bytes()).hexdigest()})",
        "# Generated by sdk-forge/make_certdata_fragment.py. The escape groups below are the dump's own",
        "# bytes in their original order; bodies carry NSS's body indentation, which certdata.txt ships",
        "# stripped and a reader has to remove before unescaping (see indent_bodies in that file). Three",
        "# things are synthesised and each says so: the one-line OCTAL value (the format allows it, the",
        "# dump never emits it), the malformed body (one digit deleted from a real escape) and this note.",
    ]
    payload.append(BODY_MARKER)
    for obj in anchors:
        payload += indent_bodies(obj["lines"])  # type: ignore[arg-type]
        payload.append("")
    payload += trust_only["lines"]  # type: ignore[operator]
    payload += [
        "",
        "# Synthesised: the same certificate written with a single-line OCTAL value, which is the other",
        f'# spelling the format allows. Certificate "{anchors[1]["label"]}" as the dump wraps it,',
        "# flattened onto one line.",
        "CKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE",
        f'CKA_LABEL UTF8 "single-line OCTAL witness for {anchors[1]["label"]}"',
        *single_line_value(anchors[1]),
        "",
        "# Synthesised: a real body with one octal digit deleted, so a backslash carries two digits.",
        "CKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE",
        f'CKA_LABEL UTF8 "malformed escape witness for {GLOBALSIGN}"',
        *indent_bodies(malformed_value(anchors[0])),
    ]

    fragment = "\n".join(payload) + "\n"
    gs_body = value_body(anchors[0])
    expected: dict[str, object] = {
        "artifact": "asn1core.certdata.fragment.expectations",
        "version": 1,
        "source": {"path": str(dump), "octets": dump.stat().st_size},
        "anchors": {},
        "skipped_labels": [str(trust_only["label"])],
        "malformed_label": f"malformed escape witness for {GLOBALSIGN}",
        "single_line_label": f"single-line OCTAL witness for {anchors[1]['label']}",
        "regression": {
            "subject": GLOBALSIGN,
            "der_octets": len(unescape(b"".join(v.encode("latin-1") for v in gs_body))),
            "buggy_join_with_newline_octets": buggy_length(gs_body),
        },
    }
    for obj in anchors:
        der = unescape(b"".join(line.encode("latin-1", "replace") for line in value_body(obj)))
        expected["anchors"][str(obj["label"])] = identity(der)
    # Stamped last: the first line carries the digest of these bytes, which cannot be known while
    # they are being assembled. Idempotent, so regeneration does not move the pinned digest.
    fragment, _octets, _digest = stamp_pin_line(fragment)
    return fragment, expected


def body_breaks_by_label(fragment: str) -> dict[str, int]:
    r"""Inter-line breaks inside each named object's MULTILINE_OCTAL body, keyed by label.

    This is the precondition for ``buggy_length`` to differ from the correct length at all, counted on the
    fragment's own bytes — what a reader will actually see — rather than an idealised copy of them.

    The count that matters is **breaks**, not split escapes. Measured: `\n` never matches `[0-7]`, so every
    newline the old code inserted survives substitution as one literal `0x0A` octet, and the inflation is exactly
    `lines - 1`. This file's earlier draft asserted the opposite — that a break had to land *inside* an escape
    group — so its guard returned 0 on genuine data (GlobalSign has no such line yet gains all 55 octets) and
    refused output that was in fact correct. Counting breaks is both the true rule and the figure that agrees
    with the octet difference it is checked against.

    Only MULTILINE_OCTAL bodies are scanned; a single-line `OCTAL` value has no break inside it by construction,
    and scanning past its terminator would count a break belonging to the file rather than to an escape.
    """
    counts: dict[str, int] = {}
    in_body = False
    labelled = ""
    for line in fragment.splitlines():
        match = LABEL_LINE.match(line)
        if match:
            labelled = match.group(1)
        if line.startswith("CKA_VALUE MULTILINE_OCTAL"):
            in_body = True
            continue
        if not in_body:
            continue
        if line == "END":
            in_body = False
            continue
        counts[labelled] = counts.get(labelled, 0) + 1
    return {label: n - 1 for label, n in counts.items() if n > 1}


def load_tool(path: pathlib.Path):
    """``asn1core/tools/collect_anchors.py`` imported by path, because ``tools/`` is not a package.

    Self-check has to run the reader under test rather than this file's own decoder, or it proves only that
    the generator agrees with itself - which is how a conformance suite ends up wrong in lockstep with the
    code it validates.
    """
    import importlib.util

    if not path.is_file():
        raise SystemExit(f"the reader under test is not there: {path}")
    spec = importlib.util.spec_from_file_location("_collect_anchors_under_test", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def self_check(fragment: str, expected: dict[str, object], tool: pathlib.Path) -> list[str]:
    """Every claim the fragment is supposed to support, asserted before anything is written.

    Returns the failures; empty means the output can carry to-do 7's four cases. Each check exists because
    the corresponding case would otherwise pass on a fixture too small or too tidy to be evidence: a file
    with one anchor cannot show the reader walks past an object, and a file with no line break inside an
    escape cannot reproduce the 944 defect at all.
    """
    failures: list[str] = []
    reader = load_tool(tool)
    pairs, refused = reader.parse_certdata(fragment)
    labels = [label for label, _ in pairs]
    lengths = {label: len(der) for label, der in pairs}

    if len(pairs) < 3:
        failures.append(f"expected at least 3 CKA_VALUE objects, got {len(pairs)}: {labels}")
    regression = expected["regression"]
    subject = str(regression["subject"])
    if lengths.get(subject) != regression["der_octets"]:
        failures.append(
            f"{tool.name}.parse_certdata reads {subject} as "
            f"{lengths.get(subject)} octets, expected {regression['der_octets']}"
        )
    if regression["der_octets"] != 889:
        failures.append(f"{subject} is {regression['der_octets']} octets, not the documented 889")
    breaks = body_breaks_by_label(fragment).get(subject, 0)
    if not breaks:
        failures.append(
            f"{subject}'s CKA_VALUE carries no inter-line break, so the join-with-newline defect "
            "cannot be reproduced by this fragment"
        )
    added = regression["buggy_join_with_newline_octets"] - regression["der_octets"]
    if added != breaks:
        failures.append(
            f"{subject}'s body has {breaks} inter-line breaks but the defect adds {added} octets: "
            "each break must leak exactly one 0x0A, so the two halves no longer describe one mechanism"
        )
    if regression["buggy_join_with_newline_octets"] != BUGGY_OCTETS:
        failures.append(
            "the join-with-newline spelling gives "
            f"{regression['buggy_join_with_newline_octets']} octets, not {BUGGY_OCTETS}: "
            "the fragment no longer reproduces the defect it is the regression for"
        )
    if not any("octal escape" in str(row.get("reason", "")) for row in refused):
        failures.append(f"nothing refused for an octal escape: {refused}")
    if len(labels) != len(set(labels)):
        failures.append(
            f"labels repeat, so a reader keyed by label cannot tell objects apart: {labels}"
        )
    if any(not label for label in labels):
        failures.append("an object carried a CKA_VALUE with no CKA_LABEL")

    multiline = fragment.count("MULTILINE_OCTAL")
    octal = fragment.count("OCTAL")
    if multiline < 3:
        failures.append(
            f"only {multiline} MULTILINE_OCTAL attributes; the multi-line case needs two"
        )
    if octal <= multiline:
        failures.append("no single-line CKA_VALUE OCTAL spelling in the fragment")
    if not any(body_breaks_by_label(fragment).values()):
        failures.append(
            "no MULTILINE_OCTAL body in the fragment carries an inter-line break, so nothing here "
            "exercises the join-with-newline defect"
        )

    # The generator's decoder and the reader under test must agree octet for octet on real data.
    for label, der in pairs:
        if (
            hashlib.sha256(der).hexdigest()
            != hashlib.sha256(unescape(_body_of(fragment, label))).hexdigest()
        ):
            failures.append(f"{label}: generator and reader disagree on the decoded bytes")

    anchors = expected["anchors"]
    for label in anchors:
        if label not in lengths:
            failures.append(f"expectations name {label!r} but the fragment does not carry it")
    return failures


def _body_of(fragment: str, label: str) -> bytes:
    """The escaped body of one labelled object, read back out of the finished fragment.

    Bounded by the object's own `END`, and its lines lstripped, because that is what the reader under test
    does (`parse_certdata` strips indentation before unescaping). An unbounded scan here once found a
    *later* object's CKA_VALUE and reported the wrong bytes for the first one — which would have made this
    comparison pass or fail on whichever object happened to be scanned first.
    """
    lines = fragment.splitlines()
    for index, line in enumerate(lines):
        match = LABEL_LINE.match(line)
        if not match or match.group(1) != label:
            continue
        for offset in range(index + 1, len(lines)):
            current = lines[offset]
            if current.startswith("CKA_VALUE MULTILINE_OCTAL"):
                body: list[str] = []
                for candidate in lines[offset + 1 :]:
                    if candidate == "END":
                        break
                    body.append(candidate.lstrip())
                return "".join(body).encode("latin-1", "replace")
            if current.startswith("CKA_VALUE OCTAL"):
                return current.partition("OCTAL")[2].strip().encode("latin-1", "replace")
            if LABEL_LINE.match(current):
                break  # this object carries no CKA_VALUE at all
    raise SystemExit(f"{label!r} not found in the generated fragment")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--dump", default="", help="a certdata.txt; searched for when absent")
    parser.add_argument("--out", required=True, metavar="PATH", help="where to write the fragment")
    parser.add_argument(
        "--expected", required=True, metavar="PATH", help="where to write the frozen expectations"
    )
    parser.add_argument(
        "--tool",
        default="asn1core/tools/collect_anchors.py",
        help="the reader under test, checked against when --self-check is given",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="refuse to write output that cannot carry the corpus cases",
    )
    args = parser.parse_args(argv)

    dump, _tried = dump_path([args.dump] if args.dump else [])
    fragment, expected = build(dump)

    if args.self_check:
        failures = self_check(fragment, expected, pathlib.Path(args.tool))
        if failures:
            print("the generated fragment does not carry what the corpus needs:", file=sys.stderr)
            for line in failures:
                print(f"  - {line}", file=sys.stderr)
            return 1

    out = pathlib.Path(args.out)
    expected_path = pathlib.Path(args.expected)
    for path in (out, expected_path):
        path.parent.mkdir(parents=True, exist_ok=True)
    payload = fragment.encode("utf-8")
    out.write_bytes(payload)
    # The digest of the bytes as written: to-do 5 vendors this file verbatim and pins both numbers in its
    # header comment, so a later edit that changes one object fails instead of drifting quietly.
    expected["fragment"] = {
        "octets": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    expected_path.write_bytes(
        (json.dumps(expected, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    )

    regression = expected["regression"]
    print(
        f"{out}: {len(expected['anchors'])} anchors, "
        f"1 trust-only object, 1 single-line OCTAL, 1 malformed body "
        f"({len(payload)} octets, sha256 {expected['fragment']['sha256'][:16]}...)"
    )
    print(
        f"  {regression['subject']}: {regression['der_octets']} real octets, "
        f"{regression['buggy_join_with_newline_octets']} under the join-with-newline defect"
    )
    for label, fields in expected["anchors"].items():
        print(
            f"  {label}: {fields['der_octets']} octets, spki {str(fields['spki_sha256'])[:16]}..."
        )
    print(f"{expected_path}: frozen expectations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
