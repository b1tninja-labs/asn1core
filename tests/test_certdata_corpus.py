"""The PKCS #11 container reader: tools/collect_anchors.py, over genuine NSS bytes.

VECTORS.md covers octet-level ASN.1; this file covers the *container* a real trust store ships
in, and it is the only place in the repository that reads Mozilla's dump. Nothing here is
hand-written: every expectation comes from certdata-fragment.expected.json, frozen from
cryptography by tools/make_certdata_fragment.py, and the fixture is the dump's own objects
with body indentation restored. Two scripts stand behind it - check_certdata_fragment.py for
shape, check_certdata_identity.py for identity against a second implementation - so a failure
below means the reader changed, not that an expectation drifted.

Four cases, each one a way this reader has been wrong or could be:

* a multi-line body unescapes to its true DER;
* a single-line OCTAL value decodes to the *same* bytes as the multi-line spelling of it;
* a malformed escape is refused by name rather than skipped, and one bad object loses nothing;
* GlobalSign Root CA comes back at **889** octets, not the **944** that joining lines before
  substituting produced - defect #5's mechanism, reached through the container.

The reader lives in tools/, which is not a package, so it is imported by path. Promoting a
PKCS #11 parser into the library would give a codec a container format it has no reason to own.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import re
from typing import Any

import pytest

from asn1core import parse_certificate

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
FRAGMENT = FIXTURES / "certdata-fragment.txt"
EXPECTED = FIXTURES / "certdata-fragment.expected.json"
TOOL = pathlib.Path(__file__).resolve().parents[1] / "tools" / "collect_anchors.py"

GLOBALSIGN = "GlobalSign Root CA"
ENTRUST = "Entrust.net Premium 2048 Secure Server CA"
WITNESS = "witness"


def load_reader() -> Any:
    """tools/collect_anchors.py imported by path, because tools/ is not a package."""
    assert TOOL.is_file(), "the container reader lives in this repository"
    spec = importlib.util.spec_from_file_location("collect_anchors_corpus", TOOL)
    assert spec is not None, TOOL
    assert spec.loader is not None, TOOL
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def reader() -> Any:
    return load_reader()


@pytest.fixture(scope="module")
def expected() -> dict[str, object]:
    assert EXPECTED.is_file(), "regenerate with tools/make_certdata_fragment.py"
    data: dict[str, object] = json.loads(EXPECTED.read_text(encoding="utf-8"))
    return data


@pytest.fixture(scope="module")
def parsed(reader: Any) -> tuple[dict[str, bytes], list[dict[str, str]]]:
    assert FRAGMENT.is_file(), "regenerate with tools/make_certdata_fragment.py"
    pairs, refused = reader.parse_certdata(FRAGMENT.read_text(encoding="utf-8"))
    return dict(pairs), refused


def body_lines(text: str, label: str) -> list[str]:
    """One object's CKA_VALUE lines, lstripped - what the reader hands unescape_octal.

    Bounded by the first END, not filtered for it. An object carries several MULTILINE_OCTAL
    attributes (CKA_SUBJECT, CKA_ISSUER, CKA_SERIAL_NUMBER before CKA_VALUE), and dropping every
    terminator instead of stopping at the first runs the slice into the attributes that follow,
    whose digits then unescape as extra DER octets. That is how this file's first draft read
    GlobalSign as 1083 octets with a stray group where the true length is 889.
    """
    rows = text.splitlines()
    wanted = "CKA_LABEL UTF8 " + chr(34) + label + chr(34)
    opener = next(i for i, row in enumerate(rows) if row == wanted)
    value = next(i for i in range(opener, len(rows)) if rows[i].startswith("CKA_VALUE"))
    collected: list[str] = []
    for row in rows[value + 1 :]:
        if row == "END":
            return collected
        collected.append(row.lstrip())
    raise AssertionError(label + ": CKA_VALUE is never closed by END")


# --- the multi-line case ------------------------------------------------------------


def test_a_multi_line_body_unescapes_to_its_true_der(
    parsed: tuple[dict[str, bytes], list[dict[str, str]]], expected: dict[str, object]
) -> None:
    """Every anchor decodes to the length cryptography reported for it."""
    anchors = expected["anchors"]
    assert isinstance(anchors, dict)
    by_label, refused = parsed
    for label, want in anchors.items():
        assert label in by_label, label
        assert len(by_label[label]) == want["der_octets"], label
    genuine = [row for row in refused if row["label"] in anchors]
    assert not genuine, "a genuine anchor was refused"


def test_the_reader_walks_past_the_first_object(
    parsed: tuple[dict[str, bytes], list[dict[str, str]]],
) -> None:
    """Three values, not one.

    A reader that stops after the first CKA_VALUE still yields a correct GlobalSign, so the length
    test above passes while the trust set is silently 1/169 of its size. The fixture carries two
    anchors plus a single-line witness for exactly this reason.
    """
    by_label, _refused = parsed
    assert len(by_label) == 3, sorted(by_label)


def test_a_trust_only_object_is_skipped_not_counted(
    parsed: tuple[dict[str, bytes], list[dict[str, str]]], expected: dict[str, object]
) -> None:
    """skipped_labels names a label carrying trust bits and no DER.

    NSS spells trust ownership by reusing the certificate's own CKA_LABEL, so one string appears
    twice - once with a value, once without. A reader keyed on the label alone cannot tell them
    apart, and one flushing an object per label would invent an anchor from nothing or drop the real
    one beside it. The dump holds 339 labels against 169 values.
    """
    by_label, refused = parsed
    skipped = expected["skipped_labels"]
    assert isinstance(skipped, list), skipped
    assert skipped, "skipped_labels is empty, so the case has no subject"
    label = str(skipped[0])
    text = FRAGMENT.read_text(encoding="utf-8")
    opener = "CKA_LABEL UTF8 " + chr(34) + label + chr(34)
    assert text.count(opener) == 2, "the fixture no longer carries the duplicate"
    assert label in by_label, "the certificate was lost with its trust-only twin"
    hits = [row for row in refused if row["label"] == label]
    assert not hits, "a trust-only object was refused"


def test_a_single_line_octal_value_decodes_to_the_same_bytes(
    parsed: tuple[dict[str, bytes], list[dict[str, str]]], expected: dict[str, object]
) -> None:
    """CKA_VALUE OCTAL on one line is the other spelling the format allows.

    Synthesised, because the dump never emits it (measured: 169 MULTILINE_OCTAL against 0 others),
    so without this witness that branch of parse_certdata has no input and can be wrong in silence.
    It must produce byte-identical DER to the multi-line form of the same certificate.
    """
    by_label, _refused = parsed
    single = str(expected["single_line_label"])
    assert single in by_label, sorted(by_label)
    assert by_label[single] == by_label[ENTRUST]


def test_a_single_line_value_does_not_swallow_the_next_object(reader: Any) -> None:
    """The branch is chosen by the attribute's own keyword; a one-line value has no END.

    If the single-line path waited for END it would consume everything after it - including the
    next object - and the file would decode as fewer anchors than it holds.
    """
    sep = chr(92)
    escaped = "".join(sep + group for group in ["060", "003", "001", "002"])
    nl = chr(10)
    head = "CKA_LABEL UTF8 " + chr(34)
    text = nl.join(
        [
            head + "one" + chr(34),
            "CKA_VALUE OCTAL " + escaped,
            head + "two" + chr(34),
            "CKA_VALUE MULTILINE_OCTAL" + nl + escaped + nl + "END",
        ]
    )
    pairs, refused = reader.parse_certdata(text)
    names = [label for label, _ in pairs]
    assert names == ["one", "two"], (pairs, refused)
    assert pairs[0][1] == pairs[1][1] == bytes.fromhex("30030102")


# --- the refusal ----------------------------------------------------------------------


def test_a_malformed_escape_is_refused_by_name(
    parsed: tuple[dict[str, bytes], list[dict[str, str]]], expected: dict[str, object]
) -> None:
    """One deleted digit leaves a backslash carrying two digits, and that is reported.

    Skipping it would silently shorten a certificate; inventing the missing digit would change
    which certificate it is. The refusal says octal escape so a caller can tell a broken container
    from a document that fails to parse as DER - the split asn1core keeps between ArmourError and
    DerViolation, one layer out.
    """
    _by_label, refused = parsed
    malformed = str(expected["malformed_label"])
    hits = [row for row in refused if row["label"] == malformed]
    assert len(hits) == 1, refused
    assert "octal escape" in hits[0]["reason"], hits[0]
    assert malformed not in _by_label, "a refused object must not also be an anchor"


def test_one_broken_object_does_not_lose_the_others(
    parsed: tuple[dict[str, bytes], list[dict[str, str]]],
) -> None:
    """The refusal is per object.

    A reader that aborted the file on a container error would report three anchors or none, and the
    trust set would shrink without saying so - the failure mode collect_anchors.py names as the
    reason refusals are recorded at all. Both counts are asserted exactly.
    """
    by_label, refused = parsed
    assert len(by_label) == 3, sorted(by_label)
    assert len(refused) == 1, refused


def test_unescape_octal_raises_on_a_stray_backslash(reader: Any) -> None:
    """The container lied before any ASN.1 was read, so the error is not a DER error."""
    sep = chr(92)
    broken = sep + "060" + sep + "03"
    with pytest.raises(reader.OctalEscapeError) as raised:
        reader.unescape_octal(broken.encode("latin-1"))
    assert isinstance(raised.value, ValueError)
    assert "malformed octal escape" in str(raised.value)


def test_a_well_formed_escape_still_decodes(reader: Any) -> None:
    """The refusal must not swallow the accepted case.

    The token's second alternative exists purely so a stray backslash can be named; a regex that
    dropped it would return empty bytes here and hand a short certificate to the trust set, so both
    halves are asserted together.
    """
    sep = chr(92)
    good = (sep + "060" + sep + "003").encode("latin-1")
    assert reader.unescape_octal(good) == bytes([0x30, 0x03])
    stray = (sep + "060" + sep + "A").encode("latin-1")
    with pytest.raises(reader.OctalEscapeError):
        reader.unescape_octal(stray)


# --- the 889-not-944 regression ------------------------------------------------------


def test_global_sign_is_889_octets_not_944(
    parsed: tuple[dict[str, bytes], list[dict[str, str]]], expected: dict[str, object]
) -> None:
    """Defect #5's mechanism reached through the container rather than a byte parser.

    The first version of unescape_octal joined an object's lines before substituting once. A newline
    never matches [0-7], so every inter-line break survived substitution as its own octet: 889 real
    bytes plus 55 breaks gives 944, with 62 0x0A octets where the DER legitimately holds 7 - and all
    169 anchors then failed to parse. Concatenating instead of joining is what fixes it.
    """
    by_label, _refused = parsed
    regression = expected["regression"]
    assert isinstance(regression, dict)
    subject = str(regression["subject"])
    assert len(by_label[subject]) == 889, subject
    assert len(by_label[subject]) != int(regression["buggy_join_with_newline_octets"])
    newlines = by_label[subject].count(0x0A)
    assert newlines < 10, "a body full of newlines is the old defect, not this file"


def test_joining_before_substituting_reproduces_the_defect(reader: Any) -> None:
    """The other half: on these same lines, join-then-substitute really does yield 944.

    Without this the test above could be satisfied by a fixture whose bodies happen to hold no
    breaks - a regression test that cannot fail. Together they say one newline per break is the
    mechanism, 55 breaks is what this object has, and 889 + 55 = 944 is what the first version made.
    """
    text = FRAGMENT.read_text(encoding="utf-8")
    body = body_lines(text, GLOBALSIGN)
    joined = chr(10).join(body).encode("latin-1")

    def _one(match: re.Match[str]) -> bytes:
        if match.group(2) is not None:
            raise AssertionError("stray backslash in a genuine body")
        return bytes((int(match.group(1), 8),))

    # The private token is used deliberately: this reproduces the first version's single pass.
    inflated = reader._OCTAL_TOKEN.sub(_one, joined)
    assert len(inflated) == 944, len(inflated)
    assert inflated.count(0x0A) == 62, inflated.count(0x0A)
    correct = reader.unescape_octal("".join(body).encode("latin-1"))
    assert len(correct) == 889, len(correct)


# --- the container's own rules ---------------------------------------------------------


def test_a_value_line_that_is_indented_is_not_an_attribute(reader: Any) -> None:
    """Attribute lines sit at column 0; the leading-space guard is what keeps a commented header from
    being read as one. The dump writes its own preamble with indented CKA_LABEL and CKA_VALUE names,
    so without that guard the reader would report anchors that exist only in a comment.
    """
    sep = chr(92)
    escaped = "".join(sep + g for g in ["060", "003"])
    text = chr(10).join(
        [
            "#  CKA_LABEL UTF8 preamble",
            "#  CKA_VALUE MULTILINE_OCTAL",
            "CKA_LABEL UTF8 " + chr(34) + "real" + chr(34),
            "CKA_VALUE MULTILINE_OCTAL",
            escaped,
            "END",
        ]
    )
    pairs, refused = reader.parse_certdata(text)
    assert [label for label, _ in pairs] == ["real"], (pairs, refused)


def test_a_value_decoding_to_nothing_is_refused_not_returned(reader: Any) -> None:
    """An empty CKA_VALUE is a container that holds no certificate. Returning it would put a zero-octet
    document into a trust set whose digest is the SHA-256 of nothing, which any later comparison would
    match against another equally empty row.
    """
    text = chr(10).join(
        [
            "CKA_LABEL UTF8 " + chr(34) + "empty" + chr(34),
            "CKA_VALUE MULTILINE_OCTAL",
            "END",
        ]
    )
    pairs, refused = reader.parse_certdata(text)
    assert pairs == [], pairs
    reasons = [row["reason"] for row in refused]
    assert len(reasons) == 1, refused
    assert "zero octets" in reasons[0], reasons


def test_an_unclosed_body_stops_at_the_end_of_the_file(reader: Any) -> None:
    """A truncated dump has no END. The reader must still return what it read rather than raise, because
    a trust set built from a partial download is worth having provided it says how many anchors came
    back - the same reason refusals are counted instead of dropped.
    """
    sep = chr(92)
    escaped = "".join(sep + g for g in ["060", "003"])
    text = chr(10).join(
        [
            "CKA_LABEL UTF8 " + chr(34) + "truncated" + chr(34),
            "CKA_VALUE MULTILINE_OCTAL",
            escaped,
        ]
    )
    pairs, refused = reader.parse_certdata(text)
    assert [label for label, _ in pairs] == ["truncated"], (pairs, refused)
    assert pairs[0][1] == bytes([0x30, 0x03])


def test_a_body_indented_with_a_tab_is_stripped_like_any_other(reader: Any) -> None:
    """NSS's own template emits a tab before each escape group. lstrip removes tabs as well as spaces, so
    the same DER comes back whichever indentation a dump carries - and the strip stays on the front,
    which is what keeps a trailing space from ever sitting between a backslash and its digits.
    """
    sep = chr(92)
    escaped = "".join(sep + g for g in ["060", "003"])
    tab = chr(9)
    text = chr(10).join(
        [
            "CKA_LABEL UTF8 " + chr(34) + "tabbed" + chr(34),
            "CKA_VALUE MULTILINE_OCTAL",
            tab + escaped,
            "END",
        ]
    )
    pairs, refused = reader.parse_certdata(text)
    assert [label for label, _ in pairs] == ["tabbed"], (pairs, refused)
    assert pairs[0][1] == bytes([0x30, 0x03])


# --- the fixture's own provenance ---------------------------------------------------------


def test_the_pinned_digest_still_describes_the_vendored_bytes(expected: dict[str, object]) -> None:
    """The fixture is the file the expectations were frozen against, not an edited descendant.

    check_certdata_fragment.py pins the digest of the vendored body so a silent edit fails there;
    this pins the whole-file digest recorded when the fragment was generated, which additionally covers
    the header - including the pin line itself. Both are needed because they cover different regions:
    `fragment` is the body after the marker (23,643 octets), `fragment_whole_file` is the file (24,474).
    Reading the whole file against `fragment` fails on the wrong region, not on damage (CHANGELOG 2026-11-11).
    """
    raw = FRAGMENT.read_bytes()
    fragment = expected["fragment_whole_file"]
    assert isinstance(fragment, dict)
    assert len(raw) == fragment["octets"], len(raw)
    digest = hashlib.sha256(raw).hexdigest()
    assert digest == fragment["sha256"], digest


def test_the_container_hands_the_library_untouched_bytes(
    reader: Any, parsed: tuple[dict[str, bytes], list[dict[str, str]]]
) -> None:
    """The container yields bytes; naming a subject means parsing them, and that stays asn1core's job.

    collect_anchors.py imports parse_certificate from the library rather than reading ASN.1 itself,
    which is why it can live outside trustatlas without giving that project a second PKI
    implementation. Asserted here on stored bytes: re-encoding before hashing would give one key two
    identities, which is invariant I3 and the reason this package exists.
    """
    by_label, _refused = parsed
    for label, der in by_label.items():
        cert = parse_certificate(der, der=True)
        assert cert.raw == der, label
        key = hashlib.sha256(cert.subject_public_key_info).hexdigest()
        assert key != hashlib.sha256(der).hexdigest(), label
