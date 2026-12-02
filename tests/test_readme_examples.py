"""The README's runnable examples run, and its prose counts cannot silently go stale.

A fenced ```python block is run only when the line directly above the fence is an HTML comment
beginning ``<!-- test``. Such a block executes with ``raw`` and ``cert_der`` bound to
``tests/fixtures/root-rsa.der``; every other block is illustrative (it names variables that
only exist in a caller's program, or shows a refusal) and is left alone.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from asn1core import (
    build,
    certificate_parts,
    decode,
    encode_der,
    issuer,
    normalize_value,
    parse_certificate,
    preparation_issues,
    prepare_value,
    spki_sha256,
    subject,
    validity,
)
from asn1core.errors import StringPrepError

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
ROOT_RSA = (FIXTURES / "root-rsa.der").read_bytes()

MARKER_BLOCK = re.compile(r"<!-- test\b[^\n]*-->\n```python\n(.*?)```", re.DOTALL)
DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
COMMAND = re.compile(r"python -m pytest|len\(")
# A stated count of tests, passes, names or a coverage percentage.
COUNT = re.compile(
    r"\b\d[\d,]*\s+(?:tests?|passed|names)\b|\bcoverage\s+(?:of\s+)?\d+(?:\.\d+)?\s*%"
    r"|\b\d+(?:\.\d+)?\s*%\s+(?:total\s+)?coverage\b",
    re.IGNORECASE,
)


def _readme() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


def _runnable_blocks() -> list[str]:
    return MARKER_BLOCK.findall(_readme())


def test_readme_marks_its_runnable_examples() -> None:
    # Guard against the marker being lost: with no marked block nothing below would run.
    assert len(_runnable_blocks()) >= 2


@pytest.mark.parametrize("index", range(2))
def test_marked_readme_block_runs(index: int) -> None:
    blocks = _runnable_blocks()
    assert index < len(blocks), "README has fewer marked blocks than this test expects"
    namespace: dict[str, object] = {"raw": ROOT_RSA, "cert_der": ROOT_RSA}
    exec(compile(blocks[index], f"README.md block {index}", "exec"), namespace)  # noqa: S102


def test_readme_block_outputs_match_what_it_states() -> None:
    # The BER/DER block: tolerant decode keeps node.raw, DER decode accepts canonical input.
    node, end = decode(ROOT_RSA)
    assert node.raw == ROOT_RSA
    assert end == len(ROOT_RSA)
    assert encode_der(node) == node.raw
    # The certificate_parts block: spki_sha256 is the digest of exactly the stored SPKI TLV.
    parts = certificate_parts(ROOT_RSA)
    assert spki_sha256(ROOT_RSA) == hashlib.sha256(parts.subject_public_key_info).hexdigest()
    # "root-rsa.der is a real shipped root certificate" that omits the version: v1 reads as 0.
    cert = parse_certificate(ROOT_RSA)
    assert cert.version == 0
    assert cert.issuer == cert.subject
    assert subject(ROOT_RSA) == issuer(ROOT_RSA)
    assert cert.tbs_certificate == parts.tbs_certificate
    # "960129000000Z is 1996, section 4.1.2.5.1".
    assert validity(ROOT_RSA).not_before.year == 1996
    # The StringPrep block.
    assert normalize_value("Foo\u00a0Bar ") == " foo  bar "
    with pytest.raises(StringPrepError):
        prepare_value("Bad\ufffdValue")
    assert preparation_issues("Bad\ufffdValue")
    text = _readme()
    for stated in ('"960129000000Z" is 1996', '" foo  bar "', "raises StringPrepError"):
        assert stated in text, f"README no longer says {stated!r}; update this test with it"


def test_readme_names_the_build_functions_it_shows() -> None:
    for name in ("basic_constraints", "tbs_certificate", "certificate", "key_usage"):
        assert callable(getattr(build, name))
    assert "asn1core.build" in _readme()


def _sentences(path: Path) -> list[str]:
    """Prose split into sentences, with line breaks inside a paragraph collapsed."""
    sentences: list[str] = []
    for paragraph in re.split(r"\n\s*\n", path.read_text(encoding="utf-8")):
        collapsed = " ".join(paragraph.split())
        sentences.extend(re.split(r"(?<=[.!?])\s+(?=[A-Z*`(\[|])", collapsed))
    return sentences


def test_prose_counts_are_dated_or_command_based() -> None:
    bare: list[str] = []
    for name in ("README.md", "AGENTS.md", "PLAN.md"):
        for sentence in _sentences(ROOT / name):
            if (
                COUNT.search(sentence)
                and not DATE.search(sentence)
                and not COMMAND.search(sentence)
            ):
                bare.append(f"{name}: {sentence[:160]}")
    assert not bare, "counts with neither a date nor a command:\n" + "\n".join(bare)
