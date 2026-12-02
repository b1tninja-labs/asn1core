"""The operating system's real trust store as a named test, skipped where it is unreachable.

``tools/crosscheck_store.py`` dumps the Windows certificate stores through PowerShell. A suite must
not depend on the machine, so the test collects through the tool's own ``collect`` and calls
``pytest.skip`` with a precise reason when it yields nothing (no PowerShell, or an empty store).
Where it does run, each document must decode under ``der=True``, re-encode to the same octets, and
its TBSCertificate must equal the slice the independent ``cryptography`` implementation reports.
"""

from __future__ import annotations

import importlib.util
import pathlib
from collections.abc import Callable, Sequence
from types import ModuleType

import pytest
from cryptography import x509

import asn1core
from asn1core import Asn1Error, decode, encode_der

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "crosscheck_store_real", ROOT / "tools" / "crosscheck_store.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def collect_or_skip(
    collect: Callable[[pathlib.Path], list[pathlib.Path]], dest: pathlib.Path
) -> list[pathlib.Path]:
    files = collect(dest)
    if not files:
        pytest.skip("no trust store reachable: needs Windows PowerShell and a non-empty store")
    return files


def check_documents(documents: Sequence[tuple[str, bytes]]) -> tuple[int, int, list[str]]:
    """Return (documents checked, TBS comparisons made, failure descriptions)."""
    failures: list[str] = []
    compared = 0
    for name, raw in documents:
        try:
            node, end = decode(raw, der=True)
        except Asn1Error as exc:
            failures.append(f"{name}: DER parse {type(exc).__name__}: {exc}")
            continue
        if end != len(raw):
            failures.append(f"{name}: parsed {end} of {len(raw)} octets")
            continue
        if encode_der(node) != raw:
            failures.append(f"{name}: re-encode differs")
            continue
        try:
            theirs = x509.load_der_x509_certificate(raw).tbs_certificate_bytes
        except ValueError:
            continue  # the independent implementation refuses it; not comparable
        compared += 1
        try:
            ours = asn1core.parse_certificate(raw).tbs_certificate
        except Asn1Error as exc:
            failures.append(f"{name}: parse_certificate {type(exc).__name__}: {exc}")
            continue
        if ours != theirs:
            failures.append(f"{name}: tbs_certificate differs from cryptography's")
    return len(documents), compared, failures


@pytest.mark.filterwarnings("ignore::cryptography.utils.CryptographyDeprecationWarning")
def test_the_real_trust_store_round_trips_byte_for_byte(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = collect_or_skip(_load_tool().collect, tmp_path)
    checked, compared, failures = check_documents([(f.stem, f.read_bytes()) for f in files])
    with capsys.disabled():
        print(f"\nreal store: documents={checked} tbs_compared={compared}")
    assert checked == len(files)
    assert failures == []
    assert compared > 0


def test_a_machine_without_the_store_skips_and_does_not_fail(tmp_path: pathlib.Path) -> None:
    with pytest.raises(pytest.skip.Exception, match="no trust store reachable"):
        collect_or_skip(lambda _dest: [], tmp_path)


def test_the_check_reports_a_corrupted_document() -> None:
    good = (FIXTURES / "root-rsa.der").read_bytes()
    assert check_documents([("good", good)]) == (1, 1, [])
    checked, _, failures = check_documents([("good", good), ("trailing", good + b"\x00")])
    assert checked == 2
    assert len(failures) == 1
    assert failures[0].startswith("trailing:")
    flipped = bytearray(good)
    flipped[-1] ^= 0xFF  # the signature octets: still DER, TBS unchanged
    assert check_documents([("sig", bytes(flipped))])[2] == []


def test_the_check_reports_a_tbs_that_disagrees_with_cryptography(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good = (FIXTURES / "root-rsa.der").read_bytes()
    other = asn1core.parse_certificate((FIXTURES / "root-ecdsa.der").read_bytes())
    monkeypatch.setattr(asn1core, "parse_certificate", lambda _raw: other)
    _, compared, failures = check_documents([("good", good)])
    assert compared == 1
    assert failures == ["good: tbs_certificate differs from cryptography's"]
