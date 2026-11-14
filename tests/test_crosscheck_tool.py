"""``tools/crosscheck_store.py`` as a named test, run on the vendored fixtures only.

The tool reads the Windows trust store, which a test must not depend on. Its per-document checks
(DER parse, exact re-encode, ``Node.raw`` equals the input) are driven here through ``main`` with
``collect`` replaced by the two real roots in ``tests/fixtures``. A corrupted copy must make it
report failures and exit 1, so a regression in the tool's verdict fails a test.
"""

from __future__ import annotations

import importlib.util
import pathlib
import shutil
from types import ModuleType

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
ROOTS = ("root-rsa.der", "root-ecdsa.der")


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "crosscheck_store", ROOT / "tools" / "crosscheck_store.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], files: list[pathlib.Path]
) -> tuple[int, str]:
    tool = _load_tool()
    monkeypatch.setattr(tool, "collect", lambda _dest: files)
    code = tool.main()
    return code, capsys.readouterr().out


def test_tool_passes_on_the_two_vendored_roots(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = [FIXTURES / name for name in ROOTS]
    code, out = _run(monkeypatch, capsys, files)
    total = sum(f.stat().st_size for f in files)
    assert code == 0, out
    assert "failures=0" in out
    assert "FAIL:" not in out
    assert f"documents=2 bytes={total} " in out


def test_tool_reports_a_corrupted_copy_as_a_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path
) -> None:
    good = tmp_path / "good.der"
    shutil.copy(FIXTURES / "root-rsa.der", good)
    # Trailing octets after a complete document: the parse must not claim to have consumed them.
    trailing = tmp_path / "trailing.der"
    trailing.write_bytes((FIXTURES / "root-ecdsa.der").read_bytes() + b"\x00")
    # A BER-only length (long form for a short length) is refused on the DER path.
    raw = bytearray((FIXTURES / "root-ecdsa.der").read_bytes())
    assert raw[1] == 0x82  # long form, two octets: the document is 538 octets
    non_minimal = tmp_path / "nonminimal.der"
    non_minimal.write_bytes(bytes([raw[0], 0x83, 0x00]) + bytes(raw[2:]))

    code, out = _run(monkeypatch, capsys, [good, trailing, non_minimal])

    assert code == 1
    assert "failures=2" in out
    failed = [line for line in out.splitlines() if line.startswith("FAIL:")]
    assert len(failed) == 2
    assert any("trailing" in line for line in failed)
    assert any("nonminimal" in line for line in failed)
    assert not any("good" in line for line in failed)
