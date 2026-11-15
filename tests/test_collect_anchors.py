"""`tools/collect_anchors.py --der-dir` reads a directory of DER files (row ``dk.anchors-der-dir``).

Reported by trustatlas: on Windows the tool read the directory itself with ``read_bytes()`` after
loading its files, raising an uncaught ``PermissionError`` (``IsADirectoryError`` on POSIX). The run
below is the reproduction: a temporary directory holding two vendored certificates, the tool run as a
subprocess exactly as trustatlas calls it, and the artifact it writes read back.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
from typing import Any

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "collect_anchors.py"
FIXTURES = ROOT / "tests" / "fixtures"
ANCHORS = ("root-rsa.der", "root-ecdsa.der")


def _run(tmp_path: pathlib.Path, *arguments: str) -> tuple[subprocess.CompletedProcess[str], Any]:
    out = tmp_path / "anchors.json"
    # Our own tool at a fixed path with fixed flags; nothing here is untrusted input.
    done = subprocess.run(  # noqa: S603
        [sys.executable, str(TOOL), *arguments, "--out", str(out)],
        capture_output=True,
        text=True,
        check=False,
    )
    return done, (json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None)


def test_der_dir_reads_a_directory_of_der_files(tmp_path: pathlib.Path) -> None:
    directory = tmp_path / "anchors-der"
    directory.mkdir()
    for name in ANCHORS:
        shutil.copy(FIXTURES / name, directory / name)

    done, artifact = _run(tmp_path, "--der-dir", str(directory))

    assert done.returncode == 0, done.stderr
    assert "PermissionError" not in done.stderr
    assert "IsADirectoryError" not in done.stderr
    assert artifact is not None
    digests = {hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest() for name in ANCHORS}
    found = {row["sha256"] for row in artifact["certificates"]}
    assert found == digests, "both certificates are read, from their stored bytes"
    sources = artifact["provenance"]["sources"]
    assert set(sources) == {str(directory)}, "the directory is one input"
    (digest,) = sources.values()
    assert len(digest) == 64
    assert int(digest, 16) >= 0


def test_the_directory_digest_follows_its_files(tmp_path: pathlib.Path) -> None:
    """The recorded input digest is a function of the files the loader read: one more file changes it."""
    directory = tmp_path / "der"
    directory.mkdir()
    shutil.copy(FIXTURES / ANCHORS[0], directory / ANCHORS[0])
    _, first = _run(tmp_path, "--der-dir", str(directory))
    shutil.copy(FIXTURES / ANCHORS[1], directory / ANCHORS[1])
    _, second = _run(tmp_path, "--der-dir", str(directory))

    assert first is not None
    assert second is not None
    assert (
        first["provenance"]["sources"][str(directory)]
        != second["provenance"]["sources"][str(directory)]
    )
    again_done, again = _run(tmp_path, "--der-dir", str(directory))
    assert again_done.returncode == 0
    assert again is not None
    assert again["provenance"]["sources"] == second["provenance"]["sources"], (
        "the digest is stable for the same files"
    )


@pytest.mark.parametrize("flag", ["--pem"])
def test_a_file_input_is_still_hashed_as_the_file(tmp_path: pathlib.Path, flag: str) -> None:
    """The fix is for the der-dir kind only: a file input keeps its own digest."""
    pem = tmp_path / "bundle.pem"
    pem.write_bytes(
        b"-----BEGIN CERTIFICATE-----\n"
        + _wrapped_base64((FIXTURES / ANCHORS[0]).read_bytes())
        + b"-----END CERTIFICATE-----\n"
    )
    done, artifact = _run(tmp_path, flag, str(pem))
    assert done.returncode == 0, done.stderr
    assert (
        artifact["provenance"]["sources"][str(pem)] == hashlib.sha256(pem.read_bytes()).hexdigest()
    )


def _wrapped_base64(der: bytes) -> bytes:
    import base64

    text = base64.b64encode(der)
    return b"".join(text[i : i + 64] + b"\n" for i in range(0, len(text), 64))
