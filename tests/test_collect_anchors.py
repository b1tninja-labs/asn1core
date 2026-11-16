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
from cryptography.hazmat.primitives import serialization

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


# --- what each anchor's basicConstraints, keyUsage and extendedKeyUsage say (row dk.anchors-usage) ---------

_KEY_USAGE_ORDER = (
    ("digital_signature", "digitalSignature"),
    ("content_commitment", "nonRepudiation"),
    ("key_encipherment", "keyEncipherment"),
    ("data_encipherment", "dataEncipherment"),
    ("key_agreement", "keyAgreement"),
    ("key_cert_sign", "keyCertSign"),
    ("crl_sign", "cRLSign"),
)


def _rows_by_digest(tmp_path: pathlib.Path, ders: dict[str, bytes]) -> dict[str, Any]:
    directory = tmp_path / "usage-der"
    directory.mkdir()
    for name, der in ders.items():
        (directory / f"{name}.der").write_bytes(der)
    done, artifact = _run(tmp_path, "--der-dir", str(directory))
    assert done.returncode == 0, done.stderr
    assert artifact is not None
    assert artifact["refused_decode"] == []
    return {row["sha256"]: row for row in artifact["certificates"]}


def _independent(der: bytes) -> dict[str, Any]:
    """What `cryptography` reads from the same certificate, in the shape the artifact reports."""
    from cryptography import x509

    cert = x509.load_der_x509_certificate(der)
    out: dict[str, Any] = {}
    try:
        ext = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        out["basic_constraints"] = (ext.critical, ext.value.ca, ext.value.path_length)
    except x509.ExtensionNotFound:
        out["basic_constraints"] = None
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
        names = [label for attribute, label in _KEY_USAGE_ORDER if getattr(usage.value, attribute)]
        out["key_usage"] = (usage.critical, names)
    except x509.ExtensionNotFound:
        out["key_usage"] = None
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        out["extended_key_usage"] = (eku.critical, [oid.dotted_string for oid in eku.value])
    except x509.ExtensionNotFound:
        out["extended_key_usage"] = None
    return out


def _third_party_ca() -> bytes:
    """A CA certificate written by `cryptography`, not by this package, carrying all three extensions."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "usage test CA")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    key_usage = x509.KeyUsage(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )
    purposes = x509.ExtendedKeyUsage(
        [
            ExtendedKeyUsageOID.SERVER_AUTH,
            ExtendedKeyUsageOID.CLIENT_AUTH,
            x509.ObjectIdentifier("2.5.29.37.0"),
            x509.ObjectIdentifier("1.3.6.1.4.1.311.10.3.4"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
        .add_extension(key_usage, critical=True)
        .add_extension(purposes, critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_identity_rows_carry_the_ca_usage_extensions(tmp_path: pathlib.Path) -> None:
    """RFC 5280 4.2.1.9, 4.2.1.3 and 4.2.1.12, compared with an independent reader.

    Three vendored real certificates (one carries none of the three extensions, two carry basicConstraints
    and keyUsage) and one CA certificate built by `cryptography` with all three, including
    anyExtendedKeyUsage and a vendor purpose.
    """
    ders = {
        "root-rsa": (FIXTURES / "root-rsa.der").read_bytes(),
        "root-ecdsa": (FIXTURES / "root-ecdsa.der").read_bytes(),
        "ecdsa-padded-r": (FIXTURES / "ecdsa-padded-r.der").read_bytes(),
        "third-party-ca": _third_party_ca(),
    }
    rows = _rows_by_digest(tmp_path, ders)
    assert len(rows) == len(ders)

    for name, der in ders.items():
        extensions = rows[hashlib.sha256(der).hexdigest()]["extensions"]
        expected = _independent(der)

        basic = extensions["basic_constraints"]
        if expected["basic_constraints"] is None:
            seen = (basic["present"], basic["critical"], basic["count"], basic["status"])
            assert seen == (False, None, 0, "absent"), name
        else:
            critical, ca, path_len = expected["basic_constraints"]
            seen = (basic["present"], basic["critical"], basic["count"], basic["status"])
            assert seen == (True, critical, 1, "ok"), name
            assert (basic["ca"], basic["path_len"]) == (ca, path_len), name

        usage = extensions["key_usage"]
        if expected["key_usage"] is None:
            assert (usage["present"], usage["status"]) == (False, "absent"), name
        else:
            critical, names = expected["key_usage"]
            assert (usage["present"], usage["critical"], usage["status"]) == (
                True,
                critical,
                "ok",
            ), name
            assert usage["bits"] == names, name
            assert usage["unnamed_bits"] == [], name

        eku = extensions["extended_key_usage"]
        if expected["extended_key_usage"] is None:
            assert (eku["present"], eku["status"]) == (False, "absent"), name
        else:
            critical, oids = expected["extended_key_usage"]
            assert (eku["present"], eku["critical"], eku["status"]) == (True, critical, "ok"), name
            assert eku["oids"] == oids, name

    third_party = rows[hashlib.sha256(ders["third-party-ca"]).hexdigest()]["extensions"]
    eku = third_party["extended_key_usage"]
    assert eku["any_extended_key_usage"] is True
    assert eku["purposes"] == ["serverAuth", "clientAuth", "anyExtendedKeyUsage"]
    assert eku["unrecognised"] == ["1.3.6.1.4.1.311.10.3.4"]
    assert eku["labels"]["serverAuth"] == "TLS server authentication", "erratum 5802 drops WWW"
    assert eku["labels"]["clientAuth"] == "TLS client authentication"


def _signed_certificate(*extensions: Any) -> bytes:
    """A certificate this package builds, for shapes `cryptography` will not write."""
    from build_support import NOW, YEAR, ec_signer

    from asn1core.build import certificate, name, tbs_certificate

    signer = ec_signer()
    tbs = tbs_certificate(
        serial=11,
        signature_algorithm=signer.algorithm,
        issuer=name(("CN", "shape test")),
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=name(("CN", "shape test")),
        subject_public_key_info=signer.spki,
        extensions=list(extensions),
        profile="der",
    )
    return certificate(tbs, signer.algorithm, signer.sign(tbs))


def test_a_duplicated_extension_is_reported_not_dropped(tmp_path: pathlib.Path) -> None:
    """`parse_certificate` refuses a repeated extension (row ``dk.ext-duplicate``, RFC 5280 4.2 paragraph 2),
    but a trust inventory that dropped the certificate would understate what a store holds. The row is kept,
    the extension is marked ``duplicated`` with each instance's criticality, and the defect is listed."""
    from asn1core.build import basic_constraints, key_usage

    der = _signed_certificate(
        basic_constraints(ca=True, path_len=1, critical=True),
        basic_constraints(ca=False, critical=False),
        key_usage("keyCertSign", critical=True),
    )
    rows = _rows_by_digest(tmp_path, {"duplicated": der})
    (row,) = rows.values()

    assert "refused" not in row
    basic = row["extensions"]["basic_constraints"]
    assert (basic["present"], basic["count"], basic["status"]) == (True, 2, "duplicated")
    assert [instance["critical"] for instance in basic["instances"]] == [True, False]
    assert basic["instances"][0]["ca"] is True
    assert basic["instances"][0]["path_len"] == 1
    assert row["extensions"]["key_usage"]["status"] == "ok"
    assert [defect["rule"] for defect in row["defects"]] == ["duplicate-extension"]


def test_an_undecodable_extension_is_reported_not_dropped(tmp_path: pathlib.Path) -> None:
    """Valid DER that is not the extension's structure: basicConstraints holding an INTEGER, keyUsage holding
    an empty SEQUENCE, an EKU holding an empty SEQUENCE (RFC 5280 4.2.1.12 paragraph 3: SIZE (1..MAX))."""
    from asn1core.build import extension, integer, sequence

    der = _signed_certificate(
        extension("2.5.29.19", integer(5), critical=True),
        extension("2.5.29.15", sequence(), critical=True),
        extension("2.5.29.37", sequence(), critical=False),
    )
    rows = _rows_by_digest(tmp_path, {"undecodable": der})
    (row,) = rows.values()

    assert "refused" not in row
    for key in ("basic_constraints", "key_usage", "extended_key_usage"):
        report = row["extensions"][key]
        assert (report["present"], report["count"], report["status"]) == (True, 1, "undecodable"), (
            key
        )
        assert report["error"], key
    assert row["extensions"]["basic_constraints"]["critical"] is True
    assert row["extensions"]["extended_key_usage"]["critical"] is False
