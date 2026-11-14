"""Findings of the round-11 parser review (review-D, 2026-11-13), each pinned by a test.

Every test here was written from a repro that misbehaved on the committed code. They cover:
UNIVERSAL 0 accepted as an element, explicitly encoded DEFAULT versions, unchecked SPKI and
AlgorithmIdentifier shape, version/extension and version/unique-id consistency, NameConstraints
addresses with host bits set, ``max_depth`` ending in RecursionError, and no node-count cap.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from asn1core import (
    CertificateError,
    DecodeError,
    DepthExceeded,
    Limits,
    Node,
    NodeLimitExceeded,
    decode,
    encode_length,
    parse_certificate,
)
from asn1core.extensions import ExtensionError, parse_name_constraints

FIXTURES = Path(__file__).parent / "fixtures"
V1_ROOT = (FIXTURES / "root-rsa.der").read_bytes()
V3_ROOT = (FIXTURES / "root-ecdsa.der").read_bytes()


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + encode_length(len(content)) + content


def _rebuild(cert: bytes, edit) -> bytes:  # type: ignore[no-untyped-def]
    """Re-encode ``cert`` with ``edit(tbs_children, outer_tail)`` applied, lengths recomputed."""
    outer, _ = decode(cert)
    tbs, *tail = outer.children
    fields = [child.raw for child in tbs.children]
    fields, tail_raw = edit(fields, [t.raw for t in tail])
    return _tlv(0x30, _tlv(0x30, b"".join(fields)) + b"".join(tail_raw))


def _spki_node() -> Node:
    # [0] version, serial, signature, issuer, validity, subject, then the SPKI at index 6
    outer, _ = decode(V3_ROOT)
    return outer.children[0].children[6]


# ---- 1. UNIVERSAL 0 -------------------------------------------------------------------------


@pytest.mark.parametrize("der", [True, False])
@pytest.mark.parametrize(
    "document",
    [
        bytes.fromhex("30020000"),  # SEQUENCE { 00 00 }
        bytes.fromhex("0000"),  # top level
        bytes.fromhex("000141"),  # tag 0 with a content octet
        bytes.fromhex("300706010000000500"),  # SEQUENCE { OID, 00 00, NULL }
    ],
)
def test_end_of_contents_is_not_an_element(document: bytes, der: bool) -> None:
    with pytest.raises(DecodeError):
        decode(document, der=der)


def test_end_of_contents_still_closes_an_indefinite_length() -> None:
    node, end = decode(bytes.fromhex("30800201010000"))
    assert end == 7
    assert len(node.children) == 1


def test_end_of_contents_inside_an_indefinite_construction_with_data_is_refused() -> None:
    # 00 01 41 is not the terminator `00 00`; it is tag 0 with content, an element nobody may send.
    with pytest.raises(DecodeError):
        decode(bytes.fromhex("30800001410000"))


def test_a_null_mutated_to_end_of_contents_is_refused_by_parse_certificate() -> None:
    mutated = V3_ROOT.replace(b"\x05\x00", b"\x00\x00", 1)
    if mutated == V3_ROOT:  # the ECDSA fixture has no NULL; use the RSA one
        mutated = V1_ROOT.replace(b"\x05\x00", b"\x00\x00", 1)
    assert mutated not in (V1_ROOT, V3_ROOT)
    with pytest.raises(DecodeError):
        parse_certificate(mutated, der=True)


# ---- 2. DEFAULT, shape and consistency ------------------------------------------------------


def _v1_with_explicit_version() -> bytes:
    return _rebuild(V1_ROOT, lambda fields, tail: ([bytes.fromhex("a003020100"), *fields], tail))


def test_explicit_default_version_is_refused_under_der() -> None:
    with pytest.raises(CertificateError) as caught:
        parse_certificate(_v1_with_explicit_version(), der=True)
    assert caught.value.rule == "default-encoded"


def test_explicit_default_version_is_a_defect_when_lenient_and_legal_ber() -> None:
    cert = parse_certificate(_v1_with_explicit_version(), der=True, lenient_values=True)
    assert cert.version == 0
    assert [d.rule for d in cert.defects] == ["default-encoded"]
    assert parse_certificate(_v1_with_explicit_version(), der=False).version == 0


def test_the_unmodified_v1_certificate_still_parses_clean() -> None:
    cert = parse_certificate(V1_ROOT, der=True)
    assert cert.version == 0
    assert cert.defects == ()


def test_version_2_with_extensions_is_refused() -> None:
    # RFC 5280 4.1.2.9: extensions "MUST only appear if the version is 3".
    def edit(fields, tail):  # type: ignore[no-untyped-def]
        assert fields[0] == bytes.fromhex("a003020102")
        fields[0] = bytes.fromhex("a003020101")
        return fields, tail

    mutated = _rebuild(V3_ROOT, edit)
    with pytest.raises(CertificateError) as caught:
        parse_certificate(mutated, der=True)
    assert caught.value.rule == "version-extensions"
    lenient = parse_certificate(mutated, der=True, lenient_values=True)
    assert [d.rule for d in lenient.defects] == ["version-extensions"]


def test_unique_id_in_a_version_1_certificate_is_refused() -> None:
    # RFC 5280 4.1.2.8: the unique identifiers "MUST NOT appear if the version is 1".
    mutated = _rebuild(V1_ROOT, lambda fields, tail: ([*fields, bytes.fromhex("81020000")], tail))
    with pytest.raises(CertificateError) as caught:
        parse_certificate(mutated, der=True)
    assert caught.value.rule == "version-unique-id"


def test_plain_version_2_is_accepted_because_rfc_5280_allows_it() -> None:
    # RFC 5280 4.1.2.1: "however, the version MAY be 2 or 3" for a certificate of basic fields.
    mutated = _rebuild(V1_ROOT, lambda fields, tail: ([bytes.fromhex("a003020101"), *fields], tail))
    assert parse_certificate(mutated, der=True).version == 1


def _spki_variants() -> dict[str, bytes]:
    spki = _spki_node()
    algorithm, bits = spki.children
    return {
        "bit-string-tag-turned-context": algorithm.raw + b"\x80" + bits.raw[1:],
        "octet-string-instead": algorithm.raw + b"\x04" + bits.raw[1:],
        "third-element": algorithm.raw + bits.raw + b"\x05\x00",
        "only-the-algorithm": algorithm.raw,
        "algorithm-with-three-elements": _tlv(
            0x30, b"".join(c.raw for c in algorithm.children) + b"\x05\x00\x05\x00"
        )
        + bits.raw,
        "algorithm-without-oid": _tlv(0x30, b"\x05\x00") + bits.raw,
    }


@pytest.mark.parametrize("name", list(_spki_variants()))
def test_a_malformed_spki_is_refused_with_a_named_rule(name: str) -> None:
    body = _spki_variants()[name]
    mutated = _rebuild(V3_ROOT, _replace_field(6, _tlv(0x30, body)))
    with pytest.raises(CertificateError) as caught:
        parse_certificate(mutated, der=True)
    assert caught.value.rule in {"spki-shape", "algorithm-identifier-shape"}


def _replace_field(index: int, new: bytes):  # type: ignore[no-untyped-def]
    def edit(fields, tail):  # type: ignore[no-untyped-def]
        fields[index] = new
        return fields, tail

    return edit


def test_a_three_element_signature_algorithm_is_refused() -> None:
    def edit(fields, tail):  # type: ignore[no-untyped-def]
        outer, _ = decode(tail[0])
        tail[0] = _tlv(0x30, b"".join(c.raw for c in outer.children) + b"\x05\x00" * 2)
        return fields, tail

    with pytest.raises(CertificateError) as caught:
        parse_certificate(_rebuild(V3_ROOT, edit), der=True)
    assert caught.value.rule == "algorithm-identifier-shape"


def test_the_genuine_certificates_pass_the_shape_checks() -> None:
    for path in sorted(FIXTURES.glob("*.der")):
        if path.name.startswith("crl"):
            continue
        parse_certificate(path.read_bytes(), der=True)


def _constraints(address: bytes) -> bytes:
    subtree = _tlv(0x30, _tlv(0x87, address))
    return _tlv(0x30, _tlv(0xA0, subtree))


def test_name_constraint_with_host_bits_set_is_refused() -> None:
    with pytest.raises(ExtensionError) as caught:
        parse_name_constraints(_constraints(bytes([10, 0, 0, 1, 255, 0, 0, 0])))
    assert caught.value.rule == "ip-host-bits"


def test_name_constraint_with_a_non_contiguous_mask_is_refused() -> None:
    with pytest.raises(ExtensionError) as caught:
        parse_name_constraints(_constraints(bytes([10, 0, 0, 0, 255, 0, 255, 0])))
    assert caught.value.rule == "ip-mask-not-contiguous"


def test_name_constraint_network_address_is_accepted() -> None:
    result = parse_name_constraints(_constraints(bytes([10, 0, 0, 0, 255, 0, 0, 0])))
    assert result.permitted is not None
    assert len(result.permitted) == 1
    v6 = bytes([0x20, 0x01, 0x0D, 0xB8]) + bytes(12) + bytes([255] * 4) + bytes(12)
    assert parse_name_constraints(_constraints(v6)).permitted is not None
    parse_name_constraints(_constraints(bytes(8)))  # 0.0.0.0/0


# ---- 3. depth and node count ----------------------------------------------------------------


def _nested(levels: int) -> bytes:
    inner = b"\x05\x00"
    for _ in range(levels):
        inner = b"\x30" + encode_length(len(inner)) + inner
    return inner


@pytest.mark.parametrize("requested", [100, 1000, 100_000, 10**9])
def test_max_depth_of_any_size_raises_depth_exceeded_not_recursion_error(requested: int) -> None:
    document = _nested(5000)
    with pytest.raises(DepthExceeded):
        decode(document, max_depth=requested)
    with pytest.raises(DepthExceeded):
        decode(document, der=True, limits=Limits(max_depth=requested))


def test_depth_below_the_ceiling_still_decodes() -> None:
    node, _ = decode(_nested(100), max_depth=200)
    assert node.tag.number == 16


def test_a_million_integer_sequence_raises_a_named_limit_error_quickly() -> None:
    body = b"\x02\x01\x01" * 1_000_000
    document = b"\x30" + encode_length(len(body)) + body
    started = time.perf_counter()
    with pytest.raises(NodeLimitExceeded):
        decode(document)
    assert time.perf_counter() - started < 15  # about 3.5 s here; the uncapped decode ran 7+ s


def test_node_limit_is_configurable_and_counts_every_node() -> None:
    document = b"\x30\x09" + b"\x02\x01\x01" * 3  # one SEQUENCE and three INTEGERs
    assert decode(document, limits=Limits(max_nodes=4))[1] == len(document)
    with pytest.raises(NodeLimitExceeded):
        decode(document, limits=Limits(max_nodes=3))


def test_default_node_limit_admits_a_large_realistic_crl_body() -> None:
    entry = b"\x30\x0c\x02\x04\x01\x02\x03\x04\x17\x04" + b"0000"  # not DER-valid time, BER only
    body = entry * 60_000
    document = b"\x30" + encode_length(len(body)) + body
    assert decode(document)[1] == len(document)
