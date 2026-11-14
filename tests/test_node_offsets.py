"""Where a node sits inside the octets it was decoded from (row ``dk.node-offsets``).

RFC 3414 section 6.3.1 and 6.3.2 (and 7.3.1, 7.3.2 for SHA): the USM MAC is computed over the whole
message with msgAuthenticationParameters replaced by 12 zero octets, and that field sits inside
msgSecurityParameters, an OCTET STRING whose value is the BER of UsmSecurityParameters (section 2.4).
A caller therefore needs the field's position in the original octets: re-encoding the message to find
it would change any long-form length RFC 3417 section 8 allows, and the MAC with it.
"""

from __future__ import annotations

import pytest

from asn1core import content_offset, decode, offset_of
from asn1core.build import integer, octet_string, sequence


def _v3_message(auth: bytes) -> bytes:
    usm = sequence(
        octet_string(bytes.fromhex("80001f8880")),  # msgAuthoritativeEngineID
        integer(3),  # msgAuthoritativeEngineBoots
        integer(1200),  # msgAuthoritativeEngineTime
        octet_string(b"operator"),  # msgUserName
        octet_string(auth),  # msgAuthenticationParameters
        octet_string(b""),  # msgPrivacyParameters
    )
    header = sequence(integer(7), integer(65507), octet_string(b"\x01"), integer(3))
    scoped = sequence(
        octet_string(b""),
        octet_string(b""),
        bytes.fromhex("a00b020101020100020100 3000".replace(" ", "")),
    )
    return sequence(integer(3), header, octet_string(usm), scoped)


def test_usm_authentication_parameters_are_located_and_zeroed() -> None:
    mac = bytes(range(0xA0, 0xAC))
    whole = _v3_message(mac)
    root, _ = decode(whole)
    security = root.children[2]
    at_security = offset_of(root, (2,)) + content_offset(security)
    usm, _ = decode(security.payload or b"")
    auth = usm.children[4]
    at_auth = at_security + offset_of(usm, (4,)) + content_offset(auth)
    assert whole[at_auth : at_auth + 12] == mac
    zeroed = whole[:at_auth] + bytes(12) + whole[at_auth + 12 :]
    assert zeroed == _v3_message(bytes(12))


def test_offsets_hold_under_long_form_and_indefinite_lengths() -> None:
    long_form = bytes.fromhex("308200090201030481036162 63".replace(" ", ""))
    root, _ = decode(long_form)
    assert content_offset(root) == 4
    child = root.children[1]
    assert offset_of(root, (1,)) == 7
    assert content_offset(child) == 3
    start = offset_of(root, (1,)) + content_offset(child)
    assert long_form[start : start + 3] == b"abc"

    indefinite = bytes.fromhex("3080020103300504036162 630000".replace(" ", ""))
    root, _ = decode(indefinite)
    assert content_offset(root) == 2
    assert offset_of(root, (1, 0)) == 7
    start = offset_of(root, (1, 0)) + content_offset(root.children[1].children[0])
    assert indefinite[start : start + 3] == b"abc"


def test_an_empty_path_is_the_root_and_a_bad_path_is_refused() -> None:
    root, _ = decode(bytes.fromhex("3003020101"))
    assert offset_of(root, ()) == 0
    with pytest.raises(IndexError):
        offset_of(root, (1,))
    with pytest.raises(ValueError, match="primitive"):
        offset_of(root, (0, 0))
