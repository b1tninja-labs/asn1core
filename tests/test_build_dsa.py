"""``build.certificate.dsa_public_key``: RFC 3279 2.3.2, expectations derived by hand from the RFC."""

from __future__ import annotations

import pytest

from asn1core.build.certificate import dsa_public_key
from asn1core.errors import BuildError
from asn1core.keys import DsaParameters, DsaPublicKey, parse_spki

# id-dsa = 1.2.840.10040.4.1: 06 07 2A 86 48 CE 38 04 01
_OID = bytes.fromhex("06072A8648CE380401")
# Dss-Parms { p 23, q 11, g 4 }; DSAPublicKey y = 5 inside a BIT STRING (0 unused bits)
_PARMS = bytes.fromhex("300902011702010B020104")
_KEY = bytes.fromhex("030400020105")


def test_the_tiny_vector_encodes_byte_for_byte() -> None:
    # AlgorithmIdentifier: 30 14 (9 + 11 = 20), SPKI: 30 1C (22 + 6 = 28)
    expected = bytes.fromhex("301C3014") + _OID + _PARMS + _KEY
    assert len(expected) == 2 + 0x1C
    assert dsa_public_key(5, 23, 11, 4) == expected


def test_inherited_parameters_are_absent_not_null() -> None:
    # AlgorithmIdentifier: 30 09 (OID only), SPKI: 30 11 (11 + 6 = 17)
    spki = dsa_public_key(5)
    assert spki == bytes.fromhex("30113009") + _OID + _KEY
    assert b"\x05\x00" not in spki
    key = parse_spki(spki).key
    assert isinstance(key, DsaPublicKey)
    assert key.y == 5
    assert key.parameters is None


def test_a_partial_parameter_set_is_refused() -> None:
    for kwargs in ({"p": 23}, {"q": 11}, {"g": 4}, {"p": 23, "q": 11}, {"q": 11, "g": 4}):
        with pytest.raises(BuildError) as caught:
            dsa_public_key(5, **kwargs)
        assert caught.value.rule == "dsa-key"


@pytest.mark.parametrize("args", [(0,), (-1,), (5, 0, 11, 4), (5, 23, -11, 4), (5, 23, 11, 0)])
def test_integers_must_be_positive(args: tuple[int, ...]) -> None:
    with pytest.raises(BuildError) as caught:
        dsa_public_key(*args)
    assert caught.value.rule == "dsa-key"


def test_dsa_spki_round_trips_through_the_reader_and_cryptography() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dsa

    private = dsa.generate_private_key(key_size=1024)  # noqa: S505 - a throwaway fixture key; speed matters, strength does not
    numbers = private.public_key().public_numbers()
    pn = numbers.parameter_numbers
    spki = dsa_public_key(numbers.y, pn.p, pn.q, pn.g)

    key = parse_spki(spki).key
    assert isinstance(key, DsaPublicKey)
    assert key.y == numbers.y
    assert key.parameters == DsaParameters(p=pn.p, q=pn.q, g=pn.g)

    loaded = serialization.load_der_public_key(spki)
    assert isinstance(loaded, dsa.DSAPublicKey)
    assert loaded.public_numbers() == numbers
    assert spki == private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
