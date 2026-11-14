"""Shared helpers for the `asn1core.build` tests: throwaway keys and a signing step.

The builder never signs, so every round-trip test needs a signer. `cryptography` supplies the keys and
the signatures, and is also the independent reader the finished documents are loaded back through.
Nothing here is a fixture a test depends on for its expected bytes.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from asn1core.build import (
    algorithm_identifier,
    ec_public_key,
    null,
    okp_public_key,
    rsa_public_key,
)

UTC = datetime.UTC
NOW = datetime.datetime(2026, 11, 13, 12, 0, 0, tzinfo=UTC)
YEAR = datetime.timedelta(days=365)

SECP256R1 = (1, 2, 840, 10045, 3, 1, 7)
ECDSA_SHA256 = algorithm_identifier((1, 2, 840, 10045, 4, 3, 2))  # RFC 5758: parameters absent
SHA256_RSA = algorithm_identifier((1, 2, 840, 113549, 1, 1, 11), null())  # RFC 4055: NULL
ED25519 = algorithm_identifier((1, 3, 101, 112))  # RFC 8410: parameters absent


@dataclass(frozen=True)
class Signer:
    """A private key, the SPKI the builder wants, the AlgorithmIdentifier, and a sign function."""

    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | ed25519.Ed25519PrivateKey
    spki: bytes
    algorithm: bytes
    key_bits: bytes  # the subjectPublicKey octets, for key identifiers

    def sign(self, data: bytes) -> bytes:
        if isinstance(self.key, ec.EllipticCurvePrivateKey):
            return self.key.sign(data, ec.ECDSA(hashes.SHA256()))
        if isinstance(self.key, rsa.RSAPrivateKey):
            return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return self.key.sign(data)


def ec_signer() -> Signer:
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return Signer(key, ec_public_key(SECP256R1, point), ECDSA_SHA256, point)


def rsa_signer() -> Signer:
    key = rsa.generate_private_key(65537, 2048)
    numbers = key.public_key().public_numbers()
    spki = rsa_public_key(numbers.n, numbers.e)
    bits = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.PKCS1
    )
    return Signer(key, spki, SHA256_RSA, bits)


def ed_signer() -> Signer:
    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return Signer(key, okp_public_key((1, 3, 101, 112), raw), ED25519, raw)
