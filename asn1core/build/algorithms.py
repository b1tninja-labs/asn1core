"""Algorithm parameters with DEFAULT fields: ``RSASSA-PSS-params`` (RFC 4055 3.1).

Every field of ``RSASSA-PSS-params`` has a DEFAULT, and the RFC turns X.690 §11.5 into explicit
signer duties (RFC 4055 3.1): implementations that generate signatures "MUST omit the hashAlgorithm
field when SHA-1 is used", "MUST omit the maskGenAlgorithm field when MGF1 with SHA-1 is used", and
"MUST omit the trailerField field". ``saltLength [2] INTEGER DEFAULT 20`` falls under §11.5 directly.
So the SHA-1 case is the empty SEQUENCE ``30 00``, ``rSASSA-PSS-Default-Params`` of 3.1.

The hash identifiers inside the parameters carry a NULL: RFC 4055 2.1 lists ``sha1Identifier ::= {
id-sha1, NULL }`` and its siblings as "the following algorithm identifiers are used when a NULL
parameter MUST be present", and 2.2 builds ``mgf1SHA256Identifier ::= { id-mgf1, sha256Identifier }``
from them. RFC 4055 2.1 also limits the hash functions to SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512
("no other one-way hash functions are supported by this specification"); anything else is refused.
The ``[0]``-``[2]`` tags are EXPLICIT: the RFC 4055 6 module is "DEFINITIONS EXPLICIT TAGS".
The RFC's verified errata (1468, 1676) are editorial and change nothing encoded here.
"""

from __future__ import annotations

from ..errors import BuildError
from .primitives import explicit, integer, null, object_identifier, sequence

__all__ = [
    "ID_MGF1",
    "ID_RSASSA_PSS",
    "PSS_HASHES",
    "rsassa_pss",
    "rsassa_pss_params",
]

_PKCS1 = (1, 2, 840, 113549, 1, 1)
#: ``id-RSASSA-PSS ::= { pkcs-1 10 }`` (RFC 4055 3.1).
ID_RSASSA_PSS = (*_PKCS1, 10)
#: ``id-mgf1 ::= { pkcs-1 8 }`` (RFC 4055 2.2).
ID_MGF1 = (*_PKCS1, 8)

_NIST_HASH = (2, 16, 840, 1, 101, 3, 4, 2)
#: The RFC 4055 2.1 hash functions: name -> (OID, digest length in octets).
PSS_HASHES: dict[str, tuple[tuple[int, ...], int]] = {
    "sha1": ((1, 3, 14, 3, 2, 26), 20),
    "sha224": ((*_NIST_HASH, 4), 28),
    "sha256": ((*_NIST_HASH, 1), 32),
    "sha384": ((*_NIST_HASH, 2), 48),
    "sha512": ((*_NIST_HASH, 3), 64),
}

_DEFAULT_SALT_LENGTH = 20


def _hash(name: str, what: str) -> tuple[tuple[int, ...], int]:
    if name not in PSS_HASHES:
        raise BuildError(
            f"{what} {name!r} is not one of the RFC 4055 2.1 hash functions "
            f"({', '.join(PSS_HASHES)})",
            rule="pss-hash",
        )
    return PSS_HASHES[name]


def _hash_identifier(oid: tuple[int, ...]) -> bytes:
    """``shaNNNIdentifier ::= { id-shaNNN, NULL }`` (RFC 4055 2.1)."""
    return sequence(object_identifier(oid), null())


def rsassa_pss_params(
    hash_algorithm: str = "sha256",
    *,
    salt_length: int | None = None,
    mgf_hash: str | None = None,
) -> bytes:
    """The DER of ``RSASSA-PSS-params`` with every DEFAULT-valued field omitted.

    ``salt_length=None`` takes the value RFC 4055 3.1 recommends, "the number of octets in the hash
    value". ``mgf_hash=None`` uses the message hash for MGF1, which 3.1 "strongly RECOMMENDED"; another
    RFC 4055 hash may be named. The trailer field is not a parameter: its value "MUST be 1" and a
    signer "MUST omit" it.
    """
    hash_oid, digest_length = _hash(hash_algorithm, "hashAlgorithm")
    mgf_oid, _ = _hash(hash_algorithm if mgf_hash is None else mgf_hash, "the MGF1 hash")
    salt = digest_length if salt_length is None else salt_length
    if not isinstance(salt, int) or isinstance(salt, bool) or salt < 0:
        raise BuildError(f"saltLength is a non-negative INTEGER, not {salt!r}", rule="pss-salt")
    sha1_oid = PSS_HASHES["sha1"][0]
    return sequence(
        None if hash_oid == sha1_oid else explicit(0, _hash_identifier(hash_oid)),
        None
        if mgf_oid == sha1_oid
        else explicit(1, sequence(object_identifier(ID_MGF1), _hash_identifier(mgf_oid))),
        None if salt == _DEFAULT_SALT_LENGTH else explicit(2, integer(salt)),
    )


def rsassa_pss(
    hash_algorithm: str = "sha256",
    *,
    salt_length: int | None = None,
    mgf_hash: str | None = None,
) -> bytes:
    """The ``AlgorithmIdentifier`` ``{ id-RSASSA-PSS, RSASSA-PSS-params }`` for a signature.

    RFC 4055 3.1: the parameters "MUST be present when used in the algorithm identifier associated
    with a signature value", so even the all-default case carries ``30 00``. The arguments are
    `rsassa_pss_params`'s.
    """
    params = rsassa_pss_params(hash_algorithm, salt_length=salt_length, mgf_hash=mgf_hash)
    return sequence(object_identifier(ID_RSASSA_PSS), params)
