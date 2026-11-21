"""AlgorithmIdentifier and SubjectPublicKeyInfo read as contents, not as opaque slices.

`x509.subject_public_key_info` hands back the stored TLV, which is what a key hash wants. A
verifier wants the key: RSA ``n`` and ``e``, the EC curve and point, the EdDSA or XDH key octets.
This module answers that and nothing else. **No curve arithmetic and no cryptography happens
here**: an EC point is returned as the octets that were sent, and whether it lies on the curve is
the caller's (or the crypto library's) question.

Rules enforced, each read through rfclib on 2026-11-13:

* ``rsaEncryption`` (RFC 3279 section 2.3.1): parameters MUST be the ASN.1 type NULL, the key is a
  DER ``RSAPublicKey`` inside the BIT STRING. Absent parameters are refused, and a *present NULL
  is kept distinct from absent* (`AlgorithmIdentifier.parameters_present`), because RFC 8410 asks
  for the opposite for the curve algorithms and a caller diffing the two needs both facts.
* ``id-RSASSA-PSS`` and ``id-RSAES-OAEP`` (RFC 4055 section 1.2): the key is the same
  ``RSAPublicKey``; the parameters are optional and are returned undecoded, since they restrict
  use and are policy.
* ``id-ecPublicKey`` (RFC 5480 section 2.1.1): parameters MUST be present and be a ``namedCurve``
  OID; ``implicitCurve`` (NULL) and ``specifiedCurve`` (a SEQUENCE) MUST NOT be used and are
  refused with a named reason. The point's first octet must be 0x04 or 0x02/0x03; anything else
  (the hybrid forms 0x06/0x07 included) MUST be rejected (section 2.2), and the length is checked
  against the curve only for the three NIST curves RFC 5480 makes mandatory in practice.
* ``id-ecDH`` and ``id-ecMQV`` (RFC 5480 section 2.1.2): the same shape. Section 2.1.2 says the
  parameters are always ECParameters and MUST always be present, citing section 2.1.1, so a
  namedCurve is required and implicitCurve and specifiedCurve are refused. Appendix A, under the
  section 2.1.2 headings, gives each algorithm ``ECPoint ::= OCTET STRING`` and "Parameters are
  ECParameters"; section 2.1 applies section 2.2's point rules to all three identifiers, so a
  hybrid point is refused here too.
* ``id-X25519``, ``id-X448``, ``id-Ed25519``, ``id-Ed448`` (RFC 8410 sections 3 and 4): parameters
  MUST be absent, and the BIT STRING holds exactly the key octets with no unused bits. RFC 8410
  does not restate the lengths; they are 32 (X25519) and 56 (X448) from RFC 7748 section 5, and
  32 (Ed25519) and 57 (Ed448) from RFC 8032 (sections 5.1.2 and 5.2.2, and section 7), and a key
  of any other length is refused.
* ``id-dsa`` (RFC 3279 section 2.3.2): the domain parameters are optional, "When omitted, the
  parameters component MUST be omitted entirely", so absent is `DsaPublicKey.parameters` None and a
  NULL in their place is refused. Present parameters are ``Dss-Parms ::= SEQUENCE { p, q, g }``,
  three positive INTEGERs. The key "MUST be ASN.1 DER encoded as an INTEGER" inside the BIT STRING
  (``DSAPublicKey ::= INTEGER``), so it is read with DER whatever ``der`` says for the outer
  document. **Inheritance is not done here**: section 2.3.2 says the issuer's parameters apply when
  the subject's are omitted, and only a path knows the issuer (RFC 5280 section 6.1.4(e) carries
  them as working_public_key_parameters), so absence is reported and the caller supplies them.
  RFC 5480 restates these definitions in its Appendix A module and adds no rule for DSA keys.
* Any other algorithm is returned as `UnknownKey`: OID, parameters and key bits untouched.
  Recognising an algorithm is not accepting it.

RFC 8410 errata 6263, 6738, 7384 and 8297 are verified and concern sections 7 and 9 and the
examples; none changes a rule used here. RFC 5480 errata 6670 and 8026 concern section 3 and
section 4's table; none is on section 2.1.1 or 2.1.2. RFC 3279 has five verified errata (307,
2048, 4036, 4102, 7296) and two held (1909, 6672), none on section 2.3.1 or 2.3.2; 4036 corrects
the order of g in section 2.3.3 (Diffie-Hellman), not the DSA text.
"""

from __future__ import annotations

from dataclasses import dataclass

from .der import check_bit_string
from .errors import CertificateError
from .node import Defect, Node, decode
from .oid import decode_oid, parse_oid_string
from .tag import Tag, TagClass

__all__ = [
    "ID_DSA",
    "ID_ECDSA_PUBLIC_KEY",
    "ID_EC_DH",
    "ID_EC_MQV",
    "ID_ED448",
    "ID_ED25519",
    "ID_RSAES_OAEP",
    "ID_RSASSA_PSS",
    "ID_RSA_ENCRYPTION",
    "ID_X448",
    "ID_X25519",
    "AlgorithmIdentifier",
    "DsaParameters",
    "DsaPublicKey",
    "EcKeyMaterial",
    "EcPublicKey",
    "KeyMaterial",
    "OkpPublicKey",
    "PublicKey",
    "PublicKeyError",
    "RawKeyMaterial",
    "RsaKeyMaterial",
    "RsaPublicKey",
    "SignatureValueError",
    "SubjectPublicKeyInfo",
    "UnknownKey",
    "key_material",
    "parse_algorithm_identifier",
    "parse_dsa_parameters",
    "parse_ecdsa_signature",
    "parse_spki",
]

ID_RSA_ENCRYPTION = parse_oid_string("1.2.840.113549.1.1.1")
ID_RSAES_OAEP = parse_oid_string("1.2.840.113549.1.1.7")  # RFC 4055 section 4.1
ID_RSASSA_PSS = parse_oid_string("1.2.840.113549.1.1.10")  # RFC 4055 section 3.1
ID_ECDSA_PUBLIC_KEY = parse_oid_string("1.2.840.10045.2.1")  # RFC 5480 section 2.1.1
ID_EC_DH = parse_oid_string("1.3.132.1.12")  # RFC 5480 section 2.1.2
ID_EC_MQV = parse_oid_string("1.3.132.1.13")  # RFC 5480 section 2.1.2
ID_X25519 = parse_oid_string("1.3.101.110")  # RFC 8410 section 3
ID_X448 = parse_oid_string("1.3.101.111")
ID_ED25519 = parse_oid_string("1.3.101.112")
ID_ED448 = parse_oid_string("1.3.101.113")
ID_DSA = parse_oid_string("1.2.840.10040.4.1")  # RFC 3279 section 2.3.2

# RFC 7748 section 5 (X25519 32 octets, X448 56) and RFC 8032 sections 5.1.5 and 5.2.5 (Ed25519 32,
# Ed448 57). Read from those documents' own text, not from RFC 8410, which defers to them.
_OKP_LENGTH = {ID_X25519: 32, ID_X448: 56, ID_ED25519: 32, ID_ED448: 57}

# Field size in octets for the curves whose point length this module checks: the OIDs are RFC 5480
# section 2.1.1.1 (secp256r1, secp384r1, secp521r1).
_CURVE_OCTETS = {
    parse_oid_string("1.2.840.10045.3.1.7"): 32,
    parse_oid_string("1.3.132.0.34"): 48,
    parse_oid_string("1.3.132.0.35"): 66,
}

_SEQUENCE = Tag(16, True, TagClass.universal)
_INTEGER = Tag(2, False, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)
_BIT_STRING = Tag(3, False, TagClass.universal)
_NULL = Tag(5, False, TagClass.universal)


class PublicKeyError(CertificateError):
    """Well-formed DER, but not a public key this profile describes."""


@dataclass(frozen=True, slots=True)
class AlgorithmIdentifier:
    """``SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`` with absence kept distinct.

    ``parameters`` is the parameters node, or None when the field is absent. ``NULL`` parameters
    are a node whose tag is NULL, so absent and NULL never collapse.
    """

    oid: tuple[int, ...]
    parameters: Node | None
    raw: bytes

    @property
    def dotted(self) -> str:
        return ".".join(map(str, self.oid))

    @property
    def parameters_present(self) -> bool:
        return self.parameters is not None

    @property
    def parameters_null(self) -> bool:
        return self.parameters is not None and self.parameters.tag == _NULL


@dataclass(frozen=True, slots=True)
class RsaPublicKey:
    """RSAPublicKey: ``modulus`` and ``public_exponent`` as non-negative integers."""

    modulus: int
    public_exponent: int


@dataclass(frozen=True, slots=True)
class EcPublicKey:
    """An EC key: the named-curve OID and the ECPoint octets exactly as sent."""

    curve: tuple[int, ...]
    point: bytes

    @property
    def compressed(self) -> bool:
        return self.point[0] in (2, 3)


@dataclass(frozen=True, slots=True)
class OkpPublicKey:
    """An RFC 8410 key: the algorithm OID (X25519, X448, Ed25519, Ed448) and the key octets."""

    algorithm: tuple[int, ...]
    key: bytes


@dataclass(frozen=True, slots=True)
class DsaParameters:
    """``Dss-Parms`` (RFC 3279 section 2.3.2): the domain parameters p, q and g."""

    p: int
    q: int
    g: int


@dataclass(frozen=True, slots=True)
class DsaPublicKey:
    """A DSA key: ``y`` and the domain parameters, or None when the SPKI omitted them.

    None is not "no parameters exist": RFC 3279 section 2.3.2 has them inherited from the issuer
    when the issuer signed with DSA, and otherwise "distributed by other means". Deciding which is
    the caller's (`with_parameters` builds the key once they are known).
    """

    y: int
    parameters: DsaParameters | None

    def with_parameters(self, parameters: DsaParameters) -> DsaPublicKey:
        return DsaPublicKey(self.y, parameters)


@dataclass(frozen=True, slots=True)
class UnknownKey:
    """An algorithm this module does not interpret; ``key_bits`` is the BIT STRING content."""

    key_bits: bytes
    unused_bits: int


PublicKey = RsaPublicKey | EcPublicKey | OkpPublicKey | DsaPublicKey | UnknownKey


@dataclass(frozen=True, slots=True)
class SubjectPublicKeyInfo:
    """A decoded SubjectPublicKeyInfo. ``raw`` is the stored TLV, the bytes a key hash covers."""

    algorithm: AlgorithmIdentifier
    key: PublicKey
    raw: bytes


def parse_algorithm_identifier(node: Node) -> AlgorithmIdentifier:
    """Read an AlgorithmIdentifier node (RFC 5280 section 4.1.1.2)."""
    if node.tag != _SEQUENCE or not 1 <= len(node.children) <= 2:
        raise PublicKeyError("an AlgorithmIdentifier is a SEQUENCE of one or two elements")
    oid_node = node.children[0]
    if oid_node.tag != _OID or oid_node.payload is None:
        raise PublicKeyError(f"algorithm is an OID, found tag {oid_node.tag!r}")
    parameters = node.children[1] if len(node.children) == 2 else None
    return AlgorithmIdentifier(
        oid=decode_oid(oid_node.payload), parameters=parameters, raw=node.raw
    )


def parse_spki(buffer: bytes, *, der: bool = True) -> SubjectPublicKeyInfo:
    """Decode a SubjectPublicKeyInfo TLV, such as ``Certificate.subject_public_key_info``.

    Raises:
        PublicKeyError: a rule above is violated, or the key does not have the algorithm's shape.
        DerViolation, DecodeError, TruncatedError: from the codec.
    """
    node, end = decode(buffer, der=der)
    if end != len(buffer):
        raise PublicKeyError(f"{len(buffer) - end} octet(s) follow the SubjectPublicKeyInfo")
    if node.tag != _SEQUENCE or len(node.children) != 2:
        raise PublicKeyError("SubjectPublicKeyInfo is a SEQUENCE of two elements")
    algorithm = parse_algorithm_identifier(node.children[0])
    bits = node.children[1]
    if bits.tag != _BIT_STRING or bits.payload is None:
        raise PublicKeyError(f"subjectPublicKey is a BIT STRING, found tag {bits.tag!r}")
    unused, data = check_bit_string(bits.payload)
    return SubjectPublicKeyInfo(
        algorithm=algorithm, key=_read_key(algorithm, unused, data, der=der), raw=node.raw
    )


# --- a typed view of the key, for a screener (row dk.key-material) -------------------------------------

# RFC 5480 section 2.1.1.1 names the curves secp256r1, secp384r1 and secp521r1; FIPS 186 calls them
# P-256, P-384 and P-521, which is the name a screener keys on. Both are kept.
_CURVE_NAMES = {
    parse_oid_string("1.2.840.10045.3.1.7"): ("P-256", "secp256r1"),
    parse_oid_string("1.3.132.0.34"): ("P-384", "secp384r1"),
    parse_oid_string("1.3.132.0.35"): ("P-521", "secp521r1"),
}

# RFC 9881 section 2 paragraph 7 (id-ml-dsa-44, -65, -87 under 2.16.840.1.101.3.4.3) and section 4
# paragraph 8 (ML-DSA-44-PublicKey ::= OCTET STRING (SIZE (1312)), 1952 and 2592). Erratum 8699 confirms
# 2592: Appendix A prints 2602, a typo, and section 4 is right.
_ML_DSA = {
    parse_oid_string("2.16.840.1.101.3.4.3.17"): ("ML-DSA-44", 1312),
    parse_oid_string("2.16.840.1.101.3.4.3.18"): ("ML-DSA-65", 1952),
    parse_oid_string("2.16.840.1.101.3.4.3.19"): ("ML-DSA-87", 2592),
}
_OKP_NAMES = {
    ID_X25519: ("montgomery", "X25519"),
    ID_X448: ("montgomery", "X448"),
    ID_ED25519: ("eddsa", "Ed25519"),
    ID_ED448: ("eddsa", "Ed448"),
}


@dataclass(frozen=True, slots=True)
class EcKeyMaterial:
    """An EC key as fixed-width big-endian octets (RFC 5480 section 2.2).

    ``x`` and ``y`` are as wide as the curve's field (32, 48, 66 octets for P-256, P-384, P-521), with
    leading zeros kept; for a curve this module does not name the width comes from the length of the
    point. A compressed point (first octet 0x02 or 0x03) has ``y`` None, because computing it needs a
    modular square root, which is key arithmetic and belongs to ``sigwire[verify]``; ``y_parity`` is its
    low bit, which the first octet carries. **Whether the point is on the curve is not checked here,
    for the same reason.**
    """

    algorithm: tuple[int, ...]
    curve: tuple[int, ...]
    curve_name: str | None  # "P-256", "P-384", "P-521"; None for any other named curve
    curve_sec_name: str | None  # "secp256r1", ...
    point: bytes  # the ECPoint octets as sent
    x: bytes
    y: bytes | None
    compressed: bool
    y_parity: int


@dataclass(frozen=True, slots=True)
class RsaKeyMaterial:
    """An RSA key (RFC 8017 appendix A.1.1): modulus n and public exponent e as integers."""

    algorithm: tuple[int, ...]  # rsaEncryption, id-RSASSA-PSS or id-RSAES-OAEP
    modulus: int
    exponent: int
    defects: tuple[Defect, ...] = ()  # only ever non-empty under ``key_material(lenient=True)``

    @property
    def modulus_bits(self) -> int:
        return self.modulus.bit_length()

    @property
    def modulus_bytes(self) -> bytes:
        """The modulus as minimal big-endian octets, no leading zero."""
        return self.modulus.to_bytes((self.modulus.bit_length() + 7) // 8, "big")


@dataclass(frozen=True, slots=True)
class RawKeyMaterial:
    """Any other key: the algorithm and the key octets, uninterpreted.

    ``family`` is ``"eddsa"`` (Ed25519, Ed448), ``"montgomery"`` (X25519, X448), ``"ml-dsa"``, ``"dsa"``
    or ``"other"``. ``key`` is the BIT STRING content after the unused-bits octet; for DSA it is the DER
    of ``DSAPublicKey ::= INTEGER`` (RFC 3279 section 2.3.2).
    """

    algorithm: tuple[int, ...]
    family: str
    algorithm_name: str | None
    key: bytes
    unused_bits: int
    parameters: bytes | None  # the AlgorithmIdentifier parameters TLV as sent, or None when absent


KeyMaterial = EcKeyMaterial | RsaKeyMaterial | RawKeyMaterial


def key_material(spki: bytes, *, der: bool = True, lenient: bool = False) -> KeyMaterial:
    """The key in a SubjectPublicKeyInfo (RFC 5280 section 4.1) as a typed, screener-ready value.

    Everything `parse_spki` refuses is refused here, with `PublicKeyError`: the SPKI structure, the
    named-curve rule and a first octet other than 0x04, 0x02, 0x03 (RFC 5480 2.2 paragraph 5, which bars
    the hybrid forms too), an ECPoint of the wrong length for its curve, unused bits, a non-positive RSA
    modulus or exponent, an Ed25519-family key of the wrong size. On top of that an ML-DSA key must be
    exactly 1312, 1952 or 2592 octets with absent parameters (RFC 9881 sections 2 and 4).

    **No point is checked against its curve and no point is decompressed.** That is modular arithmetic on
    curve constants, asn1core's stated non-goal; ``sigwire[verify]`` does it. An off-curve point comes
    back as the bytes it was.

    ``lenient=True`` changes one thing, in the way `decode(lenient_values=True)` does: an RSA modulus or
    exponent written with its sign bit set and no padding octet, which as an INTEGER is negative (X.690
    8.3.2) and which real trust stores contain (Microsoft's 512-bit "Root Agency" test root), is read as
    the unsigned number every RSA implementation means and listed in ``RsaKeyMaterial.defects`` (rule
    ``rsa-negative-modulus``). A screener of issued keys wants those keys, not a refusal. Zero is still
    refused, and so is every other fault.
    """
    try:
        info = parse_spki(spki, der=der)
    except PublicKeyError:
        recovered = _lenient_rsa(spki, der=der) if lenient else None
        if recovered is None:
            raise
        return recovered
    algorithm, key = info.algorithm, info.key
    if isinstance(key, EcPublicKey):
        return _ec_material(algorithm.oid, key)
    if isinstance(key, RsaPublicKey):
        return RsaKeyMaterial(algorithm.oid, key.modulus, key.public_exponent)
    node, _ = decode(spki, der=der)
    unused, data = check_bit_string(node.children[1].payload or b"")
    parameters = algorithm.parameters.raw if algorithm.parameters is not None else None
    oid = algorithm.oid
    if oid in _ML_DSA:
        name, size = _ML_DSA[oid]
        if algorithm.parameters is not None:
            raise PublicKeyError(f"parameters MUST be absent for {name} (RFC 9881 section 2)")
        _whole_octets(unused, f"an {name} public key")
        if len(data) != size:
            raise PublicKeyError(
                f"{name} public key is {len(data)} octets, expected {size} (RFC 9881 section 4)"
            )
        return RawKeyMaterial(oid, "ml-dsa", name, data, 0, None)
    if oid in _OKP_NAMES:
        family, name = _OKP_NAMES[oid]
        return RawKeyMaterial(oid, family, name, data, unused, None)
    if oid == ID_DSA:
        return RawKeyMaterial(oid, "dsa", None, data, unused, parameters)
    return RawKeyMaterial(oid, "other", None, data, unused, parameters)


def _lenient_rsa(spki: bytes, *, der: bool) -> RsaKeyMaterial | None:
    """The RSA key of an SPKI whose only fault is a sign bit on the modulus or exponent, else None.

    None means "not that fault", and the caller re-raises the original error. Everything else
    `parse_spki` checks is checked again here, so leniency covers one defect and nothing more.
    """
    node, end = decode(spki, der=der)
    if end != len(spki) or node.tag != _SEQUENCE or len(node.children) != 2:
        return None
    algorithm = parse_algorithm_identifier(node.children[0])
    bits = node.children[1]
    if algorithm.oid not in (ID_RSA_ENCRYPTION, ID_RSASSA_PSS, ID_RSAES_OAEP):
        return None
    if algorithm.oid == ID_RSA_ENCRYPTION and not algorithm.parameters_null:
        return None
    if bits.tag != _BIT_STRING or bits.payload is None:
        return None
    unused, data = check_bit_string(bits.payload)
    if unused:
        return None
    inner, inner_end = decode(data, der=der)
    if inner_end != len(data) or inner.tag != _SEQUENCE or len(inner.children) != 2:
        return None
    values: list[int] = []
    defects: list[Defect] = []
    for child, what in zip(inner.children, ("modulus", "publicExponent"), strict=True):
        if child.tag != _INTEGER or not child.payload:
            return None
        value = int.from_bytes(child.payload, "big")
        if value == 0:
            return None
        if child.payload[0] & 0x80:
            defects.append(
                Defect(
                    rule="rsa-negative-modulus",
                    message=f"the {what} INTEGER has its sign bit set and no padding octet, so as written "
                    "it is negative (X.690 8.3.2); read as the unsigned number",
                    offset=None,
                )
            )
        values.append(value)
    return RsaKeyMaterial(algorithm.oid, values[0], values[1], tuple(defects))


def _ec_material(algorithm: tuple[int, ...], key: EcPublicKey) -> EcKeyMaterial:
    point = key.point
    compressed = point[0] in (2, 3)
    body = point[1:]
    if compressed:
        width = len(body)
    elif len(body) % 2:
        raise PublicKeyError(
            f"an uncompressed ECPoint holds X and Y of one width, found {len(body)} octets"
        )
    else:
        width = len(body) // 2
    if width == 0:
        raise PublicKeyError("the ECPoint holds no coordinate")
    names = _CURVE_NAMES.get(key.curve, (None, None))
    x = body[:width]
    y = None if compressed else body[width:]
    parity = point[0] & 1 if compressed else body[-1] & 1
    return EcKeyMaterial(algorithm, key.curve, names[0], names[1], point, x, y, compressed, parity)


def _read_key(algorithm: AlgorithmIdentifier, unused: int, data: bytes, *, der: bool) -> PublicKey:
    oid = algorithm.oid
    if oid in (ID_RSA_ENCRYPTION, ID_RSASSA_PSS, ID_RSAES_OAEP):
        if oid == ID_RSA_ENCRYPTION and not algorithm.parameters_null:
            raise PublicKeyError(
                "rsaEncryption parameters MUST be NULL (RFC 3279 2.3.1); "
                + ("absent" if algorithm.parameters is None else "present but not NULL")
            )
        null = algorithm.parameters
        if null is not None and null.tag == _NULL and null.payload:
            raise PublicKeyError("NULL parameters carry content")
        _whole_octets(unused, "RSAPublicKey")
        return _read_rsa(data, der=der)
    if oid in (ID_ECDSA_PUBLIC_KEY, ID_EC_DH, ID_EC_MQV):
        return _read_ec(algorithm, unused, data)
    if oid in _OKP_LENGTH:
        if algorithm.parameters is not None:
            raise PublicKeyError(
                f"parameters MUST be absent for {algorithm.dotted} (RFC 8410 section 3)"
            )
        _whole_octets(unused, "an RFC 8410 public key")
        if len(data) != _OKP_LENGTH[oid]:
            raise PublicKeyError(
                f"{algorithm.dotted} public key is {len(data)} octets, expected {_OKP_LENGTH[oid]}"
            )
        return OkpPublicKey(algorithm=oid, key=data)
    if oid == ID_DSA:
        return _read_dsa(algorithm, unused, data)
    return UnknownKey(key_bits=data, unused_bits=unused)


def _whole_octets(unused: int, what: str) -> None:
    if unused:
        raise PublicKeyError(f"{what} is a whole number of octets, BIT STRING has {unused} unused")


class SignatureValueError(CertificateError):
    """Well-formed DER that is not the signature structure the algorithm defines."""


def parse_ecdsa_signature(buffer: bytes) -> tuple[int, int]:
    """``(r, s)`` from a DER ``Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`` (RFC 3279 2.2.3).

    The same structure is the ECDSA signature body of TLS 1.2 ``digitally-signed`` (RFC 4492 5.4,
    unchanged in RFC 8422 5.4), which is how CT signs SCTs and tree heads. Read strictly as DER: a
    padded INTEGER or a long-form length raises `DerViolation`, and a wrong shape, a trailing octet or
    a value below 1 raises `SignatureValueError`. Whether ``r`` and ``s`` are below the curve order is
    the verifier's check (``sigwire[verify]``), which takes these integers.
    """
    node, end = decode(buffer, der=True)
    if end != len(buffer):
        raise SignatureValueError(f"{len(buffer) - end} octet(s) follow the Ecdsa-Sig-Value")
    if node.tag != _SEQUENCE or len(node.children) != 2:
        raise SignatureValueError("Ecdsa-Sig-Value is a SEQUENCE of exactly r and s")
    values: list[int] = []
    for child, name in zip(node.children, ("r", "s"), strict=True):
        if child.tag != _INTEGER or child.payload is None:
            raise SignatureValueError(f"{name} is an INTEGER, found tag {child.tag!r}")
        value = int.from_bytes(child.payload, "big", signed=True)
        if value < 1:
            raise SignatureValueError(f"{name} must be at least 1, found {value}")
        values.append(value)
    return values[0], values[1]


def _read_rsa(data: bytes, *, der: bool) -> RsaPublicKey:
    node, end = decode(data, der=der)
    if end != len(data):
        raise PublicKeyError("octets follow the RSAPublicKey")
    if node.tag != _SEQUENCE or len(node.children) != 2:
        raise PublicKeyError("RSAPublicKey is a SEQUENCE of modulus and publicExponent")
    values: list[int] = []
    for child, name in zip(node.children, ("modulus", "publicExponent"), strict=True):
        if child.tag != _INTEGER or child.payload is None:
            raise PublicKeyError(f"{name} is an INTEGER, found tag {child.tag!r}")
        value = int.from_bytes(child.payload, "big", signed=True)
        if value <= 0:
            raise PublicKeyError(f"{name} must be positive")
        values.append(value)
    return RsaPublicKey(modulus=values[0], public_exponent=values[1])


def _positive(node: Node, what: str) -> int:
    if node.tag != _INTEGER or node.payload is None:
        raise PublicKeyError(f"{what} is an INTEGER, found tag {node.tag!r}")
    value = int.from_bytes(node.payload, "big", signed=True)
    if value <= 0:
        raise PublicKeyError(f"{what} must be positive")
    return value


def parse_dsa_parameters(node: Node) -> DsaParameters:
    """``Dss-Parms ::= SEQUENCE { p INTEGER, q INTEGER, g INTEGER }`` (RFC 3279 section 2.3.2).

    ``node`` is the AlgorithmIdentifier's parameters element, decoded under whatever rules the
    enclosing document was read with. Each value must be a positive INTEGER; whether p and q are
    primes and g generates the order-q subgroup is the verifier's question, not this decoder's.

    Raises:
        PublicKeyError: NULL in place of the parameters (RFC 3279 section 2.3.2: when omitted
            they "MUST be omitted entirely"), or anything but a SEQUENCE of three INTEGERs.
    """
    if node.tag == _NULL:
        raise PublicKeyError(
            "id-dsa parameters are omitted entirely or are Dss-Parms, never NULL "
            "(RFC 3279 section 2.3.2)"
        )
    if node.tag != _SEQUENCE or len(node.children) != 3:
        raise PublicKeyError("Dss-Parms is a SEQUENCE of p, q and g (RFC 3279 section 2.3.2)")
    p, q, g = (_positive(child, name) for child, name in zip(node.children, "pqg", strict=True))
    return DsaParameters(p=p, q=q, g=g)


def _read_dsa(algorithm: AlgorithmIdentifier, unused: int, data: bytes) -> DsaPublicKey:
    params = algorithm.parameters
    parameters = None if params is None else parse_dsa_parameters(params)
    _whole_octets(unused, "DSAPublicKey")
    # "The DSA public key MUST be ASN.1 DER encoded as an INTEGER" (section 2.3.2), whatever rules
    # the certificate around it was read under.
    node, end = decode(data, der=True)
    if end != len(data):
        raise PublicKeyError("octets follow the DSAPublicKey INTEGER")
    return DsaPublicKey(y=_positive(node, "DSAPublicKey"), parameters=parameters)


def _read_ec(algorithm: AlgorithmIdentifier, unused: int, data: bytes) -> EcPublicKey:
    params = algorithm.parameters
    if params is None:
        raise PublicKeyError(
            "id-ecPublicKey, id-ecDH and id-ecMQV parameters MUST be present "
            "(RFC 5480 2.1.1 and 2.1.2)"
        )
    if params.tag == _NULL:
        raise PublicKeyError("implicitCurve MUST NOT be used in PKIX (RFC 5480 2.1.1)")
    if params.tag == _SEQUENCE:
        raise PublicKeyError("specifiedCurve MUST NOT be used in PKIX (RFC 5480 2.1.1)")
    if params.tag != _OID or params.payload is None:
        raise PublicKeyError(f"ECParameters is a namedCurve OID, found tag {params.tag!r}")
    curve = decode_oid(params.payload)
    _whole_octets(unused, "an ECPoint")
    if not data:
        raise PublicKeyError("the ECPoint is empty")
    form = data[0]
    if form not in (2, 3, 4):
        raise PublicKeyError(
            f"ECPoint first octet is {form:#04x}; only 0x04, 0x02 and 0x03 are allowed "
            "(RFC 5480 2.2, which also bars the hybrid form)"
        )
    size = _CURVE_OCTETS.get(curve)
    if size is not None:
        expected = 1 + size if form in (2, 3) else 1 + 2 * size
        if len(data) != expected:
            raise PublicKeyError(
                f"ECPoint is {len(data)} octets, expected {expected} for {'.'.join(map(str, curve))}"
            )
    return EcPublicKey(curve=curve, point=data)
