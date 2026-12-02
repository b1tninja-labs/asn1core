"""asn1core - an ASN.1 BER/DER codec that never loses the bytes it parsed.

The core is small: parse, re-serialise canonically, and assert canonicality (`tag`, `length`,
`node`, `der`, `oid`, `time`, `errors`). On top of it sit the X.509 layer (`x509`, `cert`, `crl`,
`csr`, `name`, `stringprep`) and the modules imported
by name rather than re-exported wholesale: `extensions`, `keys`, `resources`, `pem` and the
`build` package, which writes DER. `__all__` lists what this top level exports.

    >>> from asn1core import decode, encode_der
    >>> node, end = decode(bytes.fromhex("3000"))
    >>> node.tag.number, node.constructed, end
    (16, True, 2)

Status is pre-alpha: the code is implemented and its suite is green, but nothing is published
and no version is assigned. The exit test is VECTORS.md and it is not yet met (ROADMAP.md row
`dk.vectors-coverage` records which case ids no test names); run `python -m pytest -q` for the
current state rather than trusting a figure here. See PLAN.md for what is inherited from snmpy's
ber package and, more importantly, what is not.
"""

from __future__ import annotations

from .cert import Certificate, Extension, parse_certificate, parse_extensions
from .crl import Crl, Revoked, parse_crl
from .csr import (
    CertificationRequest,
    RequestAttribute,
    challenge_password,
    parse_csr,
    requested_extensions,
    unstructured_address,
    unstructured_name,
)
from .der import (
    PRINTABLE_ALPHABET,
    check_bit_string,
    check_boolean,
    check_integer,
    check_printable_string,
    check_restricted_string,
    check_set_of,
    der_violations,
    validate_der,
)
from .errors import (
    ArmourError,
    Asn1Error,
    BuildError,
    CertificateError,
    DecodeError,
    DepthExceeded,
    DerViolation,
    NodeLimitExceeded,
    RestrictionViolation,
    StringPrepError,
    TruncatedError,
)
from .length import INDEFINITE, MAX_CONTENT_BYTES, decode_length, encode_length
from .name import (
    SHORT_NAMES,
    Attribute,
    Name,
    names_equal,
    normalize_value,
    parse_name,
    within,
)
from .node import (
    DEPTH_CEILING,
    MAX_DEPTH,
    MAX_NODES,
    BerRestrictions,
    Defect,
    Limits,
    Node,
    content_offset,
    decode,
    encode_der,
    iter_defects,
    offset_of,
)
from .oid import MAX_ARC_VALUE, MAX_OID_ARCS, check_oid, decode_oid, encode_oid, parse_oid_string
from .stringprep import (
    insignificant_space,
    map_characters,
    preparation_issues,
    prepare_value,
    prohibited_characters,
)
from .tag import MAX_TAG_NUMBER, Tag, TagClass, decode_tag, encode_tag
from .time import (
    NO_EXPIRATION,
    UTC_TIME_CEILING_YEAR,
    UTC_TIME_FLOOR_YEAR,
    check_der_generalized_time,
    check_generalized_time,
    check_utc_time,
    encode_generalized_time,
    encode_utc_time,
    time_tag_for,
)
from .x509 import (
    CertificateParts,
    SignedDocument,
    Validity,
    certificate_parts,
    issuer,
    signature_algorithm,
    signed_document_parts,
    spki_sha256,
    subject,
    subject_public_key_info,
    tbs_certificate,
    tbs_without_extension,
    validity,
    validity_encoding_issue,
)

__version__ = "0.0.1"

__all__ = [
    "DEPTH_CEILING",
    "INDEFINITE",
    "MAX_ARC_VALUE",
    "MAX_CONTENT_BYTES",
    "MAX_DEPTH",
    "MAX_NODES",
    "MAX_OID_ARCS",
    "MAX_TAG_NUMBER",
    "NO_EXPIRATION",
    "PRINTABLE_ALPHABET",
    "SHORT_NAMES",
    "UTC_TIME_CEILING_YEAR",
    "UTC_TIME_FLOOR_YEAR",
    "ArmourError",
    "Asn1Error",
    "Attribute",
    "BerRestrictions",
    "BuildError",
    "Certificate",
    "CertificateError",
    "CertificateParts",
    "CertificationRequest",
    "Crl",
    "DecodeError",
    "Defect",
    "DepthExceeded",
    "DerViolation",
    "Extension",
    "Limits",
    "Name",
    "Node",
    "NodeLimitExceeded",
    "RequestAttribute",
    "RestrictionViolation",
    "Revoked",
    "SignedDocument",
    "StringPrepError",
    "Tag",
    "TagClass",
    "TruncatedError",
    "Validity",
    "__version__",
    "certificate_parts",
    "challenge_password",
    "check_bit_string",
    "check_boolean",
    "check_der_generalized_time",
    "check_generalized_time",
    "check_integer",
    "check_oid",
    "check_printable_string",
    "check_restricted_string",
    "check_set_of",
    "check_utc_time",
    "content_offset",
    "decode",
    "decode_length",
    "decode_oid",
    "decode_tag",
    "der_violations",
    "encode_der",
    "encode_generalized_time",
    "encode_length",
    "encode_oid",
    "encode_tag",
    "encode_utc_time",
    "insignificant_space",
    "issuer",
    "iter_defects",
    "map_characters",
    "names_equal",
    "normalize_value",
    "offset_of",
    "parse_certificate",
    "parse_crl",
    "parse_csr",
    "parse_extensions",
    "parse_name",
    "parse_oid_string",
    "preparation_issues",
    "prepare_value",
    "prohibited_characters",
    "requested_extensions",
    "signature_algorithm",
    "signed_document_parts",
    "spki_sha256",
    "subject",
    "subject_public_key_info",
    "tbs_certificate",
    "tbs_without_extension",
    "time_tag_for",
    "unstructured_address",
    "unstructured_name",
    "validate_der",
    "validity",
    "validity_encoding_issue",
    "within",
]
