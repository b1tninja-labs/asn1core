"""What Certificate Transparency needs from the certificate layer (rows ``dk.tbs-without-extension``, ``dk.ext-ct``).

RFC 6962 section 3.2 paragraph 9: the logged ``tbs_certificate`` is the precertificate's TBSCertificate
without the poison extension, and the same TBSCertificate can be rebuilt from the final certificate by
deleting the SCT list extension. Section 3.1 makes the poison an extnValue of ASN.1 NULL; section 3.3
paragraph 4 wraps the SignedCertificateTimestampList in an OCTET STRING inside extnValue.

The expected TBS is built a second time without the extension, so the comparison is against an
independent construction, never against this code's own output.
"""

from __future__ import annotations

import pytest
from build_support import NOW, YEAR, Signer, ec_signer

from asn1core import CertificateError, decode
from asn1core.build import (
    ExtensionSpec,
    Profile,
    basic_constraints,
    certificate,
    extension,
    key_usage,
    name,
    null,
    octet_string,
    tbs_certificate,
)
from asn1core.x509 import tbs_without_extension

SCT_OID = "1.3.6.1.4.1.11129.2.4.2"
POISON_OID = "1.3.6.1.4.1.11129.2.4.3"
SCT_LIST = bytes.fromhex("00040002abcd")  # opaque to this layer; the TLS structure is ctspy's
SIGNER = ec_signer()


def _tbs(
    *extensions: ExtensionSpec, profile: Profile = "rfc5280", signer: Signer = SIGNER
) -> bytes:
    return tbs_certificate(
        serial=0x1234,
        signature_algorithm=signer.algorithm,
        issuer=name(("CN", "Example CA")),
        not_before=NOW,
        not_after=NOW + YEAR,
        subject=name(("CN", "www.example.com")),
        subject_public_key_info=signer.spki,
        extensions=list(extensions),
        profile=profile,
    )


def _signed(tbs: bytes) -> bytes:
    return certificate(tbs, SIGNER.algorithm, SIGNER.sign(tbs))


USAGE = key_usage("digitalSignature", critical=True)
CONSTRAINTS = basic_constraints(ca=False, critical=True)
SCT = extension(SCT_OID, octet_string(SCT_LIST), critical=False)
POISON = extension(POISON_OID, null(), critical=True)


def test_tbs_without_extension_keeps_every_other_octet() -> None:
    final = _signed(_tbs(CONSTRAINTS, SCT, USAGE))
    assert tbs_without_extension(final, SCT_OID) == _tbs(CONSTRAINTS, USAGE)


def test_precertificate_tbs_drops_the_poison() -> None:
    precert = _signed(_tbs(POISON, CONSTRAINTS, USAGE))
    stripped = tbs_without_extension(precert, POISON_OID)
    assert stripped == _tbs(CONSTRAINTS, USAGE)
    assert decode(stripped, der=True)[1] == len(stripped)


def test_an_absent_extension_leaves_the_tbs_unchanged() -> None:
    tbs = _tbs(CONSTRAINTS, USAGE)
    assert tbs_without_extension(_signed(tbs), SCT_OID) == tbs


def test_removing_the_only_extension_is_refused() -> None:
    with pytest.raises(CertificateError) as caught:
        tbs_without_extension(_signed(_tbs(POISON)), POISON_OID)
    assert caught.value.rule == "only-extension"


def test_a_duplicated_extension_is_refused_not_guessed() -> None:
    duplicate = _signed(_tbs(SCT, SCT, USAGE, profile="der"))
    with pytest.raises(CertificateError) as caught:
        tbs_without_extension(duplicate, SCT_OID)
    assert caught.value.rule == "duplicate-extension"
