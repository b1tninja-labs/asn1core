# asn1core

ASN.1 BER and DER codec in pure Python, with one property that the available options do not
have: **every decoded node keeps the exact octets it was parsed from**, so a signature can be
verified over the bytes it was actually made over.

Status: **pre-alpha: implemented and tested, not published.** The suite is green (2088 tests on 2026-12-02,
with and without `python -O`; the number moves, so count it with `python -m pytest -q --co | tail -1`),
and the conformance corpus in `VECTORS.md` is the exit test, not every row of which passes yet. Nothing
here is published and no version is assigned, so make no release claim for it. `CHANGELOG.md`
records what changed and what a consumer can trip over.

The package is these modules: the codec (`tag`, `length`, `node`, `der`, `oid`, `time`, `errors`);
the X.509 layer (`x509`, `cert`, `crl`, `csr`, `name`, `stringprep`); `extensions` (typed extension
decoders), `keys` (SubjectPublicKeyInfo and the key inside it), `resources` (RFC 3779), `pem`
(RFC 7468 armour, which only unwraps the container); and the `build` package for DER output.
Measured on 2026-12-02 as `len(<module>.__all__)`, the
top level exports 97 names (`asn1core.__all__`, including `parse_csr`) and `asn1core.build` exports 158;
`keys` (31 names), `extensions` (68), `resources` (12) and `pem` (6) are imported by module. The
surface keeps growing.

## Why this exists

RFC 5280 §4.1.1.3 requires a CA signature to be verified over the DER encoding of the
`TBSCertificate`. A codec that parses, discards the original bytes and re-encodes can only
match that signature by luck - and a codec that *does* match it by luck will disagree with
the first peer whose encoder differs, which is the failure mode this package exists to make
impossible. `PLAN.md` carries the reasoning; `VECTORS.md` is the conformance corpus and the
exit test.

Nine projects in this portfolio are queued behind this one, which is the reason it is
Wave 1.

## Two paths, and the difference is the deliverable

- **BER** tolerates: non-minimal lengths, indefinite lengths, non-minimal integers,
  `01 01 02` as true.
- **DER** refuses all of that, **by name**. A refusal that silently re-encodes into
  canonical form is worse than an exception, because it lets one certificate occupy two
  rows in a database and turns a published count into a wrong number.

<!-- test: runs against tests/fixtures/root-rsa.der, bound to raw and cert_der -->
```python
from asn1core import decode, encode_der, validate_der

node, end = decode(raw)                    # BER: tolerant, keeps node.raw
node, end = decode(raw, der=True)          # DER: raises DerViolation on non-canonical
validate_der(raw)                          # assert a document is already canonical
assert encode_der(node) == node.raw        # canonical input round-trips byte-for-byte
```

The layer above the codec returns the same kind of answer - slices, not reconstructions:

<!-- test: runs against tests/fixtures/root-rsa.der, bound to raw and cert_der -->
```python
from asn1core import certificate_parts, spki_sha256

parts = certificate_parts(cert_der)        # raises CertificateError if it isn't one
parts.tbs_certificate                      # stored TLV: what the CA signature covers
parts.signature_algorithm                  # stored TLV
parts.signature_value                      # key octets, unused-bits octet removed
parts.subject_public_key_info              # stored TLV: what a pin is computed from
spki_sha256(cert_der)                      # hex digest of exactly those bytes
```

`tbsCertificate` opens with `version [0] EXPLICIT INTEGER DEFAULT v1`, so a v1 certificate omits
it and every field shifts. The walk skips that slot by tag, never by index: `root-rsa.der` in
`tests/fixtures/` is a real shipped root certificate that depends on this.

Dates are read the way RFC 5280 says, and names are compared the way it says:

```python
from asn1core import issuer, subject, validity, validity_encoding_issue, within

subject(cert_der).common_name        # str; RFC 4514 form via str(subject(cert_der))
subject(cert_der) == issuer(cert_der)  # §7.1 match: prepared values, RDN order significant
within(child_name, anchor_name)      # §7.1 subtree test, root-side prefix
validity(cert_der).not_before        # aware datetime: "960129000000Z" is 1996, §4.1.2.5.1
validity_encoding_issue(cert_der)    # §4.1.2.5 says a CA should have used UTCTime here
```

`validity_encoding_issue` answers rather than raises because one of the roots in a live trust
store - Certum Trusted Network CA 2 - spells its 2011 `notBefore` as GeneralizedTime. A decoder
that refused it would be wrong about the certificate and useless for the trust store.

One level up, the contents of a document, with the bytes still attached:

```python
from asn1core import parse_certificate, parse_crl

cert = parse_certificate(cert_der)
cert.serial                            # int; a non-positive one is parsed, not rejected
cert.version                           # 2 means v3; absent means v1, which is 0
cert.issuer == cert.subject            # Name equality, §7.1
cert.validity.not_after                # aware datetime
cert.extension("2.5.29.19").value      # the extension's OCTET STRING content, unparsed
cert.unrecognised_critical             # §4.2 says these cannot be ignored; deciding is pkix's job
cert.tbs_certificate                   # still the stored TLV, still what the signature covers

crl = parse_crl(crl_der)
crl.next_update                        # None when absent, which means something
crl.revoked[0].reason                  # 1 == keyCompromise; None means unspecified(0)
crl.revoked[0].compromised             # §6.1.4 applies to keyCompromise and cACompromise only
```

Fields are located by tag, never by index: `TBSCertificate` puts optional `issuerUniqueID [1]` and
`subjectUniqueID [2]` ahead of the extensions, and a CRL's `nextUpdate` and `revokedCertificates`
are both optional. A CRL's version also reads 1 where you might expect 2, because `Version` counts
from `v1(0)`.

Name comparison uses the RFC 4518 LDAP StringPrep profile that RFC 5280 §7.1 requires, and the
profile has two entry points because one question is not the same as the other:

```python
from asn1core import normalize_value, prepare_value, preparation_issues

normalize_value("Foo\u00a0Bar ")   # " foo  bar " - total: comparison never fails
prepare_value("Bad\ufffdValue")    # raises StringPrepError: 2.4 refuses the value
preparation_issues("Bad\ufffdValue")  # the same refusal, as text instead of an exception
```

`normalize_value` does not run the prohibited-character gate on purpose. Under the profile a value
that fails preparation matches nothing, which would let one odd code point stop a shipped
certificate matching its own trust anchor. Measured over the local store: 577 attribute values, 0
that either reading of §2.4 would refuse.

Unknown tags survive decode-encode verbatim. Certificate extensions are the whole reason
this library is needed, and a codec that drops what it does not recognise defeats the point.

## Reading more

What is exported, with the behaviour a caller should know. Each example is run before it is written
here; `CHANGELOG.md` lists the refusals that are easy to trip over.

```python
from asn1core import (BerRestrictions, DecodeError, RestrictionViolation, content_offset, decode,
                      offset_of, parse_certificate)
from asn1core.keys import key_material

cert = parse_certificate(cert_der)                    # CertificateError on a duplicated extension
cert.duplicate_extensions                             # () here; the OIDs, under lenient_values=True
key_material(cert.subject_public_key_info)            # RsaKeyMaterial(modulus=..., exponent=...)

decode(bytes.fromhex("1f0205"))                       # DecodeError: tag 2 spelled with continuation octets
decode(bytes.fromhex("30800201010000"))               # BER reads the indefinite length
decode(bytes.fromhex("30800201010000"),
       restrictions=BerRestrictions(definite_only=True))  # RestrictionViolation, rule "indefinite-length"

root, _ = decode(bytes.fromhex("3006020101020102"))
offset_of(root, (1,)), content_offset(root.children[1])   # (5, 2): where the node sits in the input
```

`key_material` gives an EC point as fixed-width `x` and `y`, an RSA key as modulus and exponent, and the
raw octets for anything else; it does not check that a point lies on its curve. `parse_csr` reads a
PKCS#10 request, with `requested_extensions` and `challenge_password`. `asn1core.extensions` decodes
the RFC 5280 extensions to typed values (`decode_extension`), plus the TN Authorization List of
RFC 8226 and the two Certificate Transparency extensions of RFC 6962 (`parse_sct_list`,
`parse_ct_poison`); `tbs_without_extension` removes one extension from a TBS, as CT needs.
`asn1core.resources` reads RFC 3779 IPAddrBlocks and ASIdentifiers as canonical integer ranges.
`decode(..., lenient_values=True)` and `parse_certificate(..., lenient_values=True)` keep a value that
breaks a string alphabet, record it as a `Defect` on the node, and still enforce DER spelling.

## Building DER

`asn1core.build` is the encoder half, and it **only constructs DER-valid output**: minimal lengths, SET OF
sorted (X.690 §11.6), a DEFAULT never written (§11.5), INTEGER minimal two's complement, BIT STRING unused
bits zero. Something with no canonical DER is a `BuildError` naming the rule, never a quiet fix.

```python
from asn1core import build

ext = build.basic_constraints(True, 0)          # critical=True by default for a CA; FALSE is never written
tbs = build.tbs_certificate(serial=1, signature_algorithm=alg, issuer=ca, subject=ca,
                            not_before=nb, not_after=na, subject_public_key_info=spki,
                            extensions=[ext, build.key_usage("keyCertSign")])
der = build.certificate(tbs, alg, my_signer(tbs))   # the caller signs; nothing here holds a key
```

`tbs_certificate`, `tbs_cert_list` and `certification_request_info` return the exact octets to sign, and
`certificate`, `certificate_list` and `certification_request` join the signature on. `profile="rfc5280"`
(the default) enforces the profile's MUSTs decidable from the arguments; `profile="der"` leaves only the
encoding rules, for building the document a validator should refuse. Name forms follow RFC 9549 and
RFC 9598 (IDNs as A-labels, `SmtpUTF8Mailbox`), and RFC 9925 unsigned certificates and RFC 9608
`noRevAvail` are supported. Also built: RFC 3779 resource extensions, `subject_directory_attributes`,
`dsa_public_key`, X.400 and EDI names, and `tbs_certificate_from` (rebuilds a parsed certificate's TBS,
with keyword overrides). `ROADMAP.md` rows `dk.build`, `dk.csr`, `dk.critical-default`,
`dk.unsigned-cert` and `dk.name-9549` carry the evidence.

## Where the code came from

The module decomposition descends from the `ber` package of
[`snmpy`](https://github.com/b1tninja/snmpy) (MIT, © 2026 snmpy Contributors) - architecture
only. All seven defects measured in that codec are rewritten out of this one, each with a named
test that failed before the behaviour existed. The OID one is the instructive case: its
validation is a bare `assert`, so under `python -O` the invalid string `3.0` is accepted and
silently becomes `2.40`. Here it is a real check, and `2.5.29.19` - most of X.509 - encodes as
`55 1D 13` the way X.690 says rather than the way an earlier draft of this corpus claimed.

## Not yet implemented

Time, distinguished names, string preparation, certificate and CRL structure, and the three
end-to-end X.509 fixtures in `VECTORS.md` are done. What is not:

- **The unrestricted character string type is declined.** Every *restricted* type is numbered and
  decoded by its own codec - the eleven tags come from X.680 §41 Table 8, and the ASCII-restricted
  ones are read as Latin-1. The type §44 defines as unrestricted carries its own abstract- and
  transfer-syntax identification, so no codec follows from the tag and an attribute value using it
  is refused by name rather than guessed at.
- **RFC 5280 §6 path validation, and deciding what an unrecognised critical extension means.**
  `Certificate.unrecognised_critical` lists them; interpreting them is `pkix`'s job. (Since 2026-11-14
  the NumericString, IA5String and VisibleString alphabets are enforced under strict DER, like
  PrintableString's; an earlier version of this list said NumericString was not.)
- Point-on-curve checks for EC keys, which belong to `sigwire`.
- The value types beyond what the corpus needs, and any form of general-purpose schema or `.asn`
  compilation.

`PLAN.md` records which of these gate Wave 1.
