# Specification completeness -- and the roadmap it implies

Every obligation asn1core has taken on, or its dependants need it to take on, with an honest status against
the code at `HEAD`. The per-obligation evidence for the 23 shipped rows is in `PLAN.md` (`dk.*` ids); this file
is the forward view. Specification sources are in `docs/rfc-map.md`.

**The honesty rule:** a row may read `[ok]` only when a named test that exists would fail if the behaviour
regressed. Legend: `[ok]` implemented and pinned by a named test -- `[part]` partial, with what is missing
stated -- `[ ]` not implemented -- `[no]` deliberate non-goal.

Update the affected row in the same commit that changes the behaviour.

## 1. Shipped (evidence in PLAN.md)

| Obligation | Spec | Status | Where | Evidence |
|---|---|---|---|---|
| BER/DER codec, framing, raw-bytes retention | X.690 8, 10, 11; RFC 5280 4.1.1.3 | `[ok]` | `node.py`, `der.py`, `tag.py`, `length.py` | `tests/test_structure_corpus.py::test_canonical_document_round_trips_byte_for_byte`; remaining `dk.*` rows in `PLAN.md` |
| OID, time, name, stringprep | X.690 8.19; RFC 5280 4.1.2.4-5; RFC 4518 | `[ok]` | `oid.py`, `time.py`, `name.py`, `stringprep.py` | `tests/test_oid_corpus.py::test_oid_encodes_to_the_canonical_octets`, `tests/test_time_corpus.py::test_the_century_rule_is_exhaustive_not_sampled`, `tests/test_stringprep_corpus.py::test_the_rfc_worked_example` |
| Certificate, CRL, SPKI slice, PEM | RFC 5280 4; RFC 7468 | `[ok]` | `cert.py`, `crl.py`, `x509.py`, `pem.py` | `tests/test_x509_corpus.py::test_every_part_is_a_contiguous_slice_of_the_original_bytes`, `tests/test_pem_corpus.py::test_boundaries_are_case_sensitive_per_erratum_4508` |
| `dk.corpus` | negative canonicality vectors; `VECTORS.md` | `[part]` | `tests/` | framing mutations probed (240 agree with `cryptography`); the canonicality mutator must re-derive enclosing lengths after splicing (see `PLAN.md` dk.corpus). Split into `dk.corpus-negative-framing` (done by probe, no named test) and `dk.corpus-negative-canonical` (open) |
| Evidence weakness: `dk.crosscheck`, `dk.oid` | `tools/crosscheck_store.py` | `[part]` | `tools/` | a tool run, not a named test. Add a test shelling it on the two vendored fixtures only |

## 2. Reading certificates that were actually issued

| Obligation | Spec | Status | Where | Evidence / next step |
|---|---|---|---|---|
| `dk.printable-charset` | (strict); X.680 41.4 Table 10 | `[ok]` | `der.check_printable_string` | `tests/test_structure_corpus.py::test_printable_string_outside_table_10_is_refused_by_rule_on_the_der_path_only` |
| `dk.printable-lenient` | keep the octets, report the defect, DER spelling rules still enforced; X.680 41.4; RFC 5280 4.1.2.4, 4.1.2.6 | `[ok]` | `node.decode(lenient_values=True)`, `Node.defects`, `iter_defects`, and pass-through on `signed_document_parts`, `certificate_parts`, `parse_certificate`, `issuer`, `subject`, `tbs_certificate`, `subject_public_key_info`, `spki_sha256`; `Certificate.defects`, `CertificateParts.defects` | `tests/test_lenient_values.py::test_strict_refuses_and_lenient_reads_with_original_octets`, `::test_lenient_still_enforces_der_spelling_rules`. Written 2026-11-13 after certledger's suite went red (15 failures, `&` in a logged certificate) |
| `dk.der-violations` | strictness findings as data; X.690 8.3.2, 10.1, 11.6; X.680 41.4 | `[ok]` | `der.der_violations(buffer)` returns `Defect(rule, message, offset)` tuples (first spelling violation, then value defects from a BER re-read) | `tests/test_lenient_values.py::test_der_violations_reports_rule_and_offset_as_data`, `::test_der_violations_is_empty_for_canonical_der_and_lists_spelling_faults`. Proposed by the certledger agent so it can record "printable-charset at offset N" instead of a bare `der_strict` boolean. Limit: spelling violations stop a strict parse at the first, so only one is listed; listing every one needs a collect-all decoder (open) |
| `dk.lenient-other-values` | X.680 41 (NumericString, IA5String, VisibleString alphabets) | `[ ]` | `der.py` | only PrintableString has an alphabet check today; add the others as defects when they are checked at all |
| `dk.unsigned-cert` | RFC 9925 | `[ ]` | `x509.py` | placeholder signature algorithm must not crash `signed_document_parts`; pkix must refuse such a certificate as a path member. Size S |
| `dk.name-9549` | RFC 9549 | `[ ]` | `name.py within()` | confirm IDN/email constraint handling agrees with 9549; 9549 obsoletes 8399 |
| Stale statements | - | `[part]` | `PLAN.md`, `README.md` | README citation fixed 2026-11-13. Still: README says "pre-alpha" beside a green suite; three different test counts (generate the number); `dk.pem` evidence cell still says "no armour support"; PLAN "zero reverse dependencies" for the snmpy codec was corrected by PORTFOLIO section 10. These sit in `PLAN.md`, which another agent had uncommitted edits to |

## 3. Capabilities the dependants need (none has a row in PLAN.md)

| Obligation | Spec | Status | Where | Notes |
|---|---|---|---|---|
| `dk.spki-key` | AlgorithmIdentifier and SubjectPublicKeyInfo contents (RSA n,e; EC curve and point; Ed25519/X25519 key), parameters absent kept distinct from NULL, `PublicKeyError`; RFC 5280 4.1.2.7; RFC 3279 2.3.1; RFC 5480 2.1.1-2.2; RFC 8410 3-4 | `[ ]` | `asn1core/keys.py` | `x509.subject_public_key_info` returns an opaque slice. pkix M2 is the Tier 2 critical path. pkix `anchors.py` and ctspy `ecdsa.py` already duplicate `_read_tlv`. No curve arithmetic, no crypto |
| `dk.ext-structure` | typed decoders for extension values (basicConstraints, keyUsage, nameConstraints, certificatePolicies, SAN, AKI/SKI, AIA, CRLDP); RFC 5280 4.2.1 | `[ ]` | `asn1core/extensions.py` | `Extension.value` is raw. Decoders return typed values and refuse malformed DER; they never decide acceptability (pkix does). certledger detects `cA` by byte-matching `01 01 ff` and ctspy finds the SCT OID by substring; both should move here. Start with basicConstraints and keyUsage |
| `dk.named-bits` | named BIT STRING handling; X.690 11.2.1, 11.2.2; X.680 22.7; RFC 5280 4.2.1.3 | `[ ]` | `asn1core/extensions.py` | **Settled 2026-11-13 from itulib.** 11.2.1 (unused bits are zero) is schema-free and already enforced by `der.check_bit_string`. 11.2.2 (trailing zero bits removed) applies only where X.680 22.7 applies, that is, a type defined with a NamedBitList; the generic decoder cannot know, so it is enforced in the typed decoder (keyUsage, nsCertType, reasonFlags), not in `decode`. 11.2.2 NOTE 2: a value with no 1 bits is encoded as length 1 with initial octet 0 (`03 01 00`), so the review's proposed test "empty bit string refused" is **wrong as a DER rule**; the refusal for keyUsage comes from RFC 5280 4.2.1.3 (at least one bit MUST be 1), a different rule with a different name |
| `dk.build` | DER builder (integer, OID, octet/bit string, UTF8/Printable alphabet-checked, time, sequence, set-of sorted per 11.6, explicit/implicit tags); X.690 8.3, 8.19, 10.1, 11.6; RFC 5280 4.1.2.5 | `[ ]` | `asn1core/build.py` | `encode_der(node)` only re-serialises a decoded node. revokekit (OCSPRequest), signeddata (SignerInfo), enrollkit (CSR, PKIMessage) all construct DER. Expected bytes derived by hand from the encoding rule, not from the code |
| `dk.csr` | PKCS #10 parse; signature over stored `certificationRequestInfo`; RFC 2986 4.1-4.2 (updated by 5967) | `[ ]` | `asn1core/csr.py` | `[0]` attributes is mandatory-present even when empty (`a0 00`). PEM label `CERTIFICATE REQUEST` (check RFC 7468 before citing). Reuse `x509.signed_document_parts` |
| Spine additions | RFC 3279, 4055, 5480, 8410, 2986 | `[ ]` | `docs/rfc-map.md` | listed, not yet cited by code until the rows above land |

Ordering: SPKI first (pkix M2); builder first only if revokekit M1 or signeddata M1 is scheduled before it.

## 4. Consumers, and what each needs from asn1core

| Consumer | Needs | Status | Notes |
|---|---|---|---|
| `certledger` | `parse_certificate`/`certificate_parts` that survive real logged certificates; parsed basicConstraints and SAN | `[part]` | the `&` regression is answered by `lenient_values=True` (row `dk.printable-lenient`); certledger must call it and surface `defects` as its `der_strict` flag. Its tree has another agent's edits; not touched here. Then `dk.ext-structure` replaces its `01 01 ff` shortcut |
| `pkix` | SPKI key decoding, basicConstraints, keyUsage, nameConstraints, policies; owns RFC 3779 | `[ ]` | `dk.spki-key`, `dk.ext-structure`. pkix `anchors.py` duplicates `_read_tlv` and `_decode_oid` today. **Conflict to resolve**: an uncommitted `asn1core/resources.py` (RFC 3779) exists in this tree, while the organisation decision gives X.509 extensions including RFC 3779 to pkix. Decide whether it moves to pkix or stays here |
| `signeddata` | `dk.build` (SignerInfo, attributes), SET OF sorting | `[ ]` | CMS is signeddata's; asn1core stays container-level |
| `enrollkit` | `dk.csr`, `dk.build` (PKIMessage, CSR); EST cacerts needs signeddata | `[ ]` | Wave 5 |
| `shaken` | RFC 8226 TNAuthList extension decoder | `[ ]` | belongs to `dk.ext-structure` as a later decoder, or to shaken over `decode`; nothing beyond the generic node is needed to start |
| `ctspy`, `revokekit`, `pgpenv`, `trustatlas` | ctspy: SCT/precert-poison extension lookup by OID instead of substring; revokekit: `dk.build`; pgpenv: none (OpenPGP is not ASN.1); trustatlas: lenient mode for store certificates | `[ ]` | trustatlas's 7 failures are plausibly the same strict-charset cause; unconfirmed |

## 5. Non-goals

| Obligation | Status | Notes |
|---|---|---|
| Signature verification, key arithmetic, path validation | `[no]` | belongs to `sigwire[verify]` and `pkix` (`PLAN.md` non-goals) |
