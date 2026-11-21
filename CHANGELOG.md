# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog; this project does not yet claim semantic versioning, because a pre-alpha
package that has not passed its conformance corpus has no API to keep stable.

## Unreleased

Nothing published. This package exists on disk and nowhere else, and no version is assigned
(`__version__` reads `0.0.1` as a placeholder, not a release).

### Since 2026-11-11

Written 2026-11-21 from `git log` and by running the suite, not from memory. On that date
`python -m pytest -q` reports 2028 passed, with and without `python -O`, and
`python -m pytest -q --cov` reports 92.35% total coverage against a floor of 85. The entries under
Added, Pending and Verified further down were written between 2026-11-05 and 2026-11-11 and are kept as
written, so the counts in them (87 tests, 91%, thirteen of twenty obligations) are the counts of
those days. The hash after each theme is the commit that carries it, or the first of them.

**Behaviour changes a consumer can trip over**

- `parse_certificate` refuses a certificate that carries one extension twice, with
  `CertificateError` rule `duplicate-extension`, because RFC 5280 4.2 says a certificate MUST NOT.
  `parse_certificate(..., lenient_values=True)` keeps every copy, records the defect and lists the
  OIDs in `Certificate.duplicate_extensions`. `parse_crl` is unchanged: sections 5.2 and 5.3 carry no
  such sentence (17418ba).
- BER refuses a non-minimal tag number: `1F 02`, `1F 80 02` and `1F 80 80 02` raise `DecodeError`
  where they used to read as INTEGER, and the DER path now also catches a padding group before a
  number of 31 or more. X.690 8.1.2.2 and 8.1.2.4.2 c) forbid the spelling. **This reverses the
  `tag-nonminimal` expectation in `VECTORS.md`**, which cited the clause that forbids the encoding
  and still said BER must accept it; the framing mutations of `dk.corpus` found it (400c083, d3094c6).
- `decode(raw, der=True)` accepts a SET ordered by tag (X.690 10.3) as well as a SET OF ordered by
  encoding (11.6); both are universal 17 and a schema-less decoder cannot tell them apart. Two components
  with one tag can only be a SET OF, so there the encoding order alone decides (aae9e0e).
- `decode(raw, der=True)` accepts fractional seconds in a GeneralizedTime. The refusal of a fraction
  is RFC 5280's rule for certificate times, not a rule of DER itself (c477e68).
- Strict DER now checks the NumericString, IA5String and VisibleString alphabets of X.680 41, as it
  already did for PrintableString. Under `lenient_values=True` the same breach is recorded as a defect
  instead (de59abd).
- An encoded `critical FALSE` is refused under DER, because a DEFAULT is never written (5ce9e22).
- `PrivateKeyUsagePeriod.empty` is removed. A period with neither `notBefore` nor `notAfter` is refused
  (rule `pkup-empty`), because the normative module in RFC 5280 A.2 says one MUST be present
  (d1aeed5).
- `domainComponent` compares by a case-insensitive exact match, as RFC 5280 7.3 says, and not by
  the StringPrep profile (1ab3eb8).
- A parser limit now exists: `MAX_NODES` (500,000) and `MAX_DEPTH` (64, ceiling `DEPTH_CEILING` 256)
  raise `NodeLimitExceeded` and `DepthExceeded` on hostile input, and end-of-contents, DER DEFAULTs, SPKI
  and CIDR shape are checked (d6b18c9).

**Reading**

- Typed X.509 extension decoders and an SPKI key reader (`asn1core.extensions`, `asn1core.keys`),
  with DSA keys, DistributionPoint, constructed-string refusal and lenient RFC 3779 reads
  (deaa555, f9157c3). Later additions: policy qualifiers, `privateKeyUsagePeriod` and
  `subjectDirectoryAttributes` (2529313), the TN Authorization List of RFC 8226 (6531f86), `x400Address`
  and `ediPartyName` in full (34dd40b), and the two CT extensions, `parse_sct_list` and
  `parse_ct_poison` (5ee95c8).
- `key_material` returns a typed, screener-ready view of the key in an SPKI: EC points as fixed-width
  `x` and `y`, RSA modulus and exponent, raw octets otherwise. Whether a point lies on its curve is
  arithmetic and is left to `sigwire` (c089aa8). `id-ecDH` and `id-ecMQV` keys are read under the
  named-curve rules of RFC 5480 2.1.2 (582e413). `parse_ecdsa_signature` reads an ECDSA signature value
  strictly (2c63542).
- The certificate-request reader `parse_csr`, with `requested_extensions` and `challenge_password`
  (RFC 2985 5.4.1) (5ce9e22, fdb1635).
- `Certificate.x509_version` and `Certificate.defects`, and `decode(lenient_values=True)`, which keeps a
  PrintableString that breaks X.680 Table 10 and records the defect on the node, so one odd
  logged certificate no longer stops a reader. `der_violations()` returns `Defect` tuples (2014676).
- RFC 3779 IPAddrBlocks and ASIdentifiers are read as canonical integer ranges in
  `asn1core.resources` (2014676).
- `content_offset` and `offset_of` locate a node inside the octets it came from, which SNMPv3's
  authentication parameters need (835db0c). `tbs_without_extension` deletes one extension from a TBS for
  Certificate Transparency and refuses a duplicate rather than guess (b6c7bd2).
- `decode(restrictions=BerRestrictions(...))` refuses what RFC 3417 forbids in SNMP's BER, the
  indefinite length and the constructed forms of strings, INTEGER and OBJECT IDENTIFIER, with
  `RestrictionViolation`; a long-form length longer than needed stays legal (21d583c, 4699853).
- The length and OID minimality checks compare the octets on the wire in place and re-encode only to
  name the canonical bytes. Verdicts are unchanged (7b896a2).

**Building**

- `asn1core.build` (5ce9e22): DER builders for certificates, CRLs and CSRs that only construct DER-valid
  output. Later: an RFC 4514 name parser, SET by tag and parsed `Name` and `Extension` to builder
  (5ca7546); `subject_directory_attributes` (f95b634); X.400 and EDI name builders (34dd40b, 91d74a3) and
  typed builders for the X.400 extension-attribute values (eefaca7); `dsa_public_key` (20ead32);
  `tbs_certificate_from` (5923ecc, adaf632); the RFC 3779 `ip_addr_blocks` and `as_identifiers` builders in
  canonical form (ccc2fe1, ab301a6).

**Tools and corpus**

- `tools/collect_anchors.py` reads PEM bundles, NSS `certdata.txt` and a directory of DER files into an
  identity artifact, with each anchor's basicConstraints, keyUsage and EKU (c8e34ca, 6559719). A
  `--der-dir` input is now hashed as the files it holds (da14f49).
- Framing mutations of the certificate fixtures and negative canonicality vectors with re-derived
  lengths, checked against `cryptography`, are named tests (d3094c6, c6991bc); certificate framing edge
  cases are pinned (78a3f9a). `cryptography` is declared in the `dev` extra, and Python 3.12.0 is
  accepted (b4eb991).

**Not done**

- Nothing is published and no version is assigned.
- RFC 5280 path validation and extension semantics belong to `pkix`; schema or `.asn` compilation does
  not exist; the unrestricted character string type is still refused by name.
- Point-on-curve checks belong to `sigwire`, not here.
- Not run in this checkout: `python -m pip install -e ".[dev]"` and `python -m build && python
  tools/check_dist.py`.
- `dk.corpus` stays `[part]` in `PLAN.md`.

### Added

- The codec: `tag.py`, `length.py`, `node.py`, `der.py`, written from `VECTORS.md` rather than
  ported. 87 tests pass at 91% coverage under pytest, under pytest with assertions stripped,
  under ruff and under mypy strict. Thirteen of the twenty obligations in `PLAN.md` are closed
  with a named test; five remain unimplemented and two are partial, `dk.oid` among them, so
  **defect 7 in the inventory in PLAN.md is still unfixed in this package.**
- `tools/crosscheck_store.py` - the second opinion the corpus owed. Parses the local X.509
  trust store and requires byte-exact DER round-tripping: 75 certificates, 868,500 bytes, zero
  failures on 2026-11-05. Those documents exercise canonical framing only; they carry no tag
  numbers above 30 and no indefinite lengths, so they validate less than the headline suggests.

- Project scaffold: `hatchling` build, zero runtime dependencies, `ruff` and `mypy --strict`,
  CI on Linux and Windows across Python 3.12, 3.13 and 3.14, including a run with assertions
  stripped.
- `VECTORS.md` - the conformance corpus: tag boundaries at and above the single-octet limit,
  length forms including the reserved and non-minimal ones, eight truncation cases, the DER
  restrictions BER tolerates, and the round-trip properties that a defect like "discards the
  original bytes" survives untouched.
- `PLAN.md` - the decision record, including **seven defect classes measured by execution
  against the codec this design descends from** (probe: `sdk-forge/probe_ber.py`), among them
  `OverflowError` at every exact power of 256 on encode, tag numbers above 30 decoding to
  wrong values, and an indefinite-length terminator matching `00 00` inside the content.
- `NOTICE` records the MIT-derived architecture and carries the licence text through, as MIT
  requires for substantial portions.

### Pending

The corpus tests are the gate on any release. Until every named case passes, no version
number is assigned and no claim in the README should be read as an endorsement.

### Verified

- 2026-11-11 - the anchor-identity freeze holds.
  `python tests/check_certdata_identity.py` exits 0, printing
  `IDENTITY OK: 2 anchors`: GlobalSign Root CA at 889 octets (certificate SHA-256
  `ebd41040...`, SPKI SHA-256 `2bcee858...`) and Entrust.net Premium 2048 Secure Server CA
  at 1070 octets (`6dc47172...`, SPKI `1ea3c5e4...`). Every field is re-derived from the
  fixture's own bytes by `cryptography`, not by this package, so agreement is a second
  implementation rather than a tautology. Recorded as verification only: neither that check nor
  `tests/fixtures/certdata-fragment.expected.json` was edited or regenerated, so the freeze still
  attests to the table `sdk-forge/make_certdata_fragment.py` froze. Two facts belong with it.

  **The two SPKI digests differ.** That is the property `trustatlas` waits on: a root and its
  cross-signed twin share a key while being two certificates, so had these two rows carried one
  key digest the fixture could not tell them apart and the join would be untestable.

  **The freeze covers anchors, not the size of the fixture.** The same JSON pins the bytes twice,
  over two regions, and both measure true. `fragment` is 23,643 octets / `dbed6553...` -
  everything after the `# --- vendored objects below` marker, the objects and nothing else,
  because a file cannot carry the digest of itself. `fragment_whole_file` is 24,474 octets /
  `35a34594...`, that body plus its eight-line header. The two differ by exactly the 831-octet
  header, so neither pin is stale and neither substitutes for the other: a test that reads
  `fragment.octets` as the length of the file fails with 24,474 against 23,643, which looks like
  corruption and is only the wrong region. `tests/check_certdata_fragment.py` hashes the body and
  prints the whole-file length in its summary line - two numbers in one run, both correct.
