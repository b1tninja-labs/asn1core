# Where every claim in this repository comes from

Statuses re-read on 2026-11-13 (round 12 re-read RFC 9549, 9598, 9608, 9925, 2985, 2986, 5280 and the
errata of each from the mirror at `D:\code\rfclibrary\data` because the rfclib MCP server answered "not
connected"). ITU-T text through `itulib` (X.680 and X.690, 02/2021; X.690 11.5 and 11.6 re-read for
`asn1core.build`). The rows for RFC 3279, 4055, 5480, 8410, 2986, 7748, 8032, 6962, 9162, 3417, 3414, 3416, 4511, 4514 and 8422 were checked on 2026-11-14 through the `primarysource` tools (`rfc_info` for status, successor and
verified-erratum counts; `rfc_grep` and `rfc_read` for the cited sections). Obligation ids (`dk.*`) live in `PLAN.md`; the forward plan is `ROADMAP.md`.

| Document | Status | Published | Used for | Notes |
|---|---|---|---|---|
| ITU-T X.690 (02/2021) | in force | 2021-02 | BER/DER framing, INTEGER, BIT STRING, OID, SET OF | via itulib. 11.2.1 and 11.2.2 settled in `ROADMAP.md` row `dk.named-bits` |
| ITU-T X.680 (02/2021) | in force | 2021-02 | restricted string alphabets, 41.4 Table 10 (74 characters) | via itulib; 22.7 named bit lists |
| RFC 5280 | Proposed Standard | 2008-05 | certificate and CRL profile | 6 verified errata; **updated by 10007, 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925**. 8399 is obsoleted by 9549 and 8398 by 9598 (re-read 2026-11-13 from the mirror's relations). `asn1core.build` implements 4.1, 4.2 (criticality table in `build/extensions.py`), 5.1 and A.1 and applies held errata 3200 (serial is positive, so zero is refused) and 5997 (no leading period in a dNSName constraint); 5876 (held) is why `iPAddress` is the only form built for an IP |
| RFC 7468 | Proposed Standard | 2015-04 | PEM armour | 1 verified erratum (4508), implemented |
| RFC 4518 | Proposed Standard | 2006-06 | string preparation for name comparison | 5 verified errata |
| RFC 3279 | Proposed Standard | 2002-05 | RSA/DSA/ECDSA algorithm identifiers, SPKI | updated by 4055, 4491, 5480, 5758, 8692; 5 verified errata (307, 2048, 4036, 4102, 7296, per `keys.py`). Cited: 2.2.3 `Ecdsa-Sig-Value`, 2.3.1 rsaEncryption NULL, 2.3.2 `Dss-Parms` (`keys.py`, `build/certificate.py`; `tests/test_keys.py`) |
| RFC 4055 | Proposed Standard | 2005-06 | RSASSA-PSS, RSAES-OAEP identifiers | updated by 5756; 2 verified errata. Cited: 1.2 (RSA key parameters), 3.1 `id-RSASSA-PSS`, 4.1 `id-RSAES-OAEP` (`keys.py`, `build/algorithms.py`, `build/certificate.py`; `tests/test_build_gaps.py`) |
| RFC 5480 | Proposed Standard | 2009-03 | EC SPKI | updated by 8813; 2 verified errata (6670, 8026, on section 3 and the section 4 table). Cited: 2.1.1 `id-ecPublicKey` parameters, 2.2 point encoding (`keys.py`, `build/certificate.py`; `tests/test_keys.py`) |
| RFC 8410 | Proposed Standard | 2018-08 | Ed25519/Ed448/X25519/X448 in SPKI | updated by 9295; 4 verified errata (6263, 6738, 7384, 8297; sections 7 and 9 and the examples). Cited: 3 (parameters absent), 4 (key octets, no unused bits) (`keys.py`, `build/certificate.py`; `tests/test_keys.py`, `tests/build_support.py`) |
| RFC 2986 | Informational | 2000-11 | PKCS #10 CSR: `csr.py`, `build/csr.py` (section 4.1 version not a DEFAULT, `attributes [0]` not OPTIONAL; 4.2 signature over the DER of the info) | updated by 5967 (the media type; adds nothing to the syntax); 2 verified errata (8328, 8336), both editorial name fixes (`subjectPKInfo`, `certificationRequestInfo`) |
| RFC 2985 | Informational | 2000-11 | `extensionRequest` attribute (`pkcs-9 14`, `ExtensionRequest ::= Extensions`), section 5.4.2 | 1 verified erratum (356, on the table of contents), 1 held (3769, section 5.2.1, not used); not updated or obsoleted |
| RFC 9925 | Proposed Standard | 2026-02 | unsigned certificates: `id-alg-unsigned` {1 3 6 1 5 5 7 6 36}, `id-rdna-unsigned`, section 3 construction rules (`build/certificate.py`) | updates 5280; no errata on file. Section 4 (receivers MUST reject) is `pkix`'s |
| RFC 9549 | Proposed Standard | 2024-03 | IDN and email name updates to 5280: IDNs are A-labels (2.3, 2.4), no mailbox name constraint (2.2), rfc822Name or SmtpUTF8Mailbox by local-part (2.5); `build/general_names.py`, `build/names.py` | obsoletes 8399; 0 verified errata (1 reported: 9230, a wrong code point in the introduction's example, not used). asn1core has no IDN or email *matching* code (`name.within()` is a DN subtree test), so nothing here needed re-checking against it |
| RFC 9598 | Proposed Standard | 2024-05 | `SmtpUTF8Mailbox` otherName, `id-on-SmtpUTF8Mailbox` {1 3 6 1 5 5 7 8 9}; Appendix B is a byte-for-byte test vector | obsoletes 8398; no errata on file |
| RFC 9608 | Proposed Standard | 2024-06 | `noRevAvail` extension (`id-ce` 56, NULL, non-critical) and its exclusions (section 3) | updates 5280; 1 held erratum (8012, on the abstract) |
| RFC 5321 / 5322 / 6531 | Draft Standard / Internet Standard / Proposed Standard | - | `Local-part` grammar for rfc822Name and SmtpUTF8Mailbox (5321 4.1.2, 5322 3.2.3 `atext`, 6531 3.3) | 5321 erratum 5414 (held) is applied: an empty quoted local-part is refused; 6531 errata 4996 (held, what "ASCII graphics" excludes from the UTF-8 extension of `atext`) and 7580 (verified, wording) change no rule used |
| RFC 5758 / 8410 / 4055 | Proposed Standard | - | `AlgorithmIdentifier` parameter rules cited by `build/certificate.py`: 5758 3.2 (ECDSA: omit), 8410 3 (EdDSA: absent), 4055 1.2 (rsaEncryption key: NULL) | errata read: none verified on those sections (4055 has 2 verified, on sections 3, 3.1 and 4.1: RSASSA-PSS and OAEP parameters, not built) |
| RFC 7748 | Informational (IRTF) | 2016-01 | length source for X25519 and X448 public keys: section 5, "32 or 56 bytes" (`keys.py` key-length table; RFC 8410 does not restate the lengths) | current; 4 verified errata, none read against section 5. Cited by `keys.py` only |
| RFC 8032 | Informational (IRTF) | 2017-01 | length source for Ed25519 (32 octets, 5.1.5) and Ed448 (57 octets, 5.2.5; section 7 gives 57-octet keys, 114-octet signatures) | current; 6 verified errata, none read against those sections. `keys.py` comments name 5.1.5 and 5.2.5 and its docstring names 5.1.2 and 5.2.2 (the point encoding, also 32 and 57 octets); both exist |
| RFC 6962 | Experimental | 2013-06 | Certificate Transparency v1, the version `asn1core.extensions` and `asn1core.x509` implement: 3.1 poison extension (`extnValue` holds NULL `05 00`), 3.2 paragraph 9 (log signs the TBSCertificate without the signature and the poison/SCT), 3.3 paragraph 4 (SCT list wrapped in an OCTET STRING inside `extnValue`) | **OBSOLETE**, obsoleted by 9162; 1 verified erratum (3686, section 4.2 `add-pre-chain`, not used). Cited by `extensions.py`, `x509.py`, `tests/test_ct.py` |
| RFC 9162 | Experimental | 2021-12 | CT v2.0, obsoletes 6962: 7.1 (`TransparencyInformationSyntax ::= OCTET STRING`, an extra OCTET STRING wrapper) | current; 0 verified errata (1 on file). Cited by `extensions.py` beside 6962; the decoder does not implement the v2 structures |
| RFC 3417 | Internet Standard (STD 62) | 2002-12 | SNMP over BER: section 8 prohibits the indefinite length form and the constructed form of simple types (`node.py` restricted-BER mode, `errors.py`) | current; updated by 4789, 5590; no errata on file. Section 8.1 holds the long-form-length example. `tests/test_restricted_ber.py` |
| RFC 3414 | Internet Standard (STD 62) | 2002-12 | USM: 2.4 `msgAuthenticationParameters OCTET STRING`; 6.3.1 sets it to 12 zero octets before the HMAC and replaces it with the MAC (why `node.py` can splice one field in place) | current; updated by 5590; 2 verified errata, not read against 2.4 or 6.3.1 |
| RFC 3416 | Internet Standard (STD 62) | 2002-12 | SNMPv2 PDUs: section 3 `Counter32`, `TimeTicks` ([APPLICATION 1] and [APPLICATION 3], 0..4294967295) and `Counter64` ([APPLICATION 6]) (`tests/test_restricted_ber.py`) | current; 1 verified erratum, not read against section 3 |
| RFC 4511 | Proposed Standard | 2006-06 | LDAP BER: 5.1 only the definite length form, OCTET STRING primitive only (`node.py`, `errors.py`) | current; 7 verified errata, none on 5.1. **The code comments say LDAP bars "the constructed form of simple types"; 5.1 says it only for OCTET STRING** |
| RFC 4514 | Proposed Standard | 2006-06 | string form of a DN: section 3 (escaping, `+` between attributes of one RDN, RDNs most specific first, descriptor table) (`name.py`, `build/names.py`, `tests/test_name_corpus.py`) | current; obsoletes 2253; 1 verified erratum, not read against section 3 |
| RFC 8422 | Proposed Standard | 2018-08 | section 5.4: the TLS `Ecdsa-Sig-Value` is the same ASN.1 type as RFC 3279 2.2.3 (`keys.py`) | **OBSOLETE**, obsoleted by 9846 (and updated by 8996, 10015); 2 verified errata. The section 5.4 `Ecdsa-Sig-Value` definition was confirmed present; its successor's section number was not looked up |
| RFC 3779 | Proposed Standard | 2004-06 | IP address and AS identifier extensions | 4 verified errata. Owner of the extension decoder is `pkix` (organisation decision, PORTFOLIO 9 item 15) |
| RFC 8226 | Proposed Standard | 2018-02 | STIR certificates (TNAuthList) | updated by 9118; 1 verified erratum. Consumer: `shaken` |

## Citation corrections made

- **RFC 5280 section 4.1.3.2 does not exist.** The clause that says the signature is computed over the DER
  encoding of tbsCertificate is section 4.1.1.3 (signatureValue); there is no section 4.1.3. Fixed in
  `README.md`, `VECTORS.md`, two module docstrings and two test docstrings on 2026-11-13. `PLAN.md` carries
  historical mentions in its change notes.
- **PrintableString.** RFC 5280 section 4.1.2.6 paragraph 8 states that `@` "is not part of the
  PrintableString character set" and says nothing that relaxes a reader; the alphabet is X.680 41.4 Table 10.
  The permissiveness question is settled in `ROADMAP.md` row `dk.printable-lenient`.

Citation rules: cite the document; cite a section only after reading it in full; re-check errata at each
milestone freeze; name the body for anything outside the RFC series.
