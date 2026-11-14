# Where every claim in this repository comes from

Statuses re-read on 2026-11-13 (round 12 re-read RFC 9549, 9598, 9608, 9925, 2985, 2986, 5280 and the
errata of each from the mirror at `D:\code\rfclibrary\data` because the rfclib MCP server answered "not
connected"). ITU-T text through `itulib` (X.680 and X.690, 02/2021; X.690 11.5 and 11.6 re-read for
`asn1core.build`). Obligation ids (`dk.*`) live in `PLAN.md`; the forward plan is `ROADMAP.md`.

| Document | Status | Published | Used for | Notes |
|---|---|---|---|---|
| ITU-T X.690 (02/2021) | in force | 2021-02 | BER/DER framing, INTEGER, BIT STRING, OID, SET OF | via itulib. 11.2.1 and 11.2.2 settled in `ROADMAP.md` row `dk.named-bits` |
| ITU-T X.680 (02/2021) | in force | 2021-02 | restricted string alphabets, 41.4 Table 10 (74 characters) | via itulib; 22.7 named bit lists |
| RFC 5280 | Proposed Standard | 2008-05 | certificate and CRL profile | 6 verified errata; **updated by 10007, 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925**. 8399 is obsoleted by 9549 and 8398 by 9598 (re-read 2026-11-13 from the mirror's relations). `asn1core.build` implements 4.1, 4.2 (criticality table in `build/extensions.py`), 5.1 and A.1 and applies held errata 3200 (serial is positive, so zero is refused) and 5997 (no leading period in a dNSName constraint); 5876 (held) is why `iPAddress` is the only form built for an IP |
| RFC 7468 | Proposed Standard | 2015-04 | PEM armour | 1 verified erratum (4508), implemented |
| RFC 4518 | Proposed Standard | 2006-06 | string preparation for name comparison | 5 verified errata |
| RFC 3279 | Proposed Standard | 2002-05 | RSA/DSA/ECDSA algorithm identifiers, SPKI | updated by 4055, 4491, 5480, 5758, 8692; 5 verified errata. Not yet cited by code |
| RFC 4055 | Proposed Standard | 2005-06 | RSASSA-PSS, RSAES-OAEP identifiers | updated by 5756; 2 verified errata. Not yet cited by code |
| RFC 5480 | Proposed Standard | 2009-03 | EC SPKI | updated by 8813; 2 verified errata. Not yet cited by code |
| RFC 8410 | Proposed Standard | 2018-08 | Ed25519/Ed448/X25519/X448 in SPKI | updated by 9295; 4 verified errata. Not yet cited by code |
| RFC 2986 | Informational | 2000-11 | PKCS #10 CSR: `csr.py`, `build/csr.py` (section 4.1 version not a DEFAULT, `attributes [0]` not OPTIONAL; 4.2 signature over the DER of the info) | updated by 5967 (the media type; adds nothing to the syntax); 2 verified errata (8328, 8336), both editorial name fixes (`subjectPKInfo`, `certificationRequestInfo`) |
| RFC 2985 | Informational | 2000-11 | `extensionRequest` attribute (`pkcs-9 14`, `ExtensionRequest ::= Extensions`), section 5.4.2 | 1 verified erratum (356, on the table of contents), 1 held (3769, section 5.2.1, not used); not updated or obsoleted |
| RFC 9925 | Proposed Standard | 2026-02 | unsigned certificates: `id-alg-unsigned` {1 3 6 1 5 5 7 6 36}, `id-rdna-unsigned`, section 3 construction rules (`build/certificate.py`) | updates 5280; no errata on file. Section 4 (receivers MUST reject) is `pkix`'s |
| RFC 9549 | Proposed Standard | 2024-03 | IDN and email name updates to 5280: IDNs are A-labels (2.3, 2.4), no mailbox name constraint (2.2), rfc822Name or SmtpUTF8Mailbox by local-part (2.5); `build/general_names.py`, `build/names.py` | obsoletes 8399; 0 verified errata (1 reported: 9230, a wrong code point in the introduction's example, not used). asn1core has no IDN or email *matching* code (`name.within()` is a DN subtree test), so nothing here needed re-checking against it |
| RFC 9598 | Proposed Standard | 2024-06 | `SmtpUTF8Mailbox` otherName, `id-on-SmtpUTF8Mailbox` {1 3 6 1 5 5 7 8 9}; Appendix B is a byte-for-byte test vector | obsoletes 8398; no errata on file |
| RFC 9608 | Proposed Standard | 2024-06 | `noRevAvail` extension (`id-ce` 56, NULL, non-critical) and its exclusions (section 3) | updates 5280; 1 held erratum (8012, on the abstract) |
| RFC 5321 / 5322 / 6531 | Draft Standard / Internet Standard / Proposed Standard | - | `Local-part` grammar for rfc822Name and SmtpUTF8Mailbox (5321 4.1.2, 5322 3.2.3 `atext`, 6531 3.3) | 5321 erratum 5414 (held) is applied: an empty quoted local-part is refused; 6531 errata 4996 (held, what "ASCII graphics" excludes from the UTF-8 extension of `atext`) and 7580 (verified, wording) change no rule used |
| RFC 5758 / 8410 / 4055 | Proposed Standard | - | `AlgorithmIdentifier` parameter rules cited by `build/certificate.py`: 5758 3.2 (ECDSA: omit), 8410 3 (EdDSA: absent), 4055 1.2 (rsaEncryption key: NULL) | errata read: none verified on those sections (4055 has 2 verified, on sections 3, 3.1 and 4.1: RSASSA-PSS and OAEP parameters, not built) |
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
