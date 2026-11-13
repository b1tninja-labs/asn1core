# Where every claim in this repository comes from

Statuses re-read through `rfclib.info` on 2026-11-13. ITU-T text through `itulib` (X.680 and X.690,
02/2021). Obligation ids (`dk.*`) live in `PLAN.md`; the forward plan is `ROADMAP.md`.

| Document | Status | Published | Used for | Notes |
|---|---|---|---|---|
| ITU-T X.690 (02/2021) | in force | 2021-02 | BER/DER framing, INTEGER, BIT STRING, OID, SET OF | via itulib. 11.2.1 and 11.2.2 settled in `ROADMAP.md` row `dk.named-bits` |
| ITU-T X.680 (02/2021) | in force | 2021-02 | restricted string alphabets, 41.4 Table 10 (74 characters) | via itulib; 22.7 named bit lists |
| RFC 5280 | Proposed Standard | 2008-05 | certificate and CRL profile | 6 verified errata; **updated by 10007, 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925**. 8399 is obsoleted by 9549 and 8398 by 9598 (per the group A review; re-read before relying) |
| RFC 7468 | Proposed Standard | 2015-04 | PEM armour | 1 verified erratum (4508), implemented |
| RFC 4518 | Proposed Standard | 2006-06 | string preparation for name comparison | 5 verified errata |
| RFC 3279 | Proposed Standard | 2002-05 | RSA/DSA/ECDSA algorithm identifiers, SPKI | updated by 4055, 4491, 5480, 5758, 8692; 5 verified errata. Not yet cited by code |
| RFC 4055 | Proposed Standard | 2005-06 | RSASSA-PSS, RSAES-OAEP identifiers | updated by 5756; 2 verified errata. Not yet cited by code |
| RFC 5480 | Proposed Standard | 2009-03 | EC SPKI | updated by 8813; 2 verified errata. Not yet cited by code |
| RFC 8410 | Proposed Standard | 2018-08 | Ed25519/Ed448/X25519/X448 in SPKI | updated by 9295; 4 verified errata. Not yet cited by code |
| RFC 2986 | Informational | 2000-11 | PKCS #10 CSR | updated by 5967; 2 verified errata. Not yet cited by code |
| RFC 9925 | Proposed Standard | 2026-02 | unsigned certificates (placeholder signature algorithm) | updates 5280; no errata |
| RFC 9549 | Proposed Standard | 2024-03 | IDN and email name updates to 5280 | obsoletes 8399; 0 verified errata (1 on file); bears on `name.within()` |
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
