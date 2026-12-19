# Test vectors

Rules:

- **No private keys** in committed vectors.
- Prefer public known-answer tests (SM3, SM4-GCM) and self-generated roundtrips in Rust unit tests.
- Signature verify samples may include `public_key` + message + signature only.
- Each Format sample may be independent (not necessarily four encodings of one signature).
- SM2-PKE: `sm2_pke_format.json` locks **layout** (C1 64B, no `04`) vs sm-crypto ≥ 0.5; live check in `js/xhsm-verify/test/pke_format.test.js`. GmSSL 65B+`04` decrypt KAT still missing.

See also `js/xhsm-verify/test/vectors.json` (private key field removed).
