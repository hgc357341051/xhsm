# Test vectors

Rules:

- **No private keys** in committed vectors.
- Prefer public known-answer tests (SM3, SM4-GCM) and self-generated roundtrips in Rust unit tests.
- Signature verify samples may include `public_key` + message + signature only.
- Each Format sample may be independent (not necessarily four encodings of one signature).
- **One-signature Sig×Wire lock:** `sm2_sig_wire_matrix.json` (DER+RAW × HEX/BASE64/BASE64URL; BINARY = hex-decode). Exercised by core unit test + `js/xhsm-verify/test/verify.test.js`.
- SM2-PKE: `sm2_pke_format.json` locks **layout** (C1 64B, no `04`) vs sm-crypto ≥ 0.5; live check in `js/xhsm-verify/test/pke_format.test.js`.
- GmSSL-style C1: `sm2_pke_gmssl_c1.json` + core `gmssl_style_c1_prefix_decrypt_roundtrip` (decrypt dual-try; encrypt via `c1Prefix` / `Sm2EncryptOpts.uncompressed_c1_prefix`).

See also `js/xhsm-verify/test/vectors.json` (private key field removed; fields may be independent samples).
