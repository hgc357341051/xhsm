# Test vectors

Rules for 0.2:

- **No private keys** in committed vectors.
- Prefer public known-answer tests (SM3, SM4-GCM) and self-generated roundtrips in Rust unit tests.
- Signature verify samples may include `public_key` + message + signature only.
- Each Format sample may be independent (not necessarily four encodings of one signature).

See also `js/xhsm-verify/test/vectors.json` (private key field removed).
