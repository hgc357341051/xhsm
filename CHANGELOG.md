# Changelog

## 0.2.0 — breaking

### Added

- Cargo workspace: `xhsm-core` (pure Rust) + `xhsm` PHP cdylib
- Binary-first PHP API; `Xhsm\Format` / `Xhsm\Codec`
- `Exception::ERR_AUTH` (1007)
- SM2 C3 integrity check; leading-zero plaintext preservation; key validation
- Strict unique DER↔RAW (`xhsm_core::asn1`); no usize underflow
- Zeroizing key newtypes; CBC decrypt error blurring; ECB opt-in
- `Sm4::generateIv`; `Sm2::signWithId` / `verifyWithId`
- Rust unit tests; `tests/vectors/` without private keys; `stubs/xhsm.php`
- `docs/migration-0.2.md`

### Removed

- `Xhsm\Signature` and runtime registry
- `Xhsm\Scenario\*`
- Default `Xhsm\Sm9` (feature `sm9` remains off)
- Committed `modules/*.so`
- Private keys from JS verify vectors

### Changed

- Version single-sourced from Cargo (`xhsm_version()` → `0.2.0`)
- SM2 engine path uses libsm ECC + corrected PKE (replaces panicking smcrypto decrypt)
- PHP floor documented as **8.1**; target CI matrix 8.1–8.4 (workflow update follows)
