# Changelog

## 1.6.0 — Third-pass pros/cons (Engine opts, Format hard-remove, SM4 AAD/stream caps)

Thin/hard/composable pass after 1.5.0. Binary-first; no Scenario; no fake anti-RE.
**Breaking for Rust** `Sm2Engine` shorts / `decrypt_with_opts` opts bag / `Format` removed; profile/PHP/JS reject legacy `fmt`/`format`.

### Changed (breaking Rust / soft PHP·JS)

- **`Sm2Engine` opts-first:** trait shorts match free encoding-only defaults; `decrypt_with_opts` takes `Sm2EncryptOpts` (mode only on decrypt)
- **`Format` removed:** profile / PHP / JS accept `sig`+`wire` only (welded tokens rejected)
- **SM4 GCM AAD + inner caps** aligned to 16 MiB one-shot; CTR/GCM streams capped at **256 MiB**
- **`CtrStream::update` / `update_inplace` → `Result`** (stream oversize → `InvalidParam`)
- Removed no-op feature `sm4-gcm`; removed public `generate_iv_hex`

### Added / hardened

- Wipe-on-drop for GCM keystream buffers (`j0` / counter / `ks_block`)
- PHP `Sm3::hasher` / `Sm2::generateKeyPair` via `Default*Engine`; HEX `Sm4::ctrStream` documented as bootstrap-only

### Docs

- design-v1.1 / interop / migration / threat-model / README / stubs; JS package **1.6.0**

## 1.5.0 — Second-pass pros/cons (shared wire, SM4 caps, Engine bridges)

Thin/hard/composable pass after 1.4.0. Binary-first; no Scenario; no fake anti-RE. **Breaking for Rust** short batch signatures / removed `decrypt_auto` / soft-deprecated `Format`; PHP options surface unchanged.

### Changed (breaking Rust)

- **Shared SM2 wire layout:** `sm2::wire` owns arrange/split/ASN.1/GmSSL dual-try/size gates; libsm PKE + `RustCryptoSm2Engine` share one truth
- **Batch shorts aligned:** `sign_many` / `verify_many` take encoding only (LowS defaults); policy/user id via `*_many_with_opts`
- **Removed `decrypt_auto`** (use `decrypt`; Asn1 routed since 1.4.0)
- **`with_uncompressed_c1_prefix` → `pub(crate)`** — prefer `Sm2EncryptOpts.uncompressed_c1_prefix`
- **`Format` soft-deprecated** (`#[deprecated]` since 1.5.0); prefer `SigWire` / Sig×Wire

### Added / hardened

- **SM4 one-shot size caps:** `MAX_PLAINTEXT` = 16 MiB; oversize encrypt → `InvalidParam`; oversize decrypt → blurred `Auth` (streams remain the large-body path)
- **PHP SM3/SM4/SM9 → `Default*Engine`** (completes 1.4.0 SM2 bridge pattern)
- **Unified PHP `map_decrypt_err`** (InvalidFormat/InvalidParam/Decode/Auth → Auth; matches core `blur_decrypt`)
- **`Sm3Engine::hmac_verify`**
- **RC ASN.1 C2 oversize** covered by shared wire helper + unit test

### Docs

- design-v1.1 / interop / migration / threat-model / README / stubs; JS package **1.5.0**

## 1.4.0 — Pros/cons reshape (opts-first SM2, PKE caps, Engine bridge)

Thin/hard/composable pass after 1.3.3. Binary-first; no Scenario; no fake anti-RE. **Breaking for Rust** combinatorial free-fn callers; PHP options surface unchanged.

### Changed (breaking Rust)

- **SM2 free API opts-first:** `sign_with_opts` / `verify_with_opts` / `sign_many_with_opts` / `verify_many_with_opts`; short `sign`/`verify`/`sign_many`/`verify_many` keep defaults. Removed `sign_with_policy` / `sign_with_id` / `sign_with_id_and_policy` (and verify/many twins)
- **`Sm2SignOpts` / `Sm2EncryptOpts`** moved to `sm2` (engine re-exports); single option bag for free fns + Engine
- **`sm2::decrypt` routes Asn1** (was `decrypt_auto` only); `decrypt_auto` deprecated alias
- **PHP `sm2_bridge`** → `DefaultSm2Engine` (no parallel free-fn assembly)

### Added / hardened

- **SM2-PKE / SM9 size caps:** `MAX_PLAINTEXT` = 1 MiB; oversize encrypt → `InvalidParam`; oversize decrypt → blurred `Auth`
- **`encrypt_with_opts`** on free path (optional C1 `0x04` prefix)
- **Cross-backend CI:** C1C2C3, Asn1, GmSSL `04` prefix both directions (`engine-rustcrypto`)

### Docs

- design-v1.1 / interop / migration note 1.4.0; JS package **1.4.0**

## 1.3.3 — Expand / optimize (GCM stream, batch SM2, ergonomics)

举一反三 on the thin/hard/composable surface after 1.3.2 dig hardening. No Scenario; Binary-first; no fake anti-RE.

### Added

- **SM4-GCM encrypt stream:** core `GcmEncryptStream` + PHP `Sm4Key::gcmEncryptStream` / `Xhsm\Sm4Gcm` (`update` + `finalize` → 16B tag). Decrypt stays one-shot (trailing tag)
- **SM2 batch:** core `sign_many` / `verify_many` (shared `SigCtx` + key load); PHP `Sm2PrivateKey::signMany` / `Sm2PublicKey::verifyMany`; Engine defaults + libsm override
- **CTR `update_inplace`:** zero-extra-alloc keystream XOR in core
- **Profile ergonomics:** validated `fields` snapshot; PHP `alg()` / `keys()` / `get()` / `getBool()`
- **`examples/_shared`:** SM4 + SM2-PKE helpers, `verifyMany`, `sm4Key` bootstrap
- **JS `xhsm-verify`:** `verifyMany`; Sig×Wire matrix tests from `tests/vectors/sm2_sig_wire_matrix.json` (package **1.3.3**)
- Engine `Sm4Engine::{ctr_stream,gcm_encrypt_stream}`

### Docs

- design-v1.1 R5 GCM stream marked done; interop / migration / README / stubs

## 1.3.2 — Post-1.3.1 deep-dig hardening

Residual vulns/bugs after R14 backends + R16 SM9. Breaking only if callers relied on distinct decrypt `ErrorKind`s for malformed SM9 / RustCrypto ciphertexts.

### Security / correctness
- **SM9 decrypt ErrorKind blur:** short CT / off-curve C1 / MAC fail → single `Auth` (was `InvalidParam` / `InvalidKey` / `Auth` oracle); empty id + bad user key stay precise
- **RustCrypto SM2 engine decrypt blur:** short / ASN.1 parse / Auth → `Auth` (parity with libsm free-function path)
- **RustCrypto ASN.1 decrypt:** fixed-C1 only — no GmSSL dual-try on packed wire (libsm 1.2.4 parity)
- **SM9 Profile:** reject empty `msk_env`/`mpk_env`/`usk_env` when set; disagreeing `id`/`identity` → `InvalidParam`
- **PHP SM9 `toHex`:** HEX deny checked **before** `E_USER_DEPRECATED` (`allow_hex_keys=0` parity with SM2 handles)
- **SM4-ECB:** Cargo feature `ecb` no longer bypasses `allow_insecure_ecb` (explicit opt-in always)
- **Examples `_shared`:** do not inject `sig`/`wire` when caller passes legacy `format`/`fmt`; default key encoding **BASE64**
- **JS `xhsm-verify`:** empty `userId` throws (PHP parity); `BASE64URL` rejects non-string sig; SM9 KeyPair serialize/debug redact

### Docs / JS
- Threat model / interop / migration note 1.3.2; `xhsm-verify` package version **1.3.2**

## 1.3.1 — R16 SM9 (feature-gated, default off)

Identity-based SM9 (GB/T 38635) via in-memory keys. **Default builds unchanged** — enable with Cargo feature `sm9`. R14 backends from 1.3.0 untouched.

### Added

- `xhsm-core` feature `sm9`: opaque master/user keys, sign/verify, encrypt/decrypt (libsmx backend; no tempfile; `Result`-mapped errors)
- `engine::Sm9Engine` + `DefaultSm9Engine`
- Profile algs `sm9_sign` / `sm9_enc` (when feature on)
- PHP (feature `sm9`): `Xhsm\Sm9`, master/user key handles, Wire options, BINARY import/export
- CI: clippy/test/smoke with `--features sm9`
- `tests/php/smoke_sm9.php`

### Docs

- design-v1.1 R16 marked done (1.3.1); threat model / interop / migration / README note feature-off default

## 1.3.0 — R14 pluggable crypto backends

Cargo features for swappable SM2 engines. PHP Binary / Wire / SigPolicy contracts unchanged. No R16 SM9.

### Added

- Feature `engine-libsm` (**default on**): documents production SM2 path (libsm + `DefaultSm2Engine`)
- Feature `engine-rustcrypto` (**default off**): `RustCryptoSm2Engine` (`sm2` 0.14) with xhsm wire (64B C1, DER/RAW, LowS re-roll)
- `Sm2SignOpts` / `Sm2EncryptOpts` on `Sm2Engine` (user id, policy, optional C1 `0x04` prefix)
- CI: clippy + tests with `--features engine-rustcrypto`
- Cross-backend sign / PKE roundtrip unit tests when the feature is enabled

### Docs

- `design-v1.1` R14 marked done; migration / interop / README backend table

## 1.2.5 — Post-1.2.4 deep-dig hardening

Residual vulns/bugs + PHP/native crypto interop after 1.2.4. No R14/R16.

### Security / correctness
- **Core decrypt ErrorKind blur:** SM2-PKE / SM4 public `decrypt` maps `InvalidFormat`/`InvalidParam`/`Decode`/`Auth` → single `Auth` (`decrypt failed`) for Rust/FFI consumers (PHP already blurred); ASN.1 parse/length included
- **Profile:** reject empty `sk_env`/`pk_env`/`user_id` when set; disagreeing `c1Prefix`/`c1_prefix` → `InvalidParam`
- **PHP options type-strict:** present known keys with wrong PHP type (e.g. `mode => 1`, `allowInsecureEcb => 1`) → `ERR_INVALID_PARAM` (no silent default); AAD read as binary zend bytes
- **`Sm3::hmacVerify`:** constant-time HMAC-SM3 verify (raw 32B or 64-char hex tag)
- **`toHex`:** HEX deny checked **before** `E_USER_DEPRECATED` when `allow_hex_keys=0`

### Docs / JS / interop
- Default `xhsm.allow_hex_keys=1` kept for compat; prod **must** set `0` (documented explicitly)
- JS `binaryToHex` accepts `ArrayBuffer`; `verifySignature` options optional in d.ts; package **1.2.5**
- GmSSL CLI third-party CT+SK capture still optional; synthetic dual-try vectors unchanged

## 1.2.4 — Post-1.2.3 deep-dig hardening

Remaining vulns/bugs + prod HEX-deny path after 1.2.3. No R14/R16. Breaking if you rely on accepting off-curve SM2 public keys at import.

### Fixed

- SM2 public key **on-curve validation at import** (off-curve / malformed → `InvalidKey`)
- Dual-try GmSSL C1: extra short-prefix negative test (no panic / false accept)
- ASN.1 PKE decrypt no longer re-enters GmSSL dual-try (fixed-C1 only after pack)
- SM4-GCM decrypt mirrors encrypt size caps (CT / AAD); empty SM2 `user_id` rejected

### Added

- Profile `key_encoding` (`HEX` \| `BASE64` \| `BINARY`) + PKE `c1Prefix` / `c1_prefix` bools
- Examples prod path for `xhsm.allow_hex_keys=0`: `_shared` / FastAdmin / Symfony BASE64→BINARY bootstrap + one-shot HEX→BINARY helpers
- Migration recipe for HEX deny + Base64 env / secret-file BINARY

### Docs

- Threat model / interop / migration / FastAdmin README for HEX=0 prod path and Zend scrub realism

## 1.2.3 — Post-1.2.2 deep-dig hardening

Residual vulns/bugs + PHP/native crypto interop after 1.2.2. No R14/R16. Breaking if you rely on HEX keys with `xhsm.allow_hex_keys=0`.

### Fixed

- SM2-PKE decrypt accepts GmSSL/Tongsuo **65-byte C1** (`04||X||Y`) via dual-try; encrypt option `c1Prefix` / core `with_uncompressed_c1_prefix`
- SM4 decrypt blurs **IV hex / IV length** (`InvalidFormat` / `InvalidParam`) with wire+crypto → `ERR_AUTH`
- SM2 private key **range check** (`0 < sk < n`) at import, not only at first use
- `PhpBytes` Drop zeroize + redacted `Debug` (less accidental log leakage)

### Added

- INI `xhsm.allow_hex_keys` (default `1`, SYSTEM): when `0`, deny HEX `fromHex`/`import`/`export`/`toHex`/`Sm4Ctr::fromHex`
- INI `xhsm.scrub_zend_strings` (default `0`, SYSTEM): experimental best-effort wipe of unique non-interned zend_strings after key material copy
- Real `E_USER_DEPRECATED` on `toHex()` when HEX remains allowed
- Vector lock notes `tests/vectors/sm2_pke_gmssl_c1.json`

### Docs

- Threat model / interop / migration for HEX ini gate, Zend scrub limits, GmSSL C1 dual-try

## 1.2.2 — Post-1.2.1 deep-dig hardening

Residual security / interop pass after 1.2.1. No R14/R16.

### Fixed

- PHP decrypt oracle blur now includes **wire decode** failures (`InvalidFormat` / `Decode`) → `ERR_AUTH` (SM2-PKE + SM4)
- JS `xhsm-verify`: `LOW-S` / `LEGACY` policy aliases; **unknown policy throws**; TypedArray/`Buffer` msg normalized; strict DER (trailing / non-shortest INTEGER); default options DER×HEX; reject mixed `format`+`sig`/`wire`
- Profile / options reject mixed welded `format`/`fmt` with orthogonal `sig`/`wire`
- SM2-PKE wipe shared-secret coords (`x2`/`y2`) and KDF scratch buffers
- FastAdmin: cache handles by env name; forward profile `wire` / `allowInsecureEcb` / `sigPolicy`
- `Sm4Key::{encrypt,decrypt}` parse options inside FFI `guard`

### Added

- `Encoding::BINARY` import/export (raw key bytes; preferred over HEX to reduce reinjection)
- `xhsm-verify` re-exports `base64UrlToHex` / `binaryToHex`; peer `sm-crypto` floor **^0.5.0**
- SM2-PKE format lock notes + sm-crypto live layout check (no private keys committed)

### Docs

- Threat model / interop / migration updated for wire-inclusive oracle blur, BINARY encoding, sm-crypto 0.5

## 1.2.1 — Hardening audit fixes (FFI, LowS, oracles, interop)

Post-1.2.0 security/bug audit (XHS-16). No R14/R16 features.

### Fixed

- FFI `guard` on SM2/SM4 crypto hot paths (sign/verify/encrypt/decrypt/CTR update)
- JS `xhsm-verify` **real** LowS: parse DER/RAW `s` and reject `s > n/2` (default policy)
- PHP decrypt oracle blur: SM2-PKE / SM4 map Decode+Auth → `ERR_AUTH` at binding
- Options accept `format` (alias of `fmt`) and `user_id` (alias of `userId`)
- Profile rejects wrong-typed known keys (`ProfileValue::Other`)
- SM2-PKE zeroize of KDF / candidate plaintext on auth-fail paths
- examples `_shared` no longer caches handles keyed by hex material
- FastAdmin helper reads `alg` (and legacy `kind`); was broken after 1.2 profile rename
- `Sm4Key::ctrStream` / `Sm4Key::toHex`; CI clippy `-p xhsm` on PR; smoke LowS-adjacent + debugInfo

### Docs

- `docs/interop.md` refreshed for 1.2 wire matrix, native PHP / GmSSL peers, frameworks

## 1.2.0 — Split SM2, export gate, Profile harden, JS Sig×Wire

Implements design-v1.1 R7–R13 + R15 (R14 backend features deferred; R16 SM9 skipped).

### Added

- `Xhsm\Encoding` + `Key::export(Encoding::HEX)` (explicit export)
- Core `profile` validator; PHP `Profile::fromArray` rejects **unknown keys**; accepts `kind` as `alg` alias
- Key `__serialize` / `__sleep` deny (R10 finish)
- `xhsm-verify` `sig`×`wire` (+ Base64Url/Binary) with legacy `format` still accepted; CI runs `npm test`
- `examples/_shared/XhsmCrypto.php`; framework helpers require it
- Core `kat/` module (SM4-GCM vectors); SM2-PKE uses RustCrypto SM3 (unified digester)

### Changed

- Split `sm2.rs` → `sm2/{keygen,sign,pke,tests}.rs`
- FastAdmin sample profiles use `alg` + orthogonal `sig`/`wire`
- Quarantine note for `docs/archive/trae`
- Workspace version **1.2.0**

### Deprecated

- Bare `toHex()` — prefer `export('HEX')`

## 1.1.0 — Wire::Binary / Base64Url, engines, CTR stream

Implements design-v1.1 tranche R1–R5 (+ cheap R6/R10). See [`docs/design-v1.1.md`](docs/design-v1.1.md).

### Added

- `Wire::BINARY` and `Wire::BASE64_URL` for SM2 signatures and (via options) SM2-PKE / SM4 ciphertext
- Core `codec::{encode_wire,decode_wire,base64url_*}` + `SigWire` (orthogonal sig×wire)
- `xhsm_core::engine` traits (`Sm2Engine` / `Sm3Engine` / `Sm4Engine`) with Default backends
- SM4-CTR streaming: core `CtrStream`, PHP `Xhsm\Sm4Ctr` / `Sm4::ctrStream`
- Key handles `__debugInfo` redaction

### Changed

- `Sm2SigPolicy::default()` is **LowS** (was Permissive); `Sm4Options::default().mode` is **Gcm** (was Cbc)
- Workspace version **1.1.0**

### Unchanged

- Opaque keys; no Scenario; hand-rolled SM4-GCM + KATs; default wire remains Hex

## 1.0.0 — Key-centric PHP API

Breaking redesign per [`docs/design-v1.md`](docs/design-v1.md) (D1–D5 decided).

### Breaking

- Removed static hex crypto: `Sm2::sign` / `verify` / `encrypt` / `decrypt` (+ WithId / WithOptions)
- Removed static hex `Sm4::encrypt` / `decrypt` (+ WithOptions)
- Removed `Xhsm\Format::*`; use `Sig` × `Wire` in options arrays
- `Sm2::generateKeyPair()` returns `Sm2KeyPair` handles (hex array API gone)
- SM2 verify default **LowS** (was permissive)
- SM4 options default mode **GCM** (was CBC)

### Added

- `Sig` / `Wire` PHP classes; `Key::import('HEX', …)`
- `Profile::fromArray` schema validation (no env I/O in extension)
- `Sm4::nonce` alias of `generateIv`
- [`docs/migration-v1.md`](docs/migration-v1.md)

### Unchanged

- Hand-rolled SM4-GCM + official KATs (D3)

## 0.2.7 — Opaque PHP key handles + binding refactor

### Added

- `Xhsm\Sm2PrivateKey`, `Sm2PublicKey`, `Sm4Key` opaque handles (`fromHex`, crypto methods on the object)
- `Sm2::generateKeyPairHandles()` → `Sm2KeyPair` with `getPrivateKey()` / `getPublicKey()`
- Private handles redact `__toString` / `echo` as `[xhsm: redacted]`

### Changed

- PHP extension: `util`, `sm2_bridge`, and shared SM4 paths dedupe hex-era static methods vs handles
- `xhsm-core` `from_hex`: wipe temporary decode buffers after key material is copied into zeroizing newtypes

## 0.2.6 — xhsm-verify entry dedupe

### Changed

- `js/xhsm-verify`: `index.js` and `web.js` share `src/node-web-entry.js` (no API change)

### Unchanged (roadmap)

- SM4-GCM remains hand-rolled + KAT-locked; `sm4-gcm` crate engine swap still deferred (`zeroize`/edition toolchain pin)

## 0.2.5 — PHP options arrays

### Added

- `Sm4::encryptWithOptions` / `decryptWithOptions` — keys `mode`, `aad`, `allowInsecureEcb`
- `Sm2::signWithOptions` / `verifyWithOptions` — keys `fmt`, `sigPolicy`, `userId`
- `Sm2::encryptWithOptions` / `decryptWithOptions` — key `mode`

## 0.2.4 — SM3 incremental hasher

### Added

- `xhsm_core::sm3::Hasher` incremental SM3
- PHP `Xhsm\Sm3Hasher` (`update` / `digest`) and `Sm3::hasher()` factory

## 0.2.3 — SM2 high-s policy

### Added

- `Sm2SigPolicy` (`PERMISSIVE` / `LOW_S`) in `xhsm-core` and PHP `Sm2::SIG_POLICY_*`
- Optional `$sigPolicy` on `Sm2::sign` / `verify` / `signWithId` / `verifyWithId`
- Default: **sign** re-rolls until low-s; **verify** stays permissive (0.2 interop)

### Changed

- Threat model + interop: document low-s opt-in for peers that reject high-s malleants

## 0.2.2 — SM4-GCM KAT lock

### Added

- SM4-GCM known-answer tests: GB/T 36624-2018 appendix C.5 (2 vectors) and RFC 8998 appendix A.1
- Committed reference vectors in `tests/vectors/sm4_gcm.json`

### Changed

- Threat model: SM4-GCM marked KAT-locked (hand-rolled engine unchanged; external `sm4-gcm` crate deferred due to `zeroize`/edition toolchain pin)

## 0.2.1 — hardening

### Added

- PHP class constants: `Sm4::MODE_*`, `Sm2::CIPHER_*` (stubs updated with `@throws`)
- FFI `catch_unwind` guard on all PHP crypto entry points → `ERR_INTERNAL` (no worker abort)
- `sm4::zeroize_iv` + HMAC key `Zeroizing` working copy

### Fixed

- SM2 verify: cryptographic reject returns `false` (not `ERR_DECODE`); only unparseable input / bad keys throw
- Removed misleading `sm4-gcm` cfg fork (GCM always available; feature kept as alias)
- Pin `zeroize = 1.8.1` for toolchains without edition2024
- PHP constant names: `Format::DER_BASE64` / `RAW_BASE64` and `Sm2::CIPHER_*` use `#[php(name=…)]` so digits are not mangled to `DER_BASE_64` / `CIPHER_C_1_C_3_C_2`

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
- `docs/migration-0.2.md`, `docs/interop.md`, `docs/threat-model.md`
- PR CI: Linux PHP **8.1–8.4** + `cargo test`/`fmt`/`clippy` (`.github/workflows/pr.yml`)
- Thin `examples/{plain-php,laravel,symfony,yii,hyperf,webman,thinkphp}`

### Removed

- `Xhsm\Signature` and runtime registry
- `Xhsm\Scenario\*`
- Default `Xhsm\Sm9` (feature `sm9` remains off)
- Committed `modules/*.so`
- Private keys from JS verify vectors
- Composer package tree `php/` (`xhsm/thinkphp` Wrappers/Facade) — replaced by `examples/thinkphp/`
- Live `.trae/specs` (archived under `docs/archive/trae/`)

### Changed

- Version single-sourced from Cargo (`xhsm_version()` → `0.2.0`)
- SM2 engine path uses libsm ECC + corrected PKE (replaces panicking smcrypto decrypt)
- PHP floor **8.1**; CI matrix 8.1–8.4 on PR
- JS `xhsm-verify` README aligned to positional API; strict base64/hex codec
