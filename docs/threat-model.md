# Threat model (short)

## In scope (1.3.0+ / 1.9.1)

- Integrity of SM2-PKE via C3 check (`ERR_AUTH` on tamper)
- No padding-oracle detail on CBC/ECB decrypt failures (blurred message)
- **Core + PHP** decrypt boundaries blur attacker-influenced failures (`InvalidFormat` / `InvalidParam` / `Decode` / `Auth`) → single `Auth` / `ERR_AUTH` for SM2-PKE / SM4 / SM9 decrypt **and** `RustCryptoSm2Engine` (no wire/IV/C1/format oracle for Rust/FFI or PHP); SM9 also maps off-curve C1 → blurred Auth (≥1.3.2); SM4 also blurs bad **IV hex / length** (`InvalidParam`)
- Crypto **options** reject wrong-typed present keys (no silent default); AAD is binary-safe
- No process-global crypto registry (FPM / Swoole / Hyperf / **webman** / Octane)
- SM9 **Cargo feature off by default**; when enabled, keys are **in-memory only** (libsmx; no tempfile PEM; errors via `Result`, not panic-as-API)
- Keys zeroized in Rust newtypes; PKE KDF / shared-secret coords / candidate plaintext wiped on fail paths; never echo keys in tests/logs
- PHP FFI panic boundary: Rust panics on crypto entry points map to `ERR_INTERNAL` (do not abort the worker)
- Opaque `Sm2PrivateKey` / `Sm4Key` are the only crypto entry points; prefer `export(BINARY|BASE64)`; HEX only via gated `import`/`export`; serialize/`__debugInfo` redact or deny
- **`xhsm.allow_hex_keys` default `0`** (≥1.8.0) — HEX import/export denied unless php.ini SYSTEM sets `1`; bootstrap via BINARY file or `Encoding::BASE64`
- SM4 IV/nonce is **raw binary** (≥1.8.0); ciphertext default **`Wire::BINARY`**（≥1.9）；signatures default DER×HEX
- Verify bad wire → `false`（≥1.9；无 signature-format Decode 预言机）
- SM2 public keys validated **on-curve at import** (off-curve rejected as `InvalidKey`)
- SM2 verify: invalid signature **or** unparseable wire → `false`（≥1.9；无 signature Decode 预言机；decrypt 仍 blur）
- SM2 sign **and** verify default **low-s** (PHP + `xhsm-verify`); LowS gate runs **after** ECC verify (no fast high-s timing skip; ≥1.8.0); pass `PERMISSIVE` only for legacy high-s peers; unknown JS policy **throws**
- SM2-PKE decrypt accepts GmSSL-style leading `04` C1 via dual-try (canonical 64B preferred)
- Prefer `Sm3::hmacVerify` / core `hmac_verify` over raw `==` on HMAC tags (wrong-length tags still CT-compare; ≥1.8.0)
- SM4-ECB requires `allow_insecure_ecb=true` / `allowInsecureEcb` (empty Cargo feature `ecb` removed in 1.8.0)
- SM2-PKE / SM9 reject plaintext / ciphertext above **1 MiB** before KDF (DoS bound; ≥1.4.0); SM2 sign/verify messages capped at **1 MiB** (`MAX_SIGN_MESSAGE`; ≥1.8.0)
- SM4 one-shot reject plaintext / ciphertext / **AAD** above **16 MiB** (DoS bound; ≥1.5.0 / AAD ≥1.6.0); CTR/GCM streams capped at **256 MiB** (≥1.6.0); SM3 input capped at **256 MiB** (`MAX_HASH_INPUT`; ≥1.8.0)
- SM2 `sign_many` / `verify_many` reject batches above **10_000** items (`MAX_BATCH`; ≥1.7.0); PHP `verifyMany` also gated (≥1.9.1 — previously bypassed); total message bytes ≤ **16 MiB** (`MAX_BATCH_BYTES`; ≥1.9.1); PHP pool may lower via `xhsm.max_batch` SYSTEM ini
- Key handles expose `wipe()` for early zeroize under php-fpm/www request end (≥1.9.1); no Rust path-based key load (would bypass `open_basedir`)
- PHP crypto options reject **unknown keys** (parity with Profile; ≥1.7.0) — typos no longer silently keep insecure/interop defaults
- SM2-PKE wire layout (arrange/split/ASN.1/GmSSL dual-try/size) is shared across libsm + RustCrypto (≥1.5.0)
- GCM one-shot decrypt wipes nonce/tag/keystream scratch (≥1.8.0); GCM encrypt stream wipe-on-drop (≥1.6.0)

## Out of scope / documented limits

- Full side-channel resistance of SM2 verify / scalar mul (depends on libsm)
- Hand-rolled SM4-GCM locked to GB/T 36624-2018 §C.5 + RFC 8998 §A.1 (`xhsm-core` unit tests / `kat/`)
- GCM decrypt stream (tag-last wire; intentional one-shot)
- Windows builds may need nightly (`abi_vectorcall`); see `.cargo/config.toml`
- Zend-string key material may linger in the PHP allocator until overwritten — application must not log keys; do not cache handles keyed by hex material; prefer env-name caches / BINARY import
- Experimental `xhsm.scrub_zend_strings=1` best-effort wipes **unique non-interned** strings after key copy; COW / shared / interned buffers are **not** wiped (often no-op under normal call ABI / `getenv`); Base64-decode temp buffers are more likely scrubbable
- `export` re-injects secrets onto the PHP heap by design (explicit boundary); BINARY/BASE64 preferred；`fromHex`/`toHex` removed in 1.9.0
- SM4-CTR has no integrity (use GCM for authenticated encryption)
- Dual-try GmSSL C1 may take a second decrypt attempt when CT starts with `0x04` (timing not claimed constant)
