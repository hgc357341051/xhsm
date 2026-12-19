# Threat model (short)

## In scope (1.2.2+)

- Integrity of SM2-PKE via C3 check (`ERR_AUTH` on tamper)
- No padding-oracle detail on CBC/ECB decrypt failures (blurred message)
- PHP decrypt boundary blurs **wire decode + crypto** failures (`InvalidFormat` / `Decode` / `Auth`) → single `ERR_AUTH` for SM2-PKE / SM4 decrypt (limits ciphertext-format oracles)
- No process-global crypto registry (FPM / Swoole / Hyperf / **webman** / Octane)
- SM9 disabled by default (no tempfile private keys)
- Keys zeroized in Rust newtypes; PKE KDF / shared-secret coords / candidate plaintext wiped on fail paths; never echo keys in tests/logs
- PHP FFI panic boundary: Rust panics on crypto entry points map to `ERR_INTERNAL` (do not abort the worker)
- Opaque `Sm2PrivateKey` / `Sm4Key` are the only crypto entry points; prefer `export(Encoding::BINARY)`; HEX/`toHex` are explicit boundary calls; serialize/`__debugInfo` redact or deny
- SM2 verify: invalid signature → `false`; unparseable wire encoding → `ERR_DECODE` (verify path; decrypt blurs)
- SM2 sign **and** verify default **low-s** (PHP + `xhsm-verify`); pass `PERMISSIVE` only for legacy high-s peers; unknown JS policy **throws**

## Out of scope / documented limits

- Full side-channel resistance of SM2 verify / scalar mul (depends on libsm)
- Hand-rolled SM4-GCM locked to GB/T 36624-2018 §C.5 + RFC 8998 §A.1 (`xhsm-core` unit tests / `kat/`)
- Feature `sm4-gcm` is a no-op alias (GCM is always compiled in)
- Windows builds may need nightly (`abi_vectorcall`); see `.cargo/config.toml`
- Zend-string key material may linger in the PHP allocator until overwritten — application must not log keys; do not cache handles keyed by hex material; prefer env-name caches / BINARY import
- `export`/`toHex` re-inject secrets onto the PHP heap by design (explicit boundary); BINARY reduces printable hex residency vs HEX
- SM4-CTR has no integrity (use GCM for authenticated encryption)
