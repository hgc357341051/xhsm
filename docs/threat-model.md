# Threat model (short)

## In scope (1.0)

- Integrity of SM2-PKE via C3 check (`ERR_AUTH` on tamper)
- No padding-oracle detail on CBC/ECB decrypt failures (blurred message)
- No process-global crypto registry (FPM / Swoole / Hyperf / **webman** / Octane)
- SM9 disabled by default (no tempfile private keys)
- Keys zeroized in Rust newtypes; HMAC key working copies wiped; never echo keys in tests/logs
- PHP FFI panic boundary: Rust panics map to `ERR_INTERNAL` (do not abort the worker)
- Opaque `Sm2PrivateKey` / `Sm4Key` are the only crypto entry points; static hex APIs removed; `import`/`toHex` are explicit boundary calls
- SM2 verify: invalid signature → `false`; unparseable wire → `ERR_DECODE`
- SM2 sign **and** verify default **low-s**; pass `PERMISSIVE` only for legacy high-s peers

## Out of scope / documented limits

- Full side-channel resistance of SM2 verify / scalar mul (depends on libsm)
- Hand-rolled SM4-GCM locked to GB/T 36624-2018 §C.5 + RFC 8998 §A.1 (`xhsm-core` unit tests; `tests/vectors/sm4_gcm.json`)
- Feature `sm4-gcm` is a no-op alias (GCM is always compiled in)
- Windows builds may need nightly (`abi_vectorcall`); see `.cargo/config.toml`
- Zend-string key hex may linger in the PHP allocator until overwritten — application must not log keys
