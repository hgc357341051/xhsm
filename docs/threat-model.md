# Threat model (short)

## In scope (0.2)

- Integrity of SM2-PKE via C3 check (`ERR_AUTH` on tamper)
- No padding-oracle detail on CBC/ECB decrypt failures (blurred message)
- No process-global crypto registry (FPM / Swoole / Hyperf / **webman** / Octane)
- SM9 disabled by default (no tempfile private keys)
- Keys zeroized in Rust newtypes; never echo keys in tests/logs

## Out of scope / documented limits

- Full side-channel resistance of SM2 verify / scalar mul (depends on libsm)
- SM2 high-s malleability: not normalized in 0.2; document if peer requires low-s
- Hand-rolled SM4-GCM pending broader KAT lock — treat as AEAD but prefer vectors before high-assurance use
- Windows builds may need nightly (`abi_vectorcall`); see `.cargo/config.toml`
