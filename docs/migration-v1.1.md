# Migrating 1.0.0 → 1.1.0

Additive for default call sites. Defaults stay Hex / GCM / LowS.

| Topic | Change |
|-------|--------|
| Signatures | Optional `wire => Wire::BINARY` or `Wire::BASE64_URL` |
| SM2-PKE / SM4 ciphertext | Optional `'wire' => …` in encrypt/decrypt options (default Hex). IV from `nonce`/`generateIv` remains **hex**. |
| Streaming | `Xhsm\Sm4::ctrStream($keyHex, $ivHex)` or `Sm4Ctr::fromHex` → `update($chunk)` |
| Version | `xhsm_version()` → `1.1.0` |

No Scenario. Opaque keys unchanged. Full backlog: [`design-v1.1.md`](./design-v1.1.md).
