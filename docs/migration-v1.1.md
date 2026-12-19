# Migrating 1.0 / 1.1 → 1.2.0

Defaults stay Hex / GCM / LowS. Additive except Profile unknown-key reject.

| Topic | Change |
|-------|--------|
| 1.1 Wire | Optional `wire => BINARY` / `BASE64_URL`; SM4/SM2-PKE ciphertext `wire` (IV hex) |
| Export | Prefer `$key->export(Encoding::HEX)`; `toHex()` deprecated alias |
| Profile | Unknown keys throw; `kind` accepted as alias of `alg` |
| JS | Prefer `{ sig, wire }`; legacy `format: 'der-hex'|…` still works |
| Examples | Use `examples/_shared/XhsmCrypto.php` |
| Version | `xhsm_version()` → `1.2.0` |

Full backlog: [`design-v1.1.md`](./design-v1.1.md).
