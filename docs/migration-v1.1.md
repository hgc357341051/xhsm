# Migrating 1.0 / 1.1 → 1.2.x

Defaults stay Hex / GCM / LowS. Additive except Profile unknown-key reject.

| Topic | Change |
|-------|--------|
| 1.1 Wire | Optional `wire => BINARY` / `BASE64_URL`; SM4/SM2-PKE ciphertext `wire` (IV hex) |
| Export | Prefer `$key->export(Encoding::HEX)`; `toHex()` deprecated alias |
| Profile | Unknown keys / wrong-typed values throw; `kind` accepted as alias of `alg` |
| Options | `format` ≡ `fmt`; `user_id` ≡ `userId` |
| Decrypt | PHP maps SM2/GCM malformed+auth failures to `ERR_AUTH` (oracle blur) |
| JS | Prefer `{ sig, wire }`; **LowS enforced** (parses `s`); legacy `format` still works |
| Examples | Use `examples/_shared/XhsmCrypto.php` (fingerprint cache; prefer handles) |
| Version | `xhsm_version()` → `1.2.1` |

Full backlog: [`design-v1.1.md`](./design-v1.1.md).
