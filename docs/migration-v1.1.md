# Migrating 1.0 / 1.1 → 1.2.x

Defaults stay Hex / GCM / LowS. Additive except Profile unknown-key reject and mixed-format reject.

| Topic | Change |
|-------|--------|
| 1.1 Wire | Optional `wire => BINARY` / `BASE64_URL`; SM4/SM2-PKE ciphertext `wire` (IV hex) |
| Export | Prefer `$key->export(Encoding::BINARY)`; HEX still for env; `toHex()` deprecated |
| Profile | Unknown keys / wrong-typed values throw; `kind` accepted as alias of `alg`; **no** `format`+`sig`/`wire` mix |
| Options | `format` ≡ `fmt`; `user_id` ≡ `userId`; mixed welded+orthogonal rejected |
| Decrypt | PHP maps wire+malformed+auth failures to `ERR_AUTH` (oracle blur) |
| JS | Prefer `{ sig, wire }` (defaults DER×HEX); **LowS** + `LOW-S`; unknown policy throws; peer `sm-crypto` ^0.5 |
| Examples | `_shared` fingerprint cache; FastAdmin caches by env name + forwards `wire` |
| Version | `xhsm_version()` → `1.2.2` |

Full backlog: [`design-v1.1.md`](./design-v1.1.md).
