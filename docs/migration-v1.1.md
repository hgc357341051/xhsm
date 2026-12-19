# Migrating 1.0 / 1.1 → 1.2.x

Defaults stay Hex / GCM / LowS. Additive except Profile unknown-key reject and mixed-format reject.

| Topic | Change |
|-------|--------|
| 1.1 Wire | Optional `wire => BINARY` / `BASE64_URL`; SM4/SM2-PKE ciphertext `wire` (IV hex) |
| Export | Prefer `$key->export(Encoding::BINARY)`; HEX for env bootstrap; `toHex()` → `E_USER_DEPRECATED` |
| HEX gate | Prod may set `xhsm.allow_hex_keys=0` in `php.ini` (SYSTEM) to deny HEX import/export |
| Zend scrub | Optional `xhsm.scrub_zend_strings=1` — experimental; often no-op under COW |
| Profile | Unknown keys / wrong-typed values throw; `kind` accepted as alias of `alg`; **no** `format`+`sig`/`wire` mix |
| Options | `format` ≡ `fmt`; `user_id` ≡ `userId`; mixed welded+orthogonal rejected; PKE `c1Prefix` for GmSSL peers |
| Decrypt | PHP maps wire+malformed+auth (+ SM4 IV) failures to `ERR_AUTH`; PKE accepts optional leading `04` C1 |
| JS | Prefer `{ sig, wire }` (defaults DER×HEX); **LowS** + `LOW-S`; unknown policy throws; peer `sm-crypto` ^0.5 |
| Examples | `_shared` fingerprint cache; FastAdmin caches by env name + forwards `wire` |
| Version | `xhsm_version()` → `1.2.3` |

Full backlog: [`design-v1.1.md`](./design-v1.1.md).
