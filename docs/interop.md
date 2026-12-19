# Interop notes (xhsm 0.2)

Short wire / ecosystem notes. See also `docs/migration-0.2.md`.

## PHP versions

| Policy | Value |
| --- | --- |
| Floor | **PHP 8.1** |
| CI | **8.1–8.4** (Linux PR matrix) |
| 8.5+ | Welcome if it builds; not claimed until CI green |

## SM2 wire

| Item | xhsm 0.2 |
| --- | --- |
| C1 | **64 bytes** `X\|\|Y`, **no** `04` prefix |
| Default order | `C1C3C2` (also `C1C2C3`, `ASN1`) |
| Signature Format | `DER_HEX` / `RAW_HEX` / `DER_BASE64` / `RAW_BASE64` |
| Default user id | `1234567812345678` (custom via `signWithId` / `verifyWithId`) |
| Signature **s** policy | Sign default **low-s**; verify default **permissive** (pass `Sm2::SIG_POLICY_LOW_S` to reject high-s) |
| Public key | Uncompressed `04\|\|X\|\|Y` hex; **compressed rejected** |
| Empty plaintext | Allowed |

## SM4

| Item | Rule |
| --- | --- |
| GCM | 12-byte nonce; ciphertext \|\| 16-byte tag |
| ECB | Requires `allowInsecureEcb=true` |
| IV | Use `Sm4::generateIv($mode)` — never reuse GCM/CTR nonces |

## vs openssl / sodium / ext-sm\*

xhsm does **not** replace `openssl`/`sodium` for TLS/classic crypto. Community `ext-sm*` / pure-PHP / FFI→GmSSL may differ on C1 prefix and Format — lock vectors before cross-impl.

## Frameworks

No official Laravel/Symfony/Yii/Hyperf/**webman**/ThinkPHP Composer packages. Copy `examples/*/`.
