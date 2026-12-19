# Migrating 1.0 / 1.1 → 1.2.x / 1.3.x / 1.4.x / 1.5.x / 1.6.x / 1.7.x / 1.8.0

Defaults stay ciphertext Wire Hex / GCM / LowS. Additive except Profile unknown-key reject and mixed-format reject.
**1.4.0** breaks Rust combinatorial SM2 free fns (`sign_with_id_and_policy`, …); PHP options arrays unchanged.
**1.5.0** breaks Rust batch short signatures / removes `decrypt_auto` / soft-deprecates `Format`; PHP options arrays unchanged.
**1.6.0** breaks Rust `Sm2Engine` / removes `Format`; PHP/JS reject legacy `fmt`/`format` (use `sig`+`wire`).
**1.7.0** soft-breaks PHP crypto options (unknown keys reject); Rust can compile out libsm via `--no-default-features --features engine-rustcrypto`.
**1.8.0** breaks PHP: `allow_hex_keys` default `0`; SM4 IV is raw binary (not hex).

| Topic | Change |
|-------|--------|
| 1.1 Wire | Optional `wire => BINARY` / `BASE64_URL`; SM4/SM2-PKE ciphertext `wire` |
| Export | Prefer `$key->export(Encoding::BINARY)`; HEX needs `allow_hex_keys=1`; `toHex()` → `E_USER_DEPRECATED` |
| HEX gate | **Default `allow_hex_keys=0`** (≥1.8.0). Set `=1` in `php.ini` (SYSTEM) only for legacy HEX bootstrap |
| IV | **Raw binary** from `Sm4::nonce` / `generateIv` (≥1.8.0); pass directly to encrypt/decrypt/streams |
| Prod HEX | Prefer env `key_encoding=BASE64` (Base64 of raw key bytes) or file BINARY |
| Zend scrub | Optional `xhsm.scrub_zend_strings=1` — experimental; often no-op under COW; BASE64→decode can yield a unique buffer scrub can wipe |
| Profile | Unknown keys / wrong-typed values throw; `kind` accepted as alias of `alg`; **no** legacy `format`/`fmt` (≥1.6.0); optional `key_encoding`, PKE `c1Prefix` |
| Options | Wrong-typed **and unknown** keys rejected (≥1.2.5 type / ≥1.7.0 unknown); `sig`+`wire` only (≥1.6.0); `user_id` ≡ `userId`; AAD binary-safe; PKE `c1Prefix` |
| Decrypt | Core + PHP blur wire/IV/malformed/auth → `Auth` / `ERR_AUTH`; PKE accepts optional leading `04` C1 |
| Public key | Off-curve / malformed points rejected at **import** (≥ 1.2.4) |
| HMAC | Prefer `Sm3::hmacVerify` (constant-time) over string `==` |
| JS | `{ sig, wire }` only (defaults DER×HEX); **LowS** + `LOW-S`; unknown policy throws; peer `sm-crypto` ^0.5 |
| Examples | `_shared` / FastAdmin / Symfony support HEX\|BASE64\|BINARY bootstrap |
| Backends (1.3) | Cargo `engine-libsm` **default on**; `engine-rustcrypto` **default off** (Rust `Sm2Engine` only). PHP Binary/Wire unchanged |
| Version | `xhsm_version()` → `1.8.0` |
| SM9 (1.3.1+) | Still **off** unless `--features sm9`. Opaque in-memory handles (libsmx); no 0.1 tempfile PEM. Profile `sm9_sign` / `sm9_enc` only when feature on. Decrypt ErrorKind blurred (≥1.3.2). |
| 1.3.3 expand | `Sm4Gcm` encrypt stream; `signMany` / `verifyMany`; Profile `alg()`/`get()`; `_shared` SM4/PKE; JS `verifyMany` + Sig×Wire matrix vector |
| 1.4.0 reshape | Rust: prefer `sm2::sign_with_opts` / `verify_with_opts` (and `*_many_with_opts`); `decrypt` routes Asn1; PKE/SM9 `MAX_PLAINTEXT` = 1 MiB. PHP: same options API; bridge uses `DefaultSm2Engine` |
| 1.5.0 reshape | Shared `sm2::wire`; SM4 one-shot 16 MiB; PHP SM3/SM4/SM9 → Engine; `sign_many`/`verify_many` encoding-only; `decrypt_auto` removed; `Format` deprecated |
| 1.6.0 reshape | `Sm2Engine` encoding-only shorts; `decrypt_with_opts(opts)`; `Format` hard-removed; SM4 AAD 16 MiB + stream 256 MiB; no `sm4-gcm` feature |
| 1.7.0 reshape | PHP options unknown-key reject; R14 libsm compile-out; `MAX_BATCH` 10_000; `Codec` Base64URL; HEX stream / bare `Sm3Hasher` deprecated |
| 1.8.0 harden | `allow_hex_keys` default 0; binary SM4 IV; LowS/HMAC timing hygiene; SM3/SM2 message caps; remove empty `ecb` feature |

### PHP 1.7 → 1.8

| 1.7 | 1.8 |
|-----|-----|
| `allow_hex_keys` default `1` | default `0` (HEX denied unless ini `=1`) |
| `Sm4::nonce` / `generateIv` → hex string | → **raw binary** bytes |
| `Sm4Key::encrypt($ivHex, …)` / streams take hex IV | take **binary** IV from `nonce` |
| Engine `Sm3Engine::hash` → `[u8;32]` | → `Result<[u8;32]>` (`MAX_HASH_INPUT`) |
| Cargo feature `ecb` | removed (still need `allowInsecureEcb`) |

### Rust / PHP 1.6 → 1.7

| 1.6 | 1.7 |
|-----|-----|
| PHP options silently ignore unknown keys | reject unknown keys (`ERR_INVALID_PARAM`) |
| `engine-libsm` empty marker; libsm always linked | `engine-libsm = ["dep:libsm"]`; RC-only build without libsm |
| `sign_many` / `verify_many` uncapped | `MAX_BATCH` = 10_000 |
| `Codec` hex + standard base64 only | + `base64UrlEncode` / `base64UrlDecode` |
| HEX `Sm4::ctrStream` / `Sm4Ctr::fromHex` / bare `Sm3Hasher` | `E_USER_DEPRECATED` — prefer `Sm4Key::ctrStream` / `Sm3::hasher()` |

### Rust 1.3 → 1.4

| 1.3 | 1.4 |
|-----|-----|
| `sign_with_id_and_policy(sk, data, uid, enc, pol)` | `sign_with_opts(sk, data, Sm2SignOpts { user_id: uid, encoding: enc, policy: pol })` |
| `verify_with_policy` / `sign_with_policy` / `*_many_with_id` | `*_with_opts` / `*_many_with_opts` |
| `decrypt_auto` for Asn1 | `decrypt` (Asn1 routed); `decrypt_auto` deprecated alias |
| unbounded PKE body | reject `> 1 MiB` plaintext / oversize CT |

### Rust 1.4 → 1.5

| 1.4 | 1.5 |
|-----|-----|
| `sign_many(sk, msgs, enc, policy)` | `sign_many(sk, msgs, enc)` or `sign_many_with_opts(...)` |
| `verify_many(pk, items, enc, policy)` | `verify_many(pk, items, enc)` or `verify_many_with_opts(...)` |
| `decrypt_auto` | removed — use `decrypt` |
| `with_uncompressed_c1_prefix` public | `Sm2EncryptOpts.uncompressed_c1_prefix` (helper `pub(crate)`) |
| `Format` first-class | `#[deprecated]` — prefer `SigWire` |
| SM4 one-shot uncapped | reject `> 16 MiB` plaintext / oversize CT |

### Rust / PHP / JS 1.5 → 1.6

| 1.5 | 1.6 |
|-----|-----|
| `Sm2Engine::sign(…, encoding, policy)` | `sign(…, encoding)` or `sign_with_opts` |
| `decrypt_with_opts(sk, ct, mode)` | `decrypt_with_opts(sk, ct, Sm2EncryptOpts { mode, .. })` |
| `Format` / profile `fmt`/`format` | removed — use `sig`+`wire` |
| SM4 AAD uncapped / GCM inner ~64 GiB | AAD ≤ 16 MiB; streams ≤ 256 MiB |
| `CtrStream::update` → `Vec` | → `Result<Vec>` |
| feature `sm4-gcm` | removed (GCM always on) |

## HEX keys (default denied since 1.8.0)

1. **Migrate once** (temporarily set `xhsm.allow_hex_keys=1` in php.ini):

```php
$skBin = Xhsm\Sm2PrivateKey::import('HEX', getenv('XHSM_SK'))->export('BINARY');
// Prefer file: file_put_contents('/run/secrets/xhsm_sk', $skBin);
// Or env-safe: putenv('XHSM_SK=' . base64_encode($skBin));
```

2. **Runtime** (default since 1.8.0 — omit or keep explicit):

```ini
; php.ini (SYSTEM)
xhsm.allow_hex_keys = 0
; optional experimental
; xhsm.scrub_zend_strings = 1
```

```php
// Base64 env → BINARY import (examples/_shared + FastAdmin key_encoding=BASE64)
$sk = Xhsm\Sm2PrivateKey::import('BINARY', base64_decode(getenv('XHSM_SK'), true));
// or file:
$sk = Xhsm\Sm2PrivateKey::import('BINARY', file_get_contents('/run/secrets/xhsm_sk'));
```

3. **SM4 IV** — stop treating nonces as hex:

```php
$iv = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM); // raw 12 bytes
$ct = $key->encrypt($iv, $plain);          // not bin2hex($iv)
```

FastAdmin: set `'key_encoding' => 'BASE64'` on profiles and store Base64 of raw keys in `.env`.

## Enable SM9 (1.3.1, opt-in)

```bash
cargo build -p xhsm --release --features sm9
```

```php
$pair = Xhsm\Sm9::generateSignMasterKeyPair();
$usk = $pair->getPrivateKey()->extractSignUserKey('alice@example.com');
$sig = $usk->sign('hello', $pair->getPublicKey());
$ok  = $pair->getPublicKey()->verify('alice@example.com', 'hello', $sig);
```

Full backlog: [`design-v1.1.md`](./design-v1.1.md).
