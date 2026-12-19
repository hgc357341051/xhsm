# Migrating 1.0 / 1.1 → … / 1.8.x / 1.9.x

Defaults: signatures DER×HEX / LowS；**ciphertext Wire BINARY**（≥1.9）/ GCM. Additive except noted breaks.
**1.4.0** breaks Rust combinatorial SM2 free fns (`sign_with_id_and_policy`, …); PHP options arrays unchanged.
**1.5.0** breaks Rust batch short signatures / removes `decrypt_auto` / soft-deprecates `Format`; PHP options arrays unchanged.
**1.6.0** breaks Rust `Sm2Engine` / removes `Format`; PHP/JS reject legacy `fmt`/`format` (use `sig`+`wire`).
**1.7.0** soft-breaks PHP crypto options (unknown keys reject); Rust can compile out libsm via `--no-default-features --features engine-rustcrypto`.
**1.8.0** breaks PHP: `allow_hex_keys` default `0`; SM4 IV is raw binary (not hex).
**1.9.0** breaks PHP: ciphertext default BINARY; hard-remove `fromHex`/`toHex`/HEX CTR/`Sm3Hasher::__construct`; verify bad wire → `false`; `Encoding::BASE64`.

**1.9.1** softens DoS gates (may reject previously-accepted huge batches): `MAX_BATCH_BYTES` 16 MiB; PHP `verifyMany` now enforces batch caps; optional `xhsm.max_batch`; additive `wipe()`.

| Topic | Change |
|-------|--------|
| 1.1 Wire | Optional `wire => BINARY` / `BASE64_URL`; SM4/SM2-PKE ciphertext `wire` |
| Export | Prefer `$key->export(Encoding::BINARY)` or `BASE64`; HEX needs `allow_hex_keys=1` |
| HEX gate | **Default `allow_hex_keys=0`** (≥1.8.0). Set `=1` in `php.ini` (SYSTEM) only for legacy HEX bootstrap |
| IV | **Raw binary** from `Sm4::nonce` / `generateIv` (≥1.8.0); pass directly to encrypt/decrypt/streams |
| Prod keys | `Encoding::BASE64` or file BINARY（≥1.9 一等公民） |
| Cipher wire | **Default BINARY** for SM4 / SM2-PKE / SM9（≥1.9）；签名仍 DER×HEX |
| Zend scrub | Optional `xhsm.scrub_zend_strings=1` — experimental; often no-op under COW |
| Profile | Unknown keys / wrong-typed values throw; `kind` ≡ `alg`; **no** `format`/`fmt`; optional `key_encoding`, PKE `c1Prefix` |
| Options | Wrong-typed **and unknown** keys rejected; `sig`+`wire` only; `user_id` ≡ `userId`; AAD binary-safe |
| Decrypt | Core + PHP blur → `Auth` / `ERR_AUTH`；PKE accepts optional leading `04` C1 |
| Verify | Bad wire → `false`（≥1.9；无 Decode 预言机） |
| Public key | Off-curve / malformed points rejected at **import** |
| HMAC | Prefer `Sm3::hmacVerify`；另有 `hashBinary` / `hmacBinary`（≥1.9） |
| JS | `{ sig, wire }` only (defaults DER×HEX); **LowS**；坏 wire → `false`（≥1.9）；peer `sm-crypto` ^0.5 |
| Examples | `_shared` 直接 `Encoding::BASE64` |
| Backends | `engine-libsm` default on；`engine-rustcrypto` default off |
| Version | `xhsm_version()` → **1.9.1** |
| SM9 | Still **off** unless `--features sm9`. In-memory；`Encoding::BASE64`；密文默认 BINARY |
| 1.3.3–1.8 | 见历史条目；GCM encrypt stream；batch；caps；HEX deny；binary IV |
| 1.9.0 ergonomics | `Sm4Key::generate` / `seal`/`unseal`；`Codec::encodeWire`/`packIvCt`；硬删 HEX 壳 |

### PHP 1.8 → 1.9

| 1.8 | 1.9 |
|-----|-----|
| SM4 / SM2-PKE / SM9 密文默认 `wire=HEX` | 默认 **`BINARY`** |
| `fromHex` / `toHex` / HEX `Sm4::ctrStream` / `Sm4Ctr::fromHex` / 裸 `Sm3Hasher` | **硬删** |
| 密钥仅 HEX\|BINARY；BASE64 靠 userland decode | **`Encoding::BASE64`** |
| 验签坏 wire → 抛 Decode/Format | → **`false`** |
| 无 `Sm4Key::generate` / `seal` | 有 `generate` + `seal`/`unseal` |
| `Wire::BASE64` 实际常量名 `BASE_64` | 常量名 **`BASE64`** |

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
// Base64 env（≥1.9 Encoding::BASE64）
$sk = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BASE64, getenv('XHSM_SK'));
// or file:
$sk = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BINARY, file_get_contents('/run/secrets/xhsm_sk'));
```

3. **SM4 IV** — stop treating nonces as hex:

```php
$iv = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM); // raw 12 bytes
$ct = $key->encrypt($iv, $plain);          // default BINARY ciphertext (≥1.9)
// legacy hex ciphertext: ['wire' => Xhsm\Wire::HEX]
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
