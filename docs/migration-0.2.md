# Migrating to xhsm 0.2

xhsm **0.2.0 is a breaking release**. There is no `V2\` dual-track.

## Deleted APIs

| Removed | Replacement |
| --- | --- |
| `Xhsm\Signature::*` (incl. `register`) | `Xhsm\Sm2::sign` / `verify` + `Xhsm\Format::*` |
| `Xhsm\Scenario\*` | Same — pick a Format explicitly |
| Default `Xhsm\Sm9` | Cargo feature `sm9` (off by default; **1.3.1** ships in-memory libsmx path — still opt-in) |
| ThinkPHP Wrapper / dead config | Optional `examples/thinkphp/` (later); call extension directly |

### Format mapping (old Scenario / Signature versions)

| Old | New |
| --- | --- |
| s2 / Finance / Government | `Xhsm\Format::DER_HEX` |
| s3 / Payment / Uniapp | `Xhsm\Format::RAW_HEX` |
| s4 / MiniProgram | `Xhsm\Format::DER_BASE64` |
| Web | `Xhsm\Format::RAW_BASE64` |

## Binary-first data contract

| Kind | 0.2 rule |
| --- | --- |
| Business data (plaintext, sign input, AAD) | **PHP binary string** (not hex) |
| Keys / IV | hex (Codec helpers available) |
| Ciphertext / signature / digest return | hex (or Base64 per Format) |
| Decrypt return | **always binary** |

### Before (0.1 SM2)

```php
$data = bin2hex('hello');
$ct = Xhsm\Sm2::encrypt($pk, $data);
$ptHex = Xhsm\Sm2::decrypt($sk, $ct);
echo hex2bin($ptHex);
```

### After (0.2)

```php
$ct = Xhsm\Sm2::encrypt($pk, 'hello');           // binary in
$pt = Xhsm\Sm2::decrypt($sk, $ct);               // binary out
echo $pt;

$sig = Xhsm\Sm2::sign($sk, 'hello', Xhsm\Format::DER_HEX);
$ok  = Xhsm\Sm2::verify($pk, 'hello', $sig, Xhsm\Format::DER_HEX);
```

## Errors

- Every business error has a non-zero code (`Xhsm\Exception::ERR_*`).
- New: `ERR_AUTH` (1007) for GCM tag / SM2 C3 integrity failures.
- CBC/ECB decrypt failures use a **blurred** message (no padding oracle detail).

## SM4 policy

- **ECB** requires `allowInsecureEcb: true` (explicit opt-in). Cargo feature `ecb` alone is **not** enough (≥1.3.2).
- Prefer CBC / GCM. Use `Xhsm\Sm4::generateIv($mode)` for IV/nonce.
- GCM auth failure → `ERR_AUTH`.

## SM2 correctness fixes (silent behavior change)

- Short / corrupt ciphertext no longer panics the PHP worker.
- C3 integrity is checked; tampering → `ERR_AUTH`.
- Leading `0x00` bytes in plaintext are preserved.
- Keys validated before use; compressed public keys rejected.
- Custom `userId` is real via `signWithId` / `verifyWithId` (default remains `1234567812345678`).

## Build layout

```text
crates/xhsm-core/   # pure Rust, `cargo test -p xhsm-core`
crates/xhsm/        # path: crates/xhsm-php — PHP cdylib
```

```bash
cargo build -p xhsm --release
php -d extension=./target/release/libxhsm.so -r 'echo xhsm_version();'
```

## PHP versions

Floor **8.1**; CI target **8.1–8.4** (matrix lands with Phase 5 workflow work).

## Frameworks

No official Laravel/Symfony/Yii/Hyperf/webman Composer packages. Use static `Xhsm\*` calls or copy thin helpers from `examples/` (including **webman**).

The Composer package `xhsm/thinkphp` under `php/` is **removed** in 0.2 — use `examples/thinkphp/` instead.
