# xhsm

Rust + [ext-php-rs](https://github.com/phper-framework/ext-php-rs) PHP extension for **SM2 / SM3 / SM4** (pure Rust; no runtime link to system OpenSSL).

**Version 0.2** is a breaking redesign: Binary-first API, deleted `Signature` / `Scenario`, SM9 off by default. See [`docs/migration-0.2.md`](docs/migration-0.2.md).

**v1 direction (design review):** key-centric opaque handles, orthogonal Sig×Wire, Profile as first-class config — [`docs/design-v1.md`](docs/design-v1.md).

## Requirements

- PHP **8.1–8.4** (floor 8.1; `php-config` on `PATH`)
- Rust toolchain (`cargo`)
- libclang (for ext-php-rs bindgen)

## Build

```bash
cargo build -p xhsm --release
# Linux: target/release/libxhsm.so
```

```bash
php -d extension=./target/release/libxhsm.so -r 'echo xhsm_version();'
# 0.2.7
```

Workspace crates:

| Crate | Role |
| --- | --- |
| `xhsm-core` | Pure Rust primitives (`cargo test -p xhsm-core`) |
| `xhsm` (`crates/xhsm-php`) | Thin PHP cdylib |

Cargo features (default **off**): `sm9`, `ecb`. `sm4-gcm` is a no-op alias (GCM is always built).

## Quick start (Binary-first)

```php
<?php
$pair = Xhsm\Sm2::generateKeyPair();
$sk = $pair['private_key']; // hex
$pk = $pair['public_key'];  // hex with 04

$sig = Xhsm\Sm2::sign($sk, 'hello', Xhsm\Format::DER_HEX);
$ok  = Xhsm\Sm2::verify($pk, 'hello', $sig, Xhsm\Format::DER_HEX);

$ct = Xhsm\Sm2::encrypt($pk, "\x00binary"); // binary in → hex ct
$pt = Xhsm\Sm2::decrypt($sk, $ct);          // → binary out

echo Xhsm\Sm3::hash('abc');

$iv = Xhsm\Sm4::generateIv(Xhsm\Sm4::MODE_CBC);
$ct = Xhsm\Sm4::encrypt($keyHex, $iv, 'payload', Xhsm\Sm4::MODE_CBC);
$pt = Xhsm\Sm4::decrypt($keyHex, $iv, $ct, Xhsm\Sm4::MODE_CBC);
```

IDE stubs: [`stubs/xhsm.php`](stubs/xhsm.php) (`Sm4::MODE_*`, `Sm2::CIPHER_*`, `@throws`).

## Public API (0.2.x)

`Xhsm\Sm2`, `Xhsm\Sm3`, `Xhsm\Sm4`, `Xhsm\Format`, `Xhsm\Codec`, `Xhsm\Exception`, `xhsm_version()`.

**Not registered:** `Signature`, `Scenario\*`, default `Sm9`.

| Contract | Rule |
| --- | --- |
| Business data | PHP binary strings |
| Keys / IV | hex |
| Ciphertext / sig / digest | hex (or Format Base64) |
| Decrypt | binary |

SM4-ECB requires `allowInsecureEcb=true`. Auth failures use `Exception::ERR_AUTH`.

## Frameworks

No official Laravel / Symfony / Yii / Hyperf / **webman** / ThinkPHP Composer SDK. Call the extension directly; thin helpers under [`examples/`](examples/). The old `php/` (`xhsm/thinkphp`) package is removed.

xhsm is **not** a drop-in for `openssl` / `sodium` for Chinese algorithms.

## CI

- **PR / main:** [`.github/workflows/pr.yml`](.github/workflows/pr.yml) — `cargo test`/`fmt`/`clippy` + Linux PHP **8.1–8.4** smoke
- **Tags `v*`:** full multi-OS release build ([`build-rust.yml`](.github/workflows/build-rust.yml))

## Docs

- [Migration 0.2](docs/migration-0.2.md)
- [Interop](docs/interop.md)
- [Threat model](docs/threat-model.md)

## License

MIT — see [LICENSE](LICENSE).
