# xhsm

Rust + [ext-php-rs](https://github.com/davidcole1340/ext-php-rs) PHP extension for **SM2 / SM3 / SM4** (pure Rust; no runtime link to system OpenSSL). Optional **SM9** via Cargo feature `sm9` (default **off**).

**Version 1.5** is key-centric Binary-first: opaque keys, `Sig` × `Wire`, explicit `export`, hardened Profile, SM4-CTR / GCM encrypt streaming, SM2 batch sign/verify, opts-first Rust SM2 API, shared PKE wire, SM4/PKE size caps, pluggable SM2 backends (`engine-libsm` default / `engine-rustcrypto` off), optional SM9 (in-memory, feature `sm9`), `xhsm-verify` Sig×Wire. See [`docs/design-v1.1.md`](docs/design-v1.1.md), [`docs/migration-v1.1.md`](docs/migration-v1.1.md).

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
# 1.5.0
```

Optional SM9:

```bash
cargo build -p xhsm --release --features sm9
php -d extension=./target/release/libxhsm.so tests/php/smoke_sm9.php
```

Workspace crates:

| Crate | Role |
| --- | --- |
| `xhsm-core` | Pure Rust primitives (`cargo test -p xhsm-core`) |
| `xhsm` (`crates/xhsm-php`) | Thin PHP cdylib |

Cargo features: `engine-libsm` (**default on**), `engine-rustcrypto` (default **off**, Rust `Sm2Engine` only). Also default-off: `sm9` (in-memory SM9 via libsmx), `ecb`. `sm4-gcm` is a no-op alias (GCM is always built; hand-rolled + KAT-locked).

## Quick start (key-centric)

```php
<?php
$pair = Xhsm\Sm2::generateKeyPair();
$sk = $pair->getPrivateKey();
$pk = $pair->getPublicKey();

$sig = $sk->sign('hello'); // default Sig::DER × Wire::HEX, LowS
$ok  = $pk->verify('hello', $sig);

$ct = $pk->encrypt("\x00binary");
$pt = $sk->decrypt($ct);

echo Xhsm\Sm3::hash('abc');

$key = Xhsm\Sm4Key::import('BINARY', $keyBin); // prefer BINARY; HEX needs allow_hex_keys=1
$iv  = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
$ct  = $key->encrypt($iv, 'payload');           // default GCM
$pt  = $key->decrypt($iv, $ct);
```

Hardened prod: `xhsm.allow_hex_keys=0` + Base64/file BINARY bootstrap — see [`docs/migration-v1.1.md`](docs/migration-v1.1.md).

IDE stubs: [`stubs/xhsm.php`](stubs/xhsm.php).

## Public API (1.5)

`Xhsm\Sm2` (constants + `generateKeyPair`), `Sm2KeyPair`, `Sm2PrivateKey` (`sign` / `signMany`), `Sm2PublicKey` (`verify` / `verifyMany`), `Sm4Key` (`ctrStream` / `gcmEncryptStream`), `Sm3`, `Sm3Hasher`, `Sm4` (constants + `generateIv`/`nonce`/`ctrStream`), `Sm4Ctr`, `Sm4Gcm`, `Sig`, `Wire`, `Encoding`, `Profile` (`alg`/`get`/`getBool`), `Codec`, `Exception`, `xhsm_version()`.

**Feature `sm9`:** `Xhsm\Sm9`, `Sm9SignMasterKeyPair` / `Sm9EncMasterKeyPair`, `Sm9MasterPrivateKey`, `Sm9SignMasterPublicKey` / `Sm9EncMasterPublicKey`, `Sm9UserSignPrivateKey` / `Sm9UserEncPrivateKey`.

**Removed (since 1.0):** static hex `Sm2::sign` / `Sm4::encrypt`, `Format::*`, Scenario / Signature.

| Contract | Rule |
| --- | --- |
| Business data | PHP binary strings |
| Key import | Prefer `import('BINARY', …)`; HEX/`fromHex` gated by `xhsm.allow_hex_keys` |
| Ciphertext / sig / digest | Wire encoding (default hex) |
| Decrypt | binary |
| Verify fail | `false`; auth fail → `ERR_AUTH` |

SM4-ECB requires `allowInsecureEcb=true` in options / Profile.

## Frameworks

No official Laravel / Symfony / Yii / Hyperf / **webman** / ThinkPHP Composer SDK. Call the extension directly; thin helpers under [`examples/`](examples/).

## CI

- **PR / main:** [`.github/workflows/pr.yml`](.github/workflows/pr.yml) — `cargo test`/`fmt`/`clippy` + Linux PHP **8.1–8.4** smoke
