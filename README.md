# xhsm

基于 Rust + [ext-php-rs](https://github.com/davidcole1340/ext-php-rs) 的 PHP 扩展，提供 **SM2 / SM3 / SM4**（纯 Rust，运行时不链接系统 OpenSSL）。可选 **SM9** 通过 Cargo feature `sm9` 启用（默认 **关闭**）。

**1.8** 以密钥为中心、Binary 优先：不透明密钥句柄、`Sig` × `Wire`、显式 `export`、**HEX 密钥默认拒绝**、**SM4 IV 原始二进制**、加固的 Profile、SM4-CTR / GCM 加密流、SM2 批量签名/验签、opts-first Rust SM2 API、共享 PKE wire、SM4/PKE/SM3 体积上限、可插拔 SM2 后端（`engine-libsm` 默认开 / `engine-rustcrypto` 可 compile-out libsm）、可选 SM9（内存密钥，`sm9`）、`xhsm-verify` Sig×Wire。详见 [`docs/design-v1.1.md`](docs/design-v1.1.md)、[`docs/migration-v1.1.md`](docs/migration-v1.1.md)。

## 环境要求

- PHP **8.1–8.4**（最低 8.1；`PATH` 上需有 `php-config`）
- Rust 工具链（`cargo`）
- libclang（供 ext-php-rs bindgen）

## 构建

```bash
cargo build -p xhsm --release
# Linux: target/release/libxhsm.so
```

```bash
php -d extension=./target/release/libxhsm.so -r 'echo xhsm_version();'
# 1.8.0
```

可选 SM9：

```bash
cargo build -p xhsm --release --features sm9
php -d extension=./target/release/libxhsm.so tests/php/smoke_sm9.php
```

仅 RustCrypto、不链接 libsm：

```bash
cargo test -p xhsm-core --no-default-features --features engine-rustcrypto
```

工作区 crate：

| Crate | 职责 |
| --- | --- |
| `xhsm-core` | 纯 Rust 原语（`cargo test -p xhsm-core`） |
| `xhsm`（`crates/xhsm-php`） | 薄 PHP cdylib |

Cargo features：`engine-libsm`（**默认开**）、`engine-rustcrypto`（默认 **关**；可与默认并存，或 `--no-default-features` 单独启用）。另有默认关闭的：`sm9`（内存 SM9，经 libsmx）。SM4-GCM 始终编译（手写实现 + KAT 锁定）。SM4-ECB 须显式 `allow_insecure_ecb`。

## 快速开始（密钥中心）

```php
<?php
$pair = Xhsm\Sm2::generateKeyPair();
$sk = $pair->getPrivateKey();
$pk = $pair->getPublicKey();

$sig = $sk->sign('hello'); // 默认 Sig::DER × Wire::HEX，LowS
$ok  = $pk->verify('hello', $sig);

$ct = $pk->encrypt("\x00binary");
$pt = $sk->decrypt($ct);

echo Xhsm\Sm3::hash('abc');

$key = Xhsm\Sm4Key::import('BINARY', $keyBin); // 默认禁止 HEX；需 HEX 时 ini 设 allow_hex_keys=1
$iv  = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);   // 原始 12 字节
$ct  = $key->encrypt($iv, 'payload');           // 默认 GCM；密文 wire 仍默认 Hex
$pt  = $key->decrypt($iv, $ct);
```

默认已拒绝 HEX 密钥；遗留 HEX 引导请在 `php.ini` 设 `xhsm.allow_hex_keys=1` — 见 [`docs/migration-v1.1.md`](docs/migration-v1.1.md)。

IDE stubs：[`stubs/xhsm.php`](stubs/xhsm.php)。

## 公共 API（1.8）

`Xhsm\Sm2`（常量 + `generateKeyPair`）、`Sm2KeyPair`、`Sm2PrivateKey`（`sign` / `signMany`）、`Sm2PublicKey`（`verify` / `verifyMany`）、`Sm4Key`（`ctrStream` / `gcmEncryptStream`）、`Sm3`、`Sm3Hasher`、`Sm4`（常量 + `generateIv`/`nonce`/`ctrStream`）、`Sm4Ctr`、`Sm4Gcm`、`Sig`、`Wire`、`Encoding`、`Profile`（`alg`/`get`/`getBool`）、`Codec`（含 Base64URL）、`Exception`、`xhsm_version()`。

**Feature `sm9`：** `Xhsm\Sm9`、`Sm9SignMasterKeyPair` / `Sm9EncMasterKeyPair`、`Sm9MasterPrivateKey`、`Sm9SignMasterPublicKey` / `Sm9EncMasterPublicKey`、`Sm9UserSignPrivateKey` / `Sm9UserEncPrivateKey`。

**自 1.0 起已移除：** 静态 hex `Sm2::sign` / `Sm4::encrypt`、`Format::*`、Scenario / Signature。

| 约定 | 规则 |
| --- | --- |
| 业务数据 | PHP 二进制字符串 |
| 密钥导入 | 优先 `import('BINARY', …)`；HEX/`fromHex` 受 `xhsm.allow_hex_keys` 约束 |
| 密文 / 签名 / 摘要 | Wire 编码（默认 hex） |
| 解密 | 返回二进制明文 |
| 验签失败 | `false`；认证失败 → `ERR_AUTH` |
| 选项数组 | 未知键拒绝（与 Profile 一致）；错类型拒绝 |

SM4-ECB 需在 options / Profile 中显式 `allowInsecureEcb=true`。

## 框架

无官方 Laravel / Symfony / Yii / Hyperf / **webman** / ThinkPHP Composer SDK。请直接调用扩展；薄封装见 [`examples/`](examples/)。

## CI

- **PR / main：** [`.github/workflows/pr.yml`](.github/workflows/pr.yml) — `cargo test`/`fmt`/`clippy`（含 RC-only）+ Linux PHP **8.1–8.4** smoke
