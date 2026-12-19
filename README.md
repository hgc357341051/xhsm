# xhsm 使用说明书

PHP 扩展（Rust 实现）：**SM2 / SM3 / SM4**，运行时不链接系统 OpenSSL。可选 **SM9**（Cargo feature `sm9`，默认关）。前端验签见 `js/xhsm-verify`。

当前版本：**1.9.1**。设计说明与威胁模型见 [`docs/`](docs/)。IDE 补全：[`stubs/xhsm.php`](stubs/xhsm.php)。

---

## 1. 安装与加载

### 环境

- PHP **8.1–8.4**（需 `php-config`）
- Rust 工具链（`cargo`；构建 ext-php-rs 时建议较新的 stable）
- libclang（bindgen）

### 编译

```bash
cargo build -p xhsm --release
# Linux: target/release/libxhsm.so
```

```bash
php -d extension=./target/release/libxhsm.so -r 'echo xhsm_version();'
# 1.9.1
```

可选 SM9：

```bash
cargo build -p xhsm --release --features sm9
```

仅 RustCrypto、不链接 libsm：

```bash
cargo test -p xhsm-core --no-default-features --features engine-rustcrypto
```

工作区：`xhsm-core`（纯 Rust）+ `xhsm`（`crates/xhsm-php`，cdylib）。

Cargo features：`engine-libsm`（默认开）、`engine-rustcrypto`（默认关）、`sm9`（默认关）。SM4-GCM 始终编译。SM4-ECB 须 `allowInsecureEcb`。

---

## 2. php.ini

| 项 | 默认 | 说明 |
| --- | --- | --- |
| `xhsm.allow_hex_keys` | `0` | `0` 时拒绝 `import/export(Encoding::HEX)`。生产保持 `0`。 |
| `xhsm.scrub_zend_strings` | `0` | 实验性：拷贝密钥后尝试擦 Zend 字符串；COW 下常无效。 |
| `xhsm.max_batch` | `10000` | `signMany`/`verifyMany` 条数上限（SYSTEM）。可在 php-fpm pool 用 `php_admin_value` **调低**；不能超过编译期 10000。 |

```ini
; php.ini（SYSTEM）
extension=xhsm
xhsm.allow_hex_keys = 0
; xhsm.scrub_zend_strings = 1
; xhsm.max_batch = 1024
```

php-fpm pool（以 `www` 运行时示例）：

```ini
; /etc/php/*/fpm/pool.d/www.conf
user = www
group = www
php_admin_value[xhsm.allow_hex_keys] = 0
php_admin_value[xhsm.max_batch] = 1024
; php_admin_value[xhsm.scrub_zend_strings] = 1
```

---

## 3. 快速配方

### 3.1 SM2 签名 / 验签（默认 DER×HEX，LowS）

```php
$pair = Xhsm\Sm2::generateKeyPair();
$sk = $pair->getPrivateKey();
$pk = $pair->getPublicKey();

$sig = $sk->sign($body);               // Sig::DER × Wire::HEX，LowS
$ok  = $pk->verify($body, $sig);       // 坏 wire → false（不抛）

// 小程序常见：DER × Base64
$sig = $sk->sign($body, ['sig' => Xhsm\Sig::DER, 'wire' => Xhsm\Wire::BASE64]);
```

批量：`$sk->signMany($msgs)` / `$pk->verifyMany($msgs, $sigs)`（条数 ≤ `xhsm.max_batch`，默认 10_000；总消息字节 ≤ 16 MiB）。

### 3.2 SM2 加解密（密文默认 Wire::BINARY）

```php
$ct = $pk->encrypt($plain);            // 默认 C1C3C2 × BINARY
$pt = $sk->decrypt($ct);               // 明文始终 binary；失败 → ERR_AUTH

// 给 GmSSL / 通缩：加密时加 04 前缀 C1
$ct = $pk->encrypt($plain, ['c1Prefix' => true]);
```

### 3.3 SM4-GCM（推荐）

```php
$key = Xhsm\Sm4Key::generate();        // 或 import(BINARY|BASE64, …)
$iv  = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM); // 原始 12 字节，勿 bin2hex
$ct  = $key->encrypt($iv, $plain);     // 默认 GCM × BINARY（CT‖tag）
$pt  = $key->decrypt($iv, $ct);

// 单 blob 存贮：IV ‖ CT
$blob = $key->seal($plain);
$pt   = $key->unseal($blob);
```

### 3.4 SM4 流式（大文件加密）

```php
$iv = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
$g  = $key->gcmEncryptStream($iv, $aad); // AAD 在打开时固定
$out = $g->update($chunk1) . $g->update($chunk2);
$tag = $g->finalize();                   // 16 字节
$wire = $out . $tag;                     // 一次性 decrypt
$pt = $key->decrypt($iv, $wire, ['aad' => $aad, 'wire' => Xhsm\Wire::BINARY]);
```

CTR：`$key->ctrStream($iv)`（加解密对称）。无 GCM 解密流（tag 在末尾，刻意一次性）。

### 3.5 SM3

```php
$hex = Xhsm\Sm3::hash($data);          // 小写 hex
$bin = Xhsm\Sm3::hashBinary($data);    // 32 字节
$mac = Xhsm\Sm3::hmac($key, $data);
Xhsm\Sm3::hmacVerify($key, $data, $mac); // 定宽；坏形态 → false

$h = Xhsm\Sm3::hasher();
$h->update($part1);
$h->update($part2);
$digest = $h->digest();                // 或 digestBinary()
```

### 3.6 前端验签（xhsm-verify）

```bash
npm install xhsm-verify sm-crypto
```

```js
const { verifySignature } = require('xhsm-verify/web');
const ok = verifySignature(msg, sig, publicKeyHex, {
  sig: 'DER', wire: 'HEX', policy: 'LOW_S'
});
```

小程序入口：`xhsm-verify/miniprogram` + `miniprogram-sm-crypto`。默认与 PHP 一致：DER×HEX、LowS。坏 wire → `false`。

---

## 4. 密钥生命周期

| 步骤 | 做法 |
| --- | --- |
| 生成 | SM2：`Sm2::generateKeyPair()`；SM4：`Sm4Key::generate()` |
| 持久化 | `export(Encoding::BINARY)` 写文件，或 `export(Encoding::BASE64)` 进 env |
| 加载 | `import(Encoding::BINARY, file_get_contents(...))` 或 `import(Encoding::BASE64, getenv(...))`（走 PHP 流 → 尊重 `open_basedir`；勿在 Rust 侧直读路径） |
| 请求结束 | `$sk->wipe()` / `$key->wipe()` 尽早擦除（FPM worker 复用前）；再 `unset` |
| HEX 遗留 | 临时 `xhsm.allow_hex_keys=1`，`import(HEX,…)->export(BINARY|BASE64)`，再关掉 HEX |
| 禁止 | 不要 `serialize` 句柄；不要把密钥放 session/APCu；不要把密钥 hex 当缓存键；`__toString` / `__debugInfo` 已脱敏 |

```php
// 生产：BASE64 env
$sk = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BASE64, getenv('XHSM_SK'));
$key = Xhsm\Sm4Key::import(Xhsm\Encoding::BASE64, getenv('XHSM_SM4'));

// 或文件 BINARY（open_basedir 内）
$sk = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BINARY, file_get_contents('/run/secrets/xhsm_sk'));

// 请求末尾（www / php-fpm）
$sk->wipe();
$key->wipe();
```

`Encoding`：`HEX`（需 ini）| `BINARY` | `BASE64`（标准 Base64 编码的原始密钥字节）。

---

## 5. Wire / Sig 约定

| 数据 | 默认 | 可选 |
| --- | --- | --- |
| SM2 签名 | `sig=DER` × `wire=HEX` | RAW；HEX / BASE64 / BASE64URL / BINARY |
| SM2-PKE / SM4 / SM9 密文 | `wire=BINARY`（≥1.9） | HEX / BASE64 / BASE64URL |
| SM4 IV | **始终原始二进制**（≥1.8） | — |
| SM3 摘要 | 小写 hex（`hash`）或 binary（`hashBinary`） | 无 Wire 选项 |
| 解密明文 | 始终 binary | — |

业务数据（明文、签名消息、AAD）直接传 PHP 二进制字符串，**不要**先 `bin2hex`。

旧 Scenario / `Format` / `fmt` 已删除；只写 `sig` + `wire`。映射见 [`docs/interop.md`](docs/interop.md)。

---

## 6. SM9（可选）

```bash
cargo build -p xhsm --release --features sm9
```

```php
$pair = Xhsm\Sm9::generateSignMasterKeyPair();
$usk = $pair->getPrivateKey()->extractSignUserKey('alice@example.com');
$sig = $usk->sign('hello', $pair->getPublicKey());
$ok  = $pair->getPublicKey()->verify('alice@example.com', 'hello', $sig);
```

内存密钥；用 `export(BINARY|BASE64)` 自管持久化。无 PEM / 临时文件路径。未开 feature 时类不存在。

---

## 7. 与 GmSSL 互通（要点）

- xhsm SM2-PKE：C1 为 **64 字节** `X‖Y`（无 `04`）。
- GmSSL / 通缩常为 **65 字节** `04‖X‖Y`：加密设 `c1Prefix => true`；解密自动 dual-try。
- 细节与向量：[`docs/interop.md`](docs/interop.md)。

---

## 8. 从 HEX 迁出（≥1.8 / 1.9）

1. 一次性（临时 `allow_hex_keys=1`）：

```php
$bin = Xhsm\Sm2PrivateKey::import('HEX', $legacyHex)->export('BINARY');
// 写入文件，或 base64_encode($bin) 写入 env
```

2. 运行时保持 `allow_hex_keys=0`，用 BINARY / BASE64。

3. SM4 IV：`nonce` / `generateIv` 已是原始字节；不要再当 hex 字符串传给 `encrypt`。

4. **1.9 密文默认 BINARY**：若下游仍要 hex 密文，显式 `'wire' => Wire::HEX`。签名默认仍为 DER×HEX。

5. 已删除：`fromHex` / `toHex` / `Sm4::ctrStream(hex)` / `Sm4Ctr::fromHex` / 裸 `new Sm3Hasher`。请用 `import` / `export` / `Sm4Key::ctrStream` / `Sm3::hasher()`。

完整迁移表：[`docs/migration-v1.1.md`](docs/migration-v1.1.md)。

---

## 9. 安全清单

- [ ] `xhsm.allow_hex_keys=0`；密钥用 BINARY 文件或 BASE64 env
- [ ] SM4 默认 GCM；ECB 仅在明确 `allowInsecureEcb` 时
- [ ] IV/nonce 每次新生成；GCM 12 字节；勿复用
- [ ] 验签 / HMAC 用库 API（`verify` / `hmacVerify`），勿字符串 `==`
- [ ] 捕获解密异常时只处理 `ERR_AUTH`，勿根据消息区分 padding / wire
- [ ] 空 `userId` 会被拒绝；省略则用国密默认 ID
- [ ] 注意上限：SM4 一次性 16 MiB、流 256 MiB；SM2/SM9 明文 1 MiB；SM3 输入 256 MiB；batch ≤ `xhsm.max_batch`（默认 10_000）且总消息 ≤ 16 MiB
- [ ] php-fpm：`user=www`；密钥文件仅 www 可读；`php_admin_value[xhsm.allow_hex_keys]=0`；按需降低 `xhsm.max_batch`
- [ ] 请求结束对密钥句柄调用 `wipe()`；勿把句柄放 session / 静态全局跨请求复用
- [ ] 密钥文件用 `file_get_contents`（尊重 `open_basedir`）；扩展不提供绕过 basedir 的路径 API
- [ ] 不要恢复 Scenario / 伪反调试；保持 thin API

威胁模型：[`docs/threat-model.md`](docs/threat-model.md)。

---

## 10. 公共 API（1.9.1）

`Xhsm\Sm2`、`Sm2KeyPair`、`Sm2PrivateKey`（`sign` / `signMany` / `wipe`）、`Sm2PublicKey`（`verify` / `verifyMany` / `wipe`）、`Sm4Key`（`generate` / `seal` / `unseal` / `wipe` / `ctrStream` / `gcmEncryptStream`）、`Sm3`（含 `hashBinary` / `hmacBinary`）、`Sm3Hasher`、`Sm4`（`generateIv` / `nonce`）、`Sm4Ctr`、`Sm4Gcm`、`Sig`、`Wire`、`Encoding`（含 `BASE64`）、`Profile`、`Codec`（含 `encodeWire` / `packIvCt`）、`Exception`、`xhsm_version()`。

**Feature `sm9`：** `Sm9` 与各类 master/user 密钥句柄。

**已移除：** 静态 hex API、`Format`、Scenario、`fromHex`/`toHex`、HEX 流式构造、裸 `Sm3Hasher::__construct`。

异常码：`ERR_INVALID_FORMAT` … `ERR_AUTH`（见 stubs）。

示例目录：[`examples/`](examples/)（含 `_shared`、FastAdmin、Laravel 等）。

许可：[MIT](LICENSE)。
