# xhsm 使用说明书

PHP 扩展（Rust 实现）：**SM2 / SM3 / SM4** 国密能力，运行时**不**链接系统 OpenSSL。可选 **SM9**（Cargo feature `sm9`，默认关）。前端 SM2 验签见 [`js/xhsm-verify`](js/xhsm-verify)。

| 项 | 值 |
| --- | --- |
| 当前版本 | **1.9.1**（`xhsm_version()`） |
| PHP | **8.1–8.4**（CI）；需 `php-config` |
| IDE 补全 | [`stubs/xhsm.php`](stubs/xhsm.php)（运行时由扩展提供符号） |
| 设计 / 威胁模型 / 互通 | [`docs/`](docs/) |
| 示例 | [`examples/`](examples/)（thin helpers，无 Packagist 框架 SDK） |
| 许可 | [MIT](LICENSE) |

**1.9.x 要点（务必先读）：**

- 密钥：优先 `Encoding::BINARY` / `Encoding::BASE64`；`xhsm.allow_hex_keys` 默认 **`0`**（拒绝 HEX import/export）
- 密文：SM4 / SM2-PKE / SM9 默认 **`Wire::BINARY`**；签名默认仍 **DER × HEX**、**LowS**
- 已硬删：`fromHex` / `toHex` / HEX 流式构造 / 裸 `new Sm3Hasher`
- 验签坏 wire → **`false`**（不抛）；解密失败模糊为 **`ERR_AUTH`**
- 请求结束对密钥句柄调用 **`wipe()`**（php-fpm / www worker 复用前）

更新日志：[CHANGELOG.md](CHANGELOG.md)。从旧版迁出见 [`docs/migration-v1.1.md`](docs/migration-v1.1.md)。

---

## 目录

1. [简介](#1-简介)
2. [安装与编译](#2-安装与编译)
3. [php.ini 与 php-fpm](#3-phpini-与-php-fpm)
4. [快速上手](#4-快速上手)
5. [密钥生命周期](#5-密钥生命周期)
6. [编码约定（Encoding / Wire / Sig）](#6-编码约定encoding--wire--sig)
7. [批量与流式](#7-批量与流式)
8. [SM9（可选）](#8-sm9可选)
9. [错误、安全与上限](#9-错误安全与上限)
10. [与 GmSSL / 通缩互通](#10-与-gmssl--通缩互通)
11. [前端验签（xhsm-verify）](#11-前端验签xhsm-verify)
12. [公共 API 一览（1.9.1）](#12-公共-api-一览191)
13. [FAQ](#13-faq)

---

## 1. 简介

**xhsm** 把国密运算放进 PHP 扩展边界：密钥以不透明句柄（`Sm2PrivateKey` / `Sm4Key` 等）进入加密入口，业务数据按 **PHP 二进制字符串**传递（可含 `NUL`），不要先 `bin2hex`。

| 算法 | 能力 | 默认习惯 |
| --- | --- | --- |
| **SM2** | 密钥对生成、签名/验签、PKE 加解密、批量签验 | 签名 DER×HEX + LowS；密文 BINARY；C1 = 64B `X‖Y`（无 `04`） |
| **SM3** | 摘要、HMAC、增量 hasher | `hash` → 小写 hex；另有 `*Binary` |
| **SM4** | GCM（默认）/ CBC / CTR / ECB（须显式允许） | IV **始终原始二进制**；密文默认 BINARY；`seal`/`unseal` 打包 `IV‖CT` |
| **SM9** | 标识密码（需 `--features sm9`） | 内存密钥；密文默认 BINARY；未编译时类不存在 |

工作区：

- `xhsm-core`：纯 Rust 引擎与向量
- `xhsm`（`crates/xhsm-php`）：cdylib PHP 扩展

Cargo features：`engine-libsm`（默认开）、`engine-rustcrypto`（默认关）、`sm9`（默认关）。SM4-GCM **始终**编译。SM4-ECB 须 `allowInsecureEcb`。

**不做的事：** 不提供绕过 `open_basedir` 的路径读密钥 API；不恢复 Scenario / 伪反调试；不发布 Laravel 等官方 Composer SDK。

---

## 2. 安装与编译

### 2.1 环境

- PHP **8.1–8.4**，已安装开发头文件与 `php-config`
- Rust 工具链（`cargo`；构建 ext-php-rs 时建议较新的 stable）
- libclang（bindgen）

### 2.2 编译扩展

```bash
cargo build -p xhsm --release
# Linux: target/release/libxhsm.so
```

验证：

```bash
php -d extension=./target/release/libxhsm.so -r 'echo xhsm_version(), PHP_EOL;'
# 期望：1.9.1
```

生产可将 `.so` 拷到扩展目录，并在 `php.ini` / FPM pool 中 `extension=xhsm`（见下节）。

### 2.3 可选：SM9

```bash
cargo build -p xhsm --release --features sm9
```

未开 feature 时 `Xhsm\Sm9` 等类**不存在**（smoke 也会断言缺省构建下无 SM9）。

### 2.4 可选：仅 RustCrypto、不链接 libsm

```bash
cargo test -p xhsm-core --no-default-features --features engine-rustcrypto
# 扩展同理：
# cargo build -p xhsm --release --no-default-features --features engine-rustcrypto
```

SM3/SM4 始终走 RustCrypto crates；`engine-rustcrypto` 不改变 PHP 侧 Wire/默认策略。

### 2.5 Smoke（可选）

```bash
cargo build -p xhsm
php -d extension=./target/debug/libxhsm.so tests/php/smoke.php
# 若开了 sm9：
# php -d extension=./target/debug/libxhsm.so tests/php/smoke_sm9.php
```

---

## 3. php.ini 与 php-fpm

| 项 | 默认 | 说明 |
| --- | --- | --- |
| `xhsm.allow_hex_keys` | `0` | `0` 时拒绝 `import`/`export(Encoding::HEX)`。生产保持 `0`。 |
| `xhsm.scrub_zend_strings` | `0` | 实验性：拷贝密钥后尝试擦 Zend 字符串；COW / interned 下常无效。 |
| `xhsm.max_batch` | `10000` | `signMany` / `verifyMany` 条数上限（**SYSTEM**）。FPM pool 可用 `php_admin_value` **调低**；不能超过编译期上限 10000。 |

```ini
; php.ini（SYSTEM）
extension=xhsm
xhsm.allow_hex_keys = 0
; xhsm.scrub_zend_strings = 1
; xhsm.max_batch = 1024
```

php-fpm pool（以 **www** 用户运行时示例）：

```ini
; /etc/php/*/fpm/pool.d/www.conf
user = www
group = www
php_admin_value[xhsm.allow_hex_keys] = 0
php_admin_value[xhsm.max_batch] = 1024
; php_admin_value[xhsm.scrub_zend_strings] = 1
```

**运维注意：**

- 密钥文件权限仅 `www` 可读；用 `file_get_contents` 加载（尊重 `open_basedir`）
- 不要把密钥句柄放进 session / APCu / 静态全局跨请求复用而不 `wipe`
- 长驻进程（Hyperf / webman / Octane / Swoole）：无进程级 crypto registry；固定密钥可缓存**句柄**，勿用密钥 hex 当缓存键

---

## 4. 快速上手

业务明文、签名消息、AAD 一律传 **二进制字符串**，不要先 `bin2hex`。

### 4.1 SM2 签名 / 验签（默认 DER × HEX，LowS）

```php
$pair = Xhsm\Sm2::generateKeyPair();
$sk = $pair->getPrivateKey();
$pk = $pair->getPublicKey();

$sig = $sk->sign($body);               // Sig::DER × Wire::HEX，LowS
$ok  = $pk->verify($body, $sig);       // 坏 wire / 坏签 → false（不抛）

// 小程序常见：DER × Base64
$sig = $sk->sign($body, [
    'sig'  => Xhsm\Sig::DER,
    'wire' => Xhsm\Wire::BASE64,
]);
$ok = $pk->verify($body, $sig, [
    'sig'  => Xhsm\Sig::DER,
    'wire' => Xhsm\Wire::BASE64,
]);

// 与会输出 high-s 的旧实现对齐时：
$ok = $pk->verify($body, $sig, ['policy' => Xhsm\Sm2::SIG_POLICY_PERMISSIVE]);
```

常用 options：`sig`、`wire`、`policy`（`LOW_S` / `PERMISSIVE`）、`userId`（空字符串会被拒绝；省略则用国密默认 ID）。

**未知 options 键或类型错误 → `ERR_INVALID_PARAM`**（与 Profile 对齐；拼写错误不会静默落到不安全默认）。

旧 Scenario / `Format` / `fmt` 已删除；只写 `sig` + `wire`。

### 4.2 SM2 加解密（密文默认 Wire::BINARY）

```php
$ct = $pk->encrypt($plain);            // 默认 C1C3C2 × BINARY
$pt = $sk->decrypt($ct);               // 明文始终 binary；失败 → ERR_AUTH

// 给 GmSSL / 通缩：加密时给 C1 加 04 前缀
$ct = $pk->encrypt($plain, ['c1Prefix' => true]);

// 仍要 hex 密文时显式指定（≥1.9 默认已不是 HEX）
$ctHex = $pk->encrypt($plain, ['wire' => Xhsm\Wire::HEX]);
```

模式：`mode` = `C1C3C2`（默认）/ `C1C2C3` / `ASN1`（常量见 `Xhsm\Sm2::CIPHER_*`）。  
公钥 import：未压缩点；压缩点拒绝。明文上限 **1 MiB**。

### 4.3 SM4-GCM（推荐）

```php
$key = Xhsm\Sm4Key::generate();        // 或 import(BINARY|BASE64, …)
$iv  = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM); // 原始 12 字节，勿 bin2hex
$ct  = $key->encrypt($iv, $plain);     // 默认 GCM × BINARY（CT‖tag）
$pt  = $key->decrypt($iv, $ct);

// 带 AAD
$ct = $key->encrypt($iv, $plain, ['aad' => $aad]);
$pt = $key->decrypt($iv, $ct, ['aad' => $aad]);

// 单 blob 存贮：IV ‖ CT（默认 GCM × BINARY）
$blob = $key->seal($plain);
$pt   = $key->unseal($blob);
```

| 模式 | IV | 说明 |
| --- | --- | --- |
| **GCM**（默认） | 12B raw | 推荐；wire = `CT‖16B tag` |
| CBC | 16B | padding 失败模糊为 AUTH |
| CTR | 16B | 无完整性；大文件可用流式 |
| ECB | — | 须 `'allowInsecureEcb' => true`；勿用于 API 流量 |

**切勿复用** GCM/CTR nonce。一次性明文/密文/AAD ≤ **16 MiB**（更大请用流式）。

### 4.4 SM3

```php
$hex = Xhsm\Sm3::hash($data);          // 小写 hex（64 字符）
$bin = Xhsm\Sm3::hashBinary($data);    // 32 字节

$mac = Xhsm\Sm3::hmac($key, $data);
Xhsm\Sm3::hmacVerify($key, $data, $mac); // 定宽；坏形态 → false（勿用 ==）

$h = Xhsm\Sm3::hasher();
$h->update($part1);
$h->update($part2);
$digest = $h->digest();                // 或 digestBinary()
```

输入上限 **256 MiB**。摘要**没有** Wire 选项——不要把「明文的 hex 字符串」再拿去 hash，除非业务合同就是如此。

### 4.5 Codec 辅助

```php
$hex = Xhsm\Codec::hexEncode($bin);
$bin = Xhsm\Codec::hexDecode($hex);
$b64 = Xhsm\Codec::base64Encode($bin);
$url = Xhsm\Codec::base64UrlEncode($bin); // 无 pad；解码允许可选 pad

$wired = Xhsm\Codec::encodeWire($bin, Xhsm\Wire::BASE64);
$raw   = Xhsm\Codec::decodeWire($wired, Xhsm\Wire::BASE64);

$blob = Xhsm\Codec::packIvCt($iv, $ct);
[$iv2, $ct2] = Xhsm\Codec::unpackIvCt($blob, Xhsm\Sm4::MODE_GCM); // 或 "12"
```

`seal`/`unseal` 内部即「打包 IV‖CT + 加解密」；裸 `packIvCt` 只做拼接拆分。

---

## 5. 密钥生命周期

| 步骤 | 做法 |
| --- | --- |
| 生成 | SM2：`Sm2::generateKeyPair()`；SM4：`Sm4Key::generate()` |
| 持久化 | `export(Encoding::BINARY)` 写文件，或 `export(Encoding::BASE64)` 进 env |
| 加载 | `import(Encoding::BINARY, file_get_contents(...))` 或 `import(Encoding::BASE64, getenv(...))` |
| 请求结束 | `$sk->wipe()` / `$key->wipe()` 尽早擦除；再 `unset`。wipe 后再 crypto/export → `ERR_INVALID_PARAM` |
| HEX 遗留 | 临时 `xhsm.allow_hex_keys=1`，`import(HEX,…)->export(BINARY\|BASE64)`，再关掉 HEX |
| 禁止 | 不要 `serialize` 句柄；不要把密钥放 session/APCu；不要把密钥 hex 当缓存键；`__toString` / `__debugInfo` 已脱敏 |

```php
// 生产：BASE64 env
$sk = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::BASE64, getenv('XHSM_SK'));
$key = Xhsm\Sm4Key::import(Xhsm\Encoding::BASE64, getenv('XHSM_SM4'));

// 或文件 BINARY（open_basedir 内）
$sk = Xhsm\Sm2PrivateKey::import(
    Xhsm\Encoding::BINARY,
    file_get_contents('/run/secrets/xhsm_sk')
);

try {
    // … 本请求业务 …
} finally {
    $sk->wipe();
    $key->wipe();
}
```

**Encoding：**

| 常量 | 含义 | 生产建议 |
| --- | --- | --- |
| `BINARY` | 原始密钥字节 | 文件 / secret mount |
| `BASE64` | 标准 Base64（raw bytes） | env / 配置中心 |
| `HEX` | hex 文本 | 仅迁移窗口；需 `allow_hex_keys=1` |

材料长度（import 侧）：SM2 私钥 32B；公钥 64B 或 65B（`04‖X‖Y`）；SM4 16B。公钥离曲线 → `ERR_INVALID_KEY`。

框架示例默认 BASE64 引导：[`examples/_shared/XhsmCrypto.php`](examples/_shared/XhsmCrypto.php)。

---

## 6. 编码约定（Encoding / Wire / Sig）

三类概念不要混用：

| 概念 | 用在哪 | 默认（1.9.x） |
| --- | --- | --- |
| **Encoding** | 密钥 `import` / `export` | 你显式选择；生产 BINARY/BASE64 |
| **Wire** | 签名串、密文在 PHP 字符串上的编码 | 签名 HEX；密文 **BINARY** |
| **Sig** | SM2 签名结构 DER 或 RAW（r‖s） | **DER** |

### 6.1 数据面默认

| 数据 | 默认 | 可选 |
| --- | --- | --- |
| SM2 签名 | `sig=DER` × `wire=HEX` | RAW；HEX / BASE64 / BASE64URL / BINARY |
| SM2-PKE / SM4 / SM9 密文 | `wire=BINARY`（≥1.9） | HEX / BASE64 / BASE64URL |
| SM4 IV | **始终原始二进制**（≥1.8） | — |
| SM3 摘要 | 小写 hex 或 binary | 无 Wire |
| 解密明文 | 始终 binary | — |

### 6.2 Sig × Wire 矩阵（SM2 签名）

| Sig \\ Wire | HEX | BASE64 | BASE64URL | BINARY |
| --- | --- | --- | --- | --- |
| **DER** | PHP ✓ · JS ✓（默认） | ✓（小程序常见） | ✓ | ✓ |
| **RAW** | ✓ | ✓ | ✓ | ✓ |

旧 Scenario 名 → 现写法（仅文档对照）：

| 旧称呼 | options |
| --- | --- |
| Finance / Government | `sig=DER, wire=HEX` |
| Payment / Uniapp | `sig=RAW, wire=HEX` |
| MiniProgram | `sig=DER, wire=BASE64` |
| Web | `sig=RAW, wire=BASE64` |

完整矩阵与生态说明：[`docs/interop.md`](docs/interop.md)。

### 6.3 Profile（可选配置快照）

`Xhsm\Profile::fromArray([...])` 做**已校验**的配置快照（不读 env、不自动加载密钥）。未知键 / 错类型抛错。密钥仍须 userland `import`。详见 stubs 与 FastAdmin 示例。

---

## 7. 批量与流式

### 7.1 SM2 批量签验

```php
$sigs = $sk->signMany($msgs);                    // list<string>
$oks  = $pk->verifyMany($msgs, $sigs);           // list<bool>，与 msgs 等长
```

门控（1.9.1）：

| 上限 | 值 |
| --- | --- |
| 条数 | ≤ `xhsm.max_batch`（默认 10000，可调低；硬顶 10000） |
| 总消息字节 | ≤ **16 MiB**（`MAX_BATCH_BYTES`） |
| 单条消息 | ≤ **1 MiB**（与单次 sign/verify 相同） |

超限 → `ERR_INVALID_PARAM`。`verifyMany` 在解码前强制条数门（1.9.1 修复此前逐项绕过）。

### 7.2 SM4 流式（大文件）

**GCM 加密流**（无 GCM 解密流：tag 在末尾，刻意一次性 decrypt）：

```php
$iv = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_GCM);
$g  = $key->gcmEncryptStream($iv, $aad); // AAD 在打开时固定
$out = $g->update($chunk1) . $g->update($chunk2);
$tag = $g->finalize();                   // 16 字节
$wire = $out . $tag;
$pt = $key->decrypt($iv, $wire, [
    'aad'  => $aad,
    'wire' => Xhsm\Wire::BINARY,
]);
```

**CTR 流**（加解密对称，无完整性）：

```php
$iv = Xhsm\Sm4::nonce(Xhsm\Sm4::MODE_CTR);
$s = $key->ctrStream($iv);
$ct = $s->update($chunk1) . $s->update($chunk2);
// 解密：同一 key+iv 再开 ctrStream，对 ct update
```

流式累计上限 **256 MiB**。一次性 API 仍 ≤ 16 MiB。

---

## 8. SM9（可选）

```bash
cargo build -p xhsm --release --features sm9
```

```php
$pair = Xhsm\Sm9::generateSignMasterKeyPair();
$usk = $pair->getPrivateKey()->extractSignUserKey('alice@example.com');
$sig = $usk->sign('hello', $pair->getPublicKey());
$ok  = $pair->getPublicKey()->verify('alice@example.com', 'hello', $sig);

$encPair = Xhsm\Sm9::generateEncMasterKeyPair();
$ct = $encPair->getPublicKey()->encrypt('alice@example.com', $plain);
$uek = $encPair->getPrivateKey()->extractEncUserKey('alice@example.com');
$pt = $uek->decrypt('alice@example.com', $ct); // 失败 → ERR_AUTH
```

- 内存密钥；用 `export(BINARY|BASE64)` 自管持久化
- 无 PEM / 临时文件路径 API
- 密文默认 `wire=BINARY`；明文上限 1 MiB
- 未开 feature 时相关类不存在

---

## 9. 错误、安全与上限

### 9.1 异常码（`Xhsm\Exception`）

| 常量 | 码 | 典型场景 |
| --- | --- | --- |
| `ERR_INVALID_FORMAT` | 1001 | 格式不合法 |
| `ERR_INVALID_KEY` | 1002 | 密钥材料无效 / 离曲线 |
| `ERR_INVALID_PARAM` | 1003 | 未知 options、错类型、超上限、wipe 后使用 |
| `ERR_DECODE` | 1004 | 解码（验签路径 ≥1.9 **不**再对坏 wire 抛此码） |
| `ERR_INTERNAL` | 1005 | 扩展内部 / panic 边界映射 |
| `ERR_UNSUPPORTED` | 1006 | 能力未编译等 |
| `ERR_AUTH` | 1007 | GCM tag / SM2 C3 / 模糊后的解密失败 |

### 9.2 预言机与 soft-fail（务必遵守）

| 路径 | 行为 |
| --- | --- |
| **解密**（SM2-PKE / SM4 / SM9） | wire / IV / 格式 / 认证失败 → 统一 **`ERR_AUTH`**，勿根据消息区分 |
| **验签** | 坏签名或坏 wire → **`false`**（无 Decode 预言机） |
| **HMAC 校验** | 坏形态 / 错长 → **`false`**；用 `hmacVerify`，勿 `==` |
| **LowS** | 先验 ECC 再与 low-s 门控 AND（无 high-s 快速拒绝时序捷径） |

```php
try {
    $pt = $sk->decrypt($ct);
} catch (Xhsm\Exception $e) {
    if ($e->getCode() === Xhsm\Exception::ERR_AUTH) {
        // 统一失败处理；不要 log 细节给客户端
        return false;
    }
    throw $e;
}
```

### 9.3 体积与 batch 上限

| 资源 | 上限 |
| --- | --- |
| SM2 / SM9 明文或签名消息 | 1 MiB |
| SM4 一次性明文/密文/AAD | 16 MiB |
| SM4 CTR/GCM 流累计 | 256 MiB |
| SM3 输入 | 256 MiB |
| `signMany` / `verifyMany` 条数 | ≤ `xhsm.max_batch`（默认 10000） |
| batch 总消息字节 | 16 MiB |

### 9.4 生产清单

- [ ] `xhsm.allow_hex_keys=0`；密钥用 BINARY 文件或 BASE64 env
- [ ] SM4 默认 GCM；ECB 仅在明确 `allowInsecureEcb` 时
- [ ] IV/nonce 每次新生成；GCM 12 字节；勿复用
- [ ] 验签 / HMAC 用库 API；解密只认 `ERR_AUTH`
- [ ] 空 `userId` 拒绝；省略则用国密默认 ID
- [ ] php-fpm：`user=www`；密钥文件仅 www 可读；按需降低 `xhsm.max_batch`
- [ ] 请求结束 `wipe()`；勿跨请求裸挂句柄
- [ ] 密钥用 `file_get_contents`（尊重 `open_basedir`）
- [ ] 不要恢复 Scenario / 伪反调试；保持 thin API

威胁模型全文：[`docs/threat-model.md`](docs/threat-model.md)。

---

## 10. 与 GmSSL / 通缩互通

| 项 | xhsm | GmSSL / 通缩常见 |
| --- | --- | --- |
| SM2-PKE C1 | **64B** `X‖Y`（无 `04`） | **65B** `04‖X‖Y` |
| 默认顺序 | `C1C3C2` | 实现各异 |
| 密文 wire | 默认 BINARY（≥1.9） | 常 hex / ASN.1 |

**做法：**

1. **加密给对方：** `$pk->encrypt($plain, ['c1Prefix' => true])`
2. **解密对方密文：** xhsm ≥1.2.3 对 leading `04` **自动 dual-try**（先规范 64B，失败再剥前缀）
3. **sm-crypto ≥ 0.5：** PKE C1 亦为 64B 无 `04`（与 xhsm 同布局）
4. 向量与细节：[`docs/interop.md`](docs/interop.md)、`tests/vectors/`

xhsm **不**为国密链接 libssl；与 PECL / 纯 PHP SM 库互通前请用向量锁死格式。

---

## 11. 前端验签（xhsm-verify）

```bash
npm install xhsm-verify sm-crypto
```

```js
const { verifySignature } = require('xhsm-verify/web');
const ok = verifySignature(msg, sig, publicKeyHex, {
  sig: 'DER', wire: 'HEX', policy: 'LOW_S'
});
```

- H5 / Node：`xhsm-verify/web` + `sm-crypto` **^0.5.0**（勿用 0.3.x）
- 微信小程序：`xhsm-verify/miniprogram` + `miniprogram-sm-crypto`
- 默认与 PHP 一致：DER×HEX、LowS；坏 wire → `false`
- **加解密不在本包**——请用 `sm-crypto*` 并遵守 SM2-PKE C1 约定

---

## 12. 公共 API 一览（1.9.1）

以 [`stubs/xhsm.php`](stubs/xhsm.php) 为准。

| 符号 | 要点 |
| --- | --- |
| `xhsm_version()` | 字符串版本 |
| `Xhsm\Sm2` | `generateKeyPair()`；`CIPHER_*` / `SIG_POLICY_*` |
| `Sm2KeyPair` | `getPrivateKey` / `getPublicKey` |
| `Sm2PrivateKey` | `import` / `export` / `sign` / `signMany` / `decrypt` / `wipe` |
| `Sm2PublicKey` | `import` / `export` / `encrypt` / `verify` / `verifyMany` / `wipe` |
| `Sm4Key` | `generate` / `import` / `export` / `encrypt` / `decrypt` / `seal` / `unseal` / `ctrStream` / `gcmEncryptStream` / `wipe` |
| `Sm4` | `MODE_*`；`generateIv` / `nonce` → **raw binary** |
| `Sm4Ctr` / `Sm4Gcm` | 流式 `update`；（GCM）`finalize` → 16B tag |
| `Sm3` | `hash` / `hashBinary` / `hmac` / `hmacBinary` / `hmacVerify` / `hasher` |
| `Sm3Hasher` | `update` / `digest` / `digestBinary`（经 `Sm3::hasher()`） |
| `Sig` / `Wire` / `Encoding` | 常量；含 `BASE64`（非 `BASE_64`） |
| `Codec` | hex / base64 / base64url / `encodeWire` / `packIvCt` … |
| `Profile` | `fromArray` 校验快照 |
| `Exception` | 见 §9.1 |
| **feature `sm9`** | `Sm9` 及 master/user 密钥句柄 |

**已移除：** 静态 hex API、`Format`、Scenario、`fromHex`/`toHex`、HEX 流式构造、裸 `Sm3Hasher::__construct`。

---

## 13. FAQ

**Q: 为什么 `import('HEX', …)` 失败？**  
A: `xhsm.allow_hex_keys` 默认 `0`。生产用 BINARY/BASE64；迁移时临时设 `1`，导出后关掉。

**Q: 密文突然不是 hex 了？**  
A: ≥1.9 默认 `Wire::BINARY`。下游仍要 hex 时显式 `'wire' => Wire::HEX`。签名默认仍是 DER×HEX。

**Q: IV 传 hex 字符串行吗？**  
A: ≥1.8 不行。`nonce`/`generateIv` 已是原始字节，直接传入 `encrypt`/`decrypt`/流式 API。

**Q: `verify` 对乱码签名为什么不抛异常？**  
A: ≥1.9 故意 soft-fail → `false`，避免签名格式 Decode 预言机。解密路径仍抛模糊 `ERR_AUTH`。

**Q: `fromHex` / `toHex` 去哪了？**  
A: 1.9 硬删。请用 `import` / `export`。流式请用 `Sm4Key::ctrStream`；hasher 请用 `Sm3::hasher()`。

**Q: php-fpm 多 worker 要注意什么？**  
A: `user=www`；`php_admin_value` 锁死 `allow_hex_keys=0` 并视情况降低 `max_batch`；每请求结束 `wipe()`；密钥文件走 `file_get_contents`；勿把句柄放 session。

**Q: batch 以前能过、现在报 `ERR_INVALID_PARAM`？**  
A: 1.9.1 起 `verifyMany` 强制条数门，且总消息 ≤ 16 MiB。调低请求规模或分批。

**Q: 如何与 GmSSL 互通 SM2 密文？**  
A: 加密加 `c1Prefix => true`；解密 dual-try 已内置。详见 §10。

**Q: 有没有 Laravel / webman 官方包？**  
A: 没有。用 [`examples/`](examples/) 的 thin helper 或直接调 `Xhsm\*`。

**Q: SM9 类找不到？**  
A: 默认未编译。`--features sm9` 重建扩展。

**Q: `scrub_zend_strings=1` 能清干净密钥吗？**  
A: 实验性；对 unique 非 interned 字符串尽力擦；COW/共享/interned 常无效。仍须 `wipe()` + 不把密钥打进日志。

**Q: options 里写错键名会怎样？**  
A: ≥1.7 拒绝未知键 → `ERR_INVALID_PARAM`（不再静默忽略）。

---

## 附录：从 HEX 迁出（≥1.8 / 1.9）

1. 一次性（临时 `allow_hex_keys=1`）：

```php
$bin = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::HEX, $legacyHex)
    ->export(Xhsm\Encoding::BINARY);
// 写入文件，或 base64_encode($bin) 写入 env
```

2. 运行时保持 `allow_hex_keys=0`，用 BINARY / BASE64。

3. SM4 IV：已是原始字节；不要再当 hex 字符串。

4. **1.9 密文默认 BINARY**：需要 hex 密文时显式 `Wire::HEX`。

5. 已删除：`fromHex` / `toHex` / `Sm4::ctrStream(hex)` / `Sm4Ctr::fromHex` / 裸 `new Sm3Hasher`。

完整迁移表：[`docs/migration-v1.1.md`](docs/migration-v1.1.md)。

---

示例目录：[`examples/`](examples/)（含 `_shared`、FastAdmin、Laravel、webman、Hyperf 等）。  
前端包：[`js/xhsm-verify`](js/xhsm-verify)。  
变更记录：[CHANGELOG.md](CHANGELOG.md)。
