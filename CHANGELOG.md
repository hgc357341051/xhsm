# 更新日志

## 1.9.1 — www / php-fpm 生产加固（batch DoS、wipe、max_batch）

基于 1.9.0。模拟 **www** 用户多 worker（php-fpm）生产路径；破坏面小（batch 超限拒绝更严）。

### 修复

- **PHP `verifyMany` 绕过 `MAX_BATCH`：** 先前逐项 `verify_with_opts`，未走 Engine batch 门；现于解码前强制 `xhsm.max_batch` / `MAX_BATCH`
- **`MAX_BATCH_BYTES` = 16 MiB：** `sign_many` / `verify_many` 总消息字节上限（防 `10000 × 1 MiB` 撑爆 FPM worker）

### 新增

- `Sm2PrivateKey` / `Sm2PublicKey` / `Sm4Key::wipe()`：请求内尽早 zeroize；之后 crypto/export → `ERR_INVALID_PARAM`
- INI **`xhsm.max_batch`**（默认 `10000`，SYSTEM）：pool 可用 `php_admin_value` 调低
- `Sm3::hmac` / `hmacBinary` / `hmacVerify` 的 `$key` 走 `KeyMaterial`（启用 `scrub_zend_strings` 时可擦 Zend 缓冲）
- README：FPM `www` pool 示例、`open_basedir` 文件引导说明、wipe 生命周期

### 文档 / 测试

- threat-model / interop / migration / stubs / JS **1.9.1**；core 单测覆盖 verifyMany 超条数与超字节；PHP smoke：batch 超限 + wipe
- 根目录 `README.md` 扩写为完整中文**使用说明书**（简介、安装、php.ini/FPM、快速上手、密钥生命周期、Encoding/Wire/Sig、批量与流式、SM9、错误与安全、GmSSL、FAQ）；`examples/README.md` 链回根手册

## 1.9.0 — 生产使用（密钥 BASE64、密文 BINARY 默认、seal、硬删 HEX 壳）

基于 1.8.0 的生产使用模拟。Binary 优先；不恢复 Scenario；无伪反调试。
**对 PHP 破坏性：** 密文默认 `wire=BINARY`（SM4 / SM2-PKE / SM9）；硬删 `fromHex`/`toHex`/`Sm4::ctrStream(hex)`/`Sm4Ctr::fromHex`/裸 `Sm3Hasher::__construct`；验签坏 wire → `false`；`Wire`/`Encoding` 常量名修正为 `BASE64`（不再是 `BASE_64`）。
签名默认仍为 DER×HEX（文本/JS 友好）。

### 变更（破坏）

- **密文默认 Wire::BINARY：** SM4 / SM2-PKE / SM9；需 hex 密文时显式 `'wire' => Wire::HEX`
- **硬删 HEX 壳：** 仅保留 `import`/`export(Encoding::HEX)`（仍受 `allow_hex_keys` 门控）
- **验签 soft-fail：** 坏签名 wire → `false`（含 `verifyMany` 逐项）；不再抛 `ERR_DECODE`
- **`Encoding::BASE64` / `Wire::BASE64`：** 显式 `#[php(name)]`，与 stubs 一致

### 新增

- `Sm4Key::generate()`：随机 16 字节密钥
- `Encoding::BASE64`：密钥 import/export（标准 Base64 of raw bytes；与 Profile `key_encoding` 对齐）
- `Sm4Key::seal` / `unseal`：打包 `IV ‖ CT`（默认 GCM × BINARY）
- `Codec::encodeWire` / `decodeWire` / `packIvCt` / `unpackIvCt`
- `Sm3::hashBinary` / `hmacBinary`；`Sm3Hasher::digestBinary`

### 文档

- 根目录 README 改为中文**使用说明书**；CHANGELOG / migration / interop / threat-model / stubs / JS **1.9.0**

## 1.8.0 — 攻防加固（HEX 默认拒绝、二进制 IV、时序/DoS）

基于 1.7.0 的攻防模拟加固。Binary 优先；不恢复 Scenario；无伪反调试。
**对 PHP 破坏性：** `xhsm.allow_hex_keys` 默认改为 `0`；SM4 `generateIv`/`nonce` 与加解密/流式 API 的 IV 改为**原始二进制**（不再是 hex 字符串）。
**对 Rust 软破坏：** SM3 Engine `hash` → `Result`；SM2 消息体 / SM3 输入体积上限；移除空 feature `ecb`。

### 变更（破坏 / 软破坏）

- **`xhsm.allow_hex_keys` 默认 `0`：** HEX import/export/`toHex`/`fromHex` 默认拒绝；生产无需再改 ini
- **SM4 IV Binary-first：** `Sm4::generateIv` / `nonce` → 原始字节；`Sm4Key::encrypt`/`decrypt`/`ctrStream`/`gcmEncryptStream` 接受二进制 IV
- **LowS 验签：** 先跑 ECC verify 再与 low-s 门控 AND（消除 high-s 快速拒绝时序差）
- **`hmac_verify`：** 错误长度仍走定宽 CT 比较（无长度早退）
- **SM3 / SM2 消息 DoS 门：** `MAX_HASH_INPUT` = 256 MiB；`MAX_SIGN_MESSAGE` = 1 MiB
- **移除** 空 Cargo feature `ecb`（ECB 仍须 `allow_insecure_ecb=true`）

### 新增 / 加固

- GCM 一次性解密路径擦除 `j0` / tag / keystream 临时缓冲
- CTR 流 Drop 注释诚实说明无法擦除 opaque cipher 状态
- PHP `Sm3::hmacVerify`：错误形态 / 坏 hex → `false`（不对攻击者 tag 抛异常）
- JS `xhsm-verify`：`verifyMany` `MAX_BATCH` 10_000；LowS 先验签再门控（与 core 对齐）
- 单测锁定：超大消息/哈希、HMAC 错长、LowS 行为；PHP smoke 覆盖 HEX 拒绝 + 二进制 IV

### 文档

- README / CHANGELOG / migration / interop / threat-model；stubs / JS **1.8.0**

## 1.7.0 — 第四轮优缺点（options 未知键、R14 libsm compile-out、batch 上限）

在 1.6.0 之后的 thin/hard/composable 一轮。Binary 优先；不恢复 Scenario；无伪反调试。
**对 Rust 破坏性：** 可 `--no-default-features --features engine-rustcrypto` 完全不链接 libsm。
**对 PHP 软破坏：** 加密 options 拒绝未知键；HEX 流式构造路径发出 `E_USER_DEPRECATED`。

### 变更（破坏 / 软破坏）

- **PHP options 未知键拒绝：** 与 Profile 对齐；拼写错误不再静默落到 LowS/GCM/Hex 默认
- **R14 收口：** `engine-libsm = ["dep:libsm"]`；`--no-default-features --features engine-rustcrypto` 时 free fn / `DefaultSm2Engine` 走 RustCrypto，公钥 on-curve 不依赖 libsm
- **`sign_many` / `verify_many`：** `MAX_BATCH` = 10_000 → `InvalidParam`
- HEX `Sm4::ctrStream` / `Sm4Ctr::fromHex`、裸 `Sm3Hasher::__construct` → `E_USER_DEPRECATED`（请用 `Sm4Key::ctrStream` / `Sm3::hasher()`）

### 新增 / 加固

- `Xhsm\Codec::base64UrlEncode` / `base64UrlDecode`（无 pad 编码；解码允许可选 pad）
- CI：RC-only clippy + test（无 libsm）
- 根目录文档改为中文；`xhsm_version()` → **1.7.0**

### 文档

- README / CHANGELOG 中文；migration / interop / threat-model 补充 1.7.0；stubs / JS **1.7.0**

## 1.6.0 — 第三轮优缺点（Engine opts、硬删 Format、SM4 AAD/流式上限）

1.5.0 之后的 thin/hard/composable 一轮。Binary 优先；无 Scenario；无伪反调试。
**对 Rust 破坏性：** `Sm2Engine` 短签名 / `decrypt_with_opts` opts 袋 / 移除 `Format`；profile/PHP/JS 拒绝遗留 `fmt`/`format`。

### 变更（破坏 Rust / 软 PHP·JS）

- **`Sm2Engine` opts-first：** trait 短方法与 free 编码-only 默认一致；`decrypt_with_opts` 接受 `Sm2EncryptOpts`（解密仅用 mode）
- **移除 `Format`：** profile / PHP / JS 仅接受 `sig`+`wire`（焊接 token 拒绝）
- **SM4 GCM AAD + 内层上限** 对齐单次 16 MiB；CTR/GCM 流上限 **256 MiB**
- **`CtrStream::update` / `update_inplace` → `Result`**（超限 → `InvalidParam`）
- 移除空操作 feature `sm4-gcm`；移除公开 `generate_iv_hex`

### 新增 / 加固

- GCM 密钥流缓冲 wipe-on-drop（`j0` / counter / `ks_block`）
- PHP `Sm3::hasher` / `Sm2::generateKeyPair` 经 `Default*Engine`；HEX `Sm4::ctrStream` 文档标明仅引导用途

### 文档

- design-v1.1 / interop / migration / threat-model / README / stubs；JS 包 **1.6.0**

## 1.5.0 — 第二轮优缺点（共享 wire、SM4 上限、Engine 桥接）

1.4.0 之后。Binary 优先；无 Scenario；无伪反调试。**对 Rust 破坏性：** 批量短签名 / 移除 `decrypt_auto` / 软弃用 `Format`；PHP options 面不变。

### 变更（破坏 Rust）

- **共享 SM2 wire：** `sm2::wire` 统一 arrange/split/ASN.1/GmSSL dual-try/体积门；libsm PKE 与 `RustCryptoSm2Engine` 同一真相
- **批量短方法对齐：** `sign_many` / `verify_many` 仅接受 encoding（LowS 默认）；策略/用户 id 走 `*_many_with_opts`
- **移除 `decrypt_auto`**（用 `decrypt`；Asn1 自 1.4.0 已路由）
- **`with_uncompressed_c1_prefix` → `pub(crate)`** — 优先 `Sm2EncryptOpts.uncompressed_c1_prefix`
- **`Format` 软弃用**（`#[deprecated]` since 1.5.0）；优先 `SigWire` / Sig×Wire

### 新增 / 加固

- **SM4 单次体积上限：** `MAX_PLAINTEXT` = 16 MiB；超限加密 → `InvalidParam`；超限解密 → 模糊 `Auth`（大包走流）
- **PHP SM3/SM4/SM9 → `Default*Engine`**（补全 1.4.0 SM2 桥接）
- **统一 PHP `map_decrypt_err`**（InvalidFormat/InvalidParam/Decode/Auth → Auth）
- **`Sm3Engine::hmac_verify`**
- **RC ASN.1 C2 超限** 由共享 wire 覆盖 + 单测

### 文档

- design-v1.1 / interop / migration / threat-model / README / stubs；JS 包 **1.5.0**

## 1.4.0 — 优缺点重塑（opts-first SM2、PKE 上限、Engine 桥）

1.3.3 之后。Binary 优先；无 Scenario；无伪反调试。**对 Rust 破坏性：** 组合式 free-fn 调用方；PHP options 面不变。

### 变更（破坏 Rust）

- **SM2 free API opts-first：** `sign_with_opts` / `verify_with_opts` / `sign_many_with_opts` / `verify_many_with_opts`；短 `sign`/`verify`/`sign_many`/`verify_many` 保留默认。移除 `sign_with_policy` / `sign_with_id` / `sign_with_id_and_policy`（及 verify/many 孪生）
- **`Sm2SignOpts` / `Sm2EncryptOpts`** 迁到 `sm2`（engine 再导出）
- **`sm2::decrypt` 路由 Asn1**（原仅 `decrypt_auto`）；`decrypt_auto` 弃用别名
- **PHP `sm2_bridge`** → `DefaultSm2Engine`

### 新增 / 加固

- **SM2-PKE / SM9 体积上限：** `MAX_PLAINTEXT` = 1 MiB
- **`encrypt_with_opts`**（可选 C1 `0x04` 前缀）
- **跨后端 CI：** C1C2C3、Asn1、GmSSL `04` 前缀双向（`engine-rustcrypto`）

### 文档

- design-v1.1 / interop / migration 1.4.0；JS 包 **1.4.0**

## 1.3.3 — 扩展 / 优化（GCM 流、批量 SM2、易用性）

1.3.2 加固后的举一反三。无 Scenario；Binary 优先；无伪反调试。

### 新增

- **SM4-GCM 加密流：** 核心 `GcmEncryptStream` + PHP `Sm4Key::gcmEncryptStream` / `Xhsm\Sm4Gcm`（`update` + `finalize` → 16B tag）。解密仍为单次（tag 在末尾）
- **SM2 批量：** 核心 `sign_many` / `verify_many`；PHP `signMany` / `verifyMany`；Engine 默认 + libsm 覆盖
- **CTR `update_inplace`：** 零额外分配密钥流 XOR
- **Profile 易用性：** 校验后的 `fields` 快照；PHP `alg()` / `keys()` / `get()` / `getBool()`
- **`examples/_shared`：** SM4 + SM2-PKE 辅助、`verifyMany`、`sm4Key` 引导
- **JS `xhsm-verify`：** `verifyMany`；Sig×Wire 矩阵测试（包 **1.3.3**）
- Engine `Sm4Engine::{ctr_stream,gcm_encrypt_stream}`

### 文档

- design-v1.1 R5 GCM 流标完成；interop / migration / README / stubs

## 1.3.2 — 1.3.1 后深挖加固

残余漏洞/缺陷。若调用方依赖畸形 SM9 / RustCrypto 密文上不同的解密 `ErrorKind`，则为破坏性。

### 安全 / 正确性

- **SM9 解密 ErrorKind 模糊：** 过短 CT / 离曲线 C1 / MAC 失败 → 统一 `Auth`
- **RustCrypto SM2 引擎解密模糊：** 过短 / ASN.1 解析 / Auth → `Auth`（与 libsm free 路径对齐）
- **RustCrypto ASN.1 解密：** 仅固定 C1 — packed wire 不做 GmSSL dual-try
- **SM9 Profile：** 空 `msk_env`/`mpk_env`/`usk_env` 拒绝；冲突的 `id`/`identity` → `InvalidParam`
- **PHP SM9 `toHex`：** HEX 拒绝在 `E_USER_DEPRECATED` 之前检查
- **SM4-ECB：** Cargo feature `ecb` 不再绕过 `allow_insecure_ecb`
- **Examples `_shared`：** 调用方传遗留 `format`/`fmt` 时不注入 `sig`/`wire`；默认密钥编码 **BASE64**
- **JS `xhsm-verify`：** 空 `userId` 抛错；`BASE64URL` 拒绝非字符串签名；SM9 KeyPair serialize/debug 脱敏

### 文档 / JS

- threat-model / interop / migration 1.3.2；`xhsm-verify` 包 **1.3.2**

## 1.3.1 — R16 SM9（feature 门控，默认关）

基于身份的 SM9（GB/T 38635），内存密钥。**默认构建不变** — 用 Cargo feature `sm9` 启用。不改动 1.3.0 的 R14 后端。

### 新增

- `xhsm-core` feature `sm9`：不透明主密钥/用户密钥、签名/验签、加解密（libsmx；无 tempfile；`Result` 映射错误）
- `engine::Sm9Engine` + `DefaultSm9Engine`
- Profile 算法 `sm9_sign` / `sm9_enc`（feature 开时）
- PHP（feature `sm9`）：`Xhsm\Sm9`、主/用户密钥句柄、Wire 选项、BINARY 导入导出
- CI：带 `--features sm9` 的 clippy/test/smoke
- `tests/php/smoke_sm9.php`

### 文档

- design-v1.1 R16 标完成（1.3.1）；threat-model / interop / migration / README 注明默认关闭

## 1.3.0 — R14 可插拔密码后端

可切换 SM2 引擎的 Cargo features。PHP Binary / Wire / SigPolicy 约定不变。无 R16 SM9。

### 新增

- Feature `engine-libsm`（**默认开**）：生产 SM2 路径（libsm + `DefaultSm2Engine`）
- Feature `engine-rustcrypto`（**默认关**）：`RustCryptoSm2Engine`（`sm2` 0.14）对齐 xhsm wire
- `Sm2SignOpts` / `Sm2EncryptOpts` 挂在 `Sm2Engine`
- CI：带 `--features engine-rustcrypto` 的 clippy + 测试
- 跨后端签名 / PKE 往返单测（feature 开时）

### 文档

- `design-v1.1` R14 标完成；migration / interop / README 后端表

## 1.2.5 — 1.2.4 后深挖加固

残余漏洞/缺陷 + PHP/原生互通。无 R14/R16。

### 安全 / 正确性

- **核心解密 ErrorKind 模糊：** SM2-PKE / SM4 公开 `decrypt` 将 `InvalidFormat`/`InvalidParam`/`Decode`/`Auth` → 单一 `Auth`
- **Profile：** 空 `sk_env`/`pk_env`/`user_id` 拒绝；冲突 `c1Prefix`/`c1_prefix` → `InvalidParam`
- **PHP options 类型严格：** 已知键类型错误 → `ERR_INVALID_PARAM`；AAD 按二进制 zend 字节读取
- **`Sm3::hmacVerify`：** 常量时间 HMAC-SM3 校验
- **`toHex`：** `allow_hex_keys=0` 时在弃用警告前拒绝 HEX

### 文档 / JS / 互通

- 默认 `xhsm.allow_hex_keys=1` 保留兼容；生产 **必须** 设 `0`
- JS `binaryToHex` 接受 `ArrayBuffer`；包 **1.2.5**
- GmSSL CLI 第三方 CT+SK 采集仍可选；合成 dual-try 向量不变

## 1.2.4 — 1.2.3 后深挖加固

若依赖导入时接受离曲线 SM2 公钥，则为破坏性。无 R14/R16。

### 修复

- SM2 公钥 **导入时 on-curve 校验**
- GmSSL C1 dual-try：额外短前缀负例
- ASN.1 PKE 解密不再重入 GmSSL dual-try
- SM4-GCM 解密镜像加密体积上限；空 SM2 `user_id` 拒绝

### 新增

- Profile `key_encoding`（`HEX` \| `BASE64` \| `BINARY`）+ PKE `c1Prefix` / `c1_prefix`
- Examples 生产路径：`allow_hex_keys=0` 的 BASE64→BINARY 引导 + 一次性 HEX→BINARY
- HEX 拒绝 + Base64 环境 / 密钥文件 BINARY 的迁移配方

### 文档

- threat-model / interop / migration / FastAdmin README（HEX=0 与 Zend scrub 现实）

## 1.2.3 — 1.2.2 后深挖加固

若在 `xhsm.allow_hex_keys=0` 下仍依赖 HEX 密钥，则为破坏性。无 R14/R16。

### 修复

- SM2-PKE 解密接受 GmSSL/Tongsuo **65 字节 C1**（`04||X||Y`）dual-try；加密选项 `c1Prefix`
- SM4 解密将 **IV hex / IV 长度** 与 wire+crypto 一并模糊 → `ERR_AUTH`
- SM2 私钥 **范围检查**（`0 < sk < n`）在导入时
- `PhpBytes` Drop zeroize + 脱敏 `Debug`

### 新增

- INI `xhsm.allow_hex_keys`（默认 `1`，SYSTEM）
- INI `xhsm.scrub_zend_strings`（默认 `0`，SYSTEM）
- HEX 仍允许时 `toHex()` 真实 `E_USER_DEPRECATED`
- 向量锁定说明 `tests/vectors/sm2_pke_gmssl_c1.json`

### 文档

- threat-model / interop / migration（HEX ini、Zend scrub 限制、GmSSL C1 dual-try）

## 1.2.2 — 1.2.1 后深挖加固

安全 / 互通补丁。无 R14/R16。

### 修复

- PHP 解密预言机模糊现含 **wire 解码** 失败 → `ERR_AUTH`
- JS `xhsm-verify`：`LOW-S` / `LEGACY` 策略别名；**未知策略抛错**；严格 DER；默认 DER×HEX；拒绝混用 `format`+`sig`/`wire`
- Profile / options 拒绝焊接 `format`/`fmt` 与正交 `sig`/`wire` 混用
- SM2-PKE 擦除共享秘密坐标与 KDF 临时缓冲
- FastAdmin：按环境名缓存句柄；转发 profile `wire` / `allowInsecureEcb` / `sigPolicy`
- `Sm4Key::{encrypt,decrypt}` 在 FFI `guard` 内解析 options

### 新增

- `Encoding::BINARY` 导入导出（原始密钥字节；优先于 HEX）
- `xhsm-verify` 再导出 `base64UrlToHex` / `binaryToHex`；peer `sm-crypto` 下限 **^0.5.0**
- SM2-PKE 格式锁定说明 + sm-crypto 现场布局检查（不提交私钥）

### 文档

- threat-model / interop / migration（含 wire 的预言机模糊、BINARY、sm-crypto 0.5）

## 1.2.1 — 加固审计修复（FFI、LowS、预言机、互通）

1.2.0 后安全/缺陷审计（XHS-16）。无 R14/R16。

### 修复

- SM2/SM4 热路径 FFI `guard`
- JS `xhsm-verify` **真实** LowS：解析 DER/RAW `s` 并拒绝 `s > n/2`
- PHP 解密预言机模糊：SM2-PKE / SM4 将 Decode+Auth → `ERR_AUTH`
- Options 接受 `format`（`fmt` 别名）与 `user_id`（`userId` 别名）
- Profile 拒绝类型错误的已知键
- SM2-PKE 在认证失败路径 zeroize KDF / 候选明文
- examples `_shared` 不再按 hex 材料缓存句柄
- FastAdmin 读取 `alg`（及遗留 `kind`）
- `Sm4Key::ctrStream` / `Sm4Key::toHex`；PR CI clippy `-p xhsm`；smoke LowS 邻接 + debugInfo

### 文档

- `docs/interop.md` 刷新 1.2 wire 矩阵、原生 PHP / GmSSL peer、框架

## 1.2.0 — 拆分 SM2、导出门控、Profile 加固、JS Sig×Wire

实现 design-v1.1 R7–R13 + R15（R14 后端 feature 延后；跳过 R16 SM9）。

### 新增

- `Xhsm\Encoding` + `Key::export(Encoding::HEX)`
- 核心 `profile` 校验器；PHP `Profile::fromArray` **拒绝未知键**；接受 `kind` 作为 `alg` 别名
- 密钥 `__serialize` / `__sleep` 拒绝（R10 收尾）
- `xhsm-verify` `sig`×`wire`（+ Base64Url/Binary）；遗留 `format` 仍接受；CI 跑 `npm test`
- `examples/_shared/XhsmCrypto.php`；框架助手依赖之
- 核心 `kat/`（SM4-GCM 向量）；SM2-PKE 使用 RustCrypto SM3

### 变更

- 拆分 `sm2.rs` → `sm2/{keygen,sign,pke,tests}.rs`
- FastAdmin 样例 profile 使用 `alg` + 正交 `sig`/`wire`
- `docs/archive/trae` 隔离说明
- 工作区版本 **1.2.0**

### 弃用

- 裸 `toHex()` — 请用 `export('HEX')`

## 1.1.0 — Wire::Binary / Base64Url、引擎、CTR 流

实现 design-v1.1 批次 R1–R5（+ 廉价 R6/R10）。见 [`docs/design-v1.1.md`](docs/design-v1.1.md)。

### 新增

- `Wire::BINARY` 与 `Wire::BASE64_URL`（SM2 签名及经 options 的 SM2-PKE / SM4 密文）
- 核心 `codec::{encode_wire,decode_wire,base64url_*}` + `SigWire`
- `xhsm_core::engine` traits（`Sm2Engine` / `Sm3Engine` / `Sm4Engine`）及 Default 后端
- SM4-CTR 流：核心 `CtrStream`，PHP `Xhsm\Sm4Ctr` / `Sm4::ctrStream`
- 密钥句柄 `__debugInfo` 脱敏

### 变更

- `Sm2SigPolicy::default()` 为 **LowS**（原 Permissive）；`Sm4Options::default().mode` 为 **Gcm**（原 Cbc）
- 工作区版本 **1.1.0**

### 未变

- 不透明密钥；无 Scenario；手写 SM4-GCM + KAT；默认 wire 仍为 Hex

## 1.0.0 — 密钥中心 PHP API

按 [`docs/design-v1.md`](docs/design-v1.md) 破坏性重设计（D1–D5 已定）。

### 破坏性

- 移除静态 hex 加密：`Sm2::sign` / `verify` / `encrypt` / `decrypt`（及 WithId / WithOptions）
- 移除静态 hex `Sm4::encrypt` / `decrypt`（及 WithOptions）
- 移除 `Xhsm\Format::*`；options 使用 `Sig` × `Wire`
- `Sm2::generateKeyPair()` 返回 `Sm2KeyPair` 句柄
- SM2 验签默认 **LowS**；SM4 options 默认模式 **GCM**

### 新增

- `Sig` / `Wire` PHP 类；`Key::import('HEX', …)`
- `Profile::fromArray` schema 校验（扩展内不读 env）
- `Sm4::nonce` 作为 `generateIv` 别名
- [`docs/migration-v1.md`](docs/migration-v1.md)

### 未变

- 手写 SM4-GCM + 官方 KAT（D3）

## 0.2.7 — 不透明 PHP 密钥句柄 + 绑定重构

### 新增

- `Xhsm\Sm2PrivateKey`、`Sm2PublicKey`、`Sm4Key` 不透明句柄
- `Sm2::generateKeyPairHandles()` → `Sm2KeyPair`
- 私钥句柄 `__toString` / `echo` 脱敏为 `[xhsm: redacted]`

### 变更

- PHP 扩展：`util`、`sm2_bridge` 与共享 SM4 路径去重
- `xhsm-core` `from_hex`：密钥拷入 zeroizing newtype 后擦除临时解码缓冲

## 0.2.6 — xhsm-verify 入口去重

### 变更

- `js/xhsm-verify`：`index.js` 与 `web.js` 共享 `src/node-web-entry.js`（无 API 变更）

### 未变（路线图）

- SM4-GCM 仍手写 + KAT 锁定；`sm4-gcm` crate 引擎切换仍延后

## 0.2.5 — PHP options 数组

### 新增

- `Sm4::encryptWithOptions` / `decryptWithOptions` — 键 `mode`、`aad`、`allowInsecureEcb`
- `Sm2::signWithOptions` / `verifyWithOptions` — 键 `fmt`、`sigPolicy`、`userId`
- `Sm2::encryptWithOptions` / `decryptWithOptions` — 键 `mode`

## 0.2.4 — SM3 增量哈希

### 新增

- `xhsm_core::sm3::Hasher` 增量 SM3
- PHP `Xhsm\Sm3Hasher`（`update` / `digest`）与 `Sm3::hasher()` 工厂

## 0.2.3 — SM2 high-s 策略

### 新增

- `Sm2SigPolicy`（`PERMISSIVE` / `LOW_S`）
- `Sm2::sign` / `verify` / `signWithId` / `verifyWithId` 上可选 `$sigPolicy`
- 默认：**签名** 重试至 low-s；**验签** 保持宽松（0.2 互通）

### 变更

- threat-model + interop：记录对拒绝 high-s 可塑性签名的 peer 的 low-s 选择

## 0.2.2 — SM4-GCM KAT 锁定

### 新增

- SM4-GCM 已知答案测试：GB/T 36624-2018 附录 C.5（2 向量）与 RFC 8998 附录 A.1
- 提交参考向量 `tests/vectors/sm4_gcm.json`

### 变更

- threat-model：SM4-GCM 标为 KAT 锁定

## 0.2.1 — 加固

### 新增

- PHP 类常量：`Sm4::MODE_*`、`Sm2::CIPHER_*`
- 全部 PHP 加密入口 FFI `catch_unwind` → `ERR_INTERNAL`
- `sm4::zeroize_iv` + HMAC 密钥 `Zeroizing` 工作副本

### 修复

- SM2 验签：密码学拒绝返回 `false`（非 `ERR_DECODE`）
- 移除误导性 `sm4-gcm` cfg 分叉（GCM 始终可用）
- 钉住 `zeroize = 1.8.1`（无 edition2024 的工具链）
- PHP 常量名：`Format::DER_BASE64` / `RAW_BASE64` 与 `Sm2::CIPHER_*` 使用 `#[php(name=…)]`

## 0.2.0 — 破坏性

### 新增

- Cargo 工作区：`xhsm-core`（纯 Rust）+ `xhsm` PHP cdylib
- Binary 优先 PHP API；`Xhsm\Format` / `Xhsm\Codec`
- `Exception::ERR_AUTH`（1007）
- SM2 C3 完整性检查；前导零明文保留；密钥校验
- 严格唯一 DER↔RAW（`xhsm_core::asn1`）
- Zeroizing 密钥 newtype；CBC 解密错误模糊；ECB 显式 opt-in
- `Sm4::generateIv`；`Sm2::signWithId` / `verifyWithId`
- Rust 单测；`tests/vectors/` 不含私钥；`stubs/xhsm.php`
- `docs/migration-0.2.md`、`docs/interop.md`、`docs/threat-model.md`
- PR CI：Linux PHP **8.1–8.4** + `cargo test`/`fmt`/`clippy`
- 薄 `examples/{plain-php,laravel,symfony,yii,hyperf,webman,thinkphp}`

### 移除

- `Xhsm\Signature` 与运行时注册表
- `Xhsm\Scenario\*`
- 默认 `Xhsm\Sm9`（feature `sm9` 仍关）
- 已提交的 `modules/*.so`
- JS 验签向量中的私钥
- Composer 包树 `php/` — 由 `examples/thinkphp/` 替代
- 活动 `.trae/specs`（归档于 `docs/archive/trae/`）

### 变更

- 版本由 Cargo 单一来源（`xhsm_version()` → `0.2.0`）
- SM2 引擎路径使用 libsm ECC + 修正后的 PKE
- PHP 最低 **8.1**；CI 矩阵 8.1–8.4
- JS `xhsm-verify` README 对齐位置参数 API；严格 base64/hex codec
