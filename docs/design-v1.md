# xhsm v1 破坏性重构设计

> **状态：** D1–D5 已拍板；实现见 PHP **1.0.0**（本文件保留为 D1–D5 权威）  
> **后续：** Phase D 深化与更深破坏见 [`design-v1.1.md`](./design-v1.1.md)  
> **任务：** XHS-7  
> **目标：** 一次砍到正确形状 —— 更简单、更安全、更可组合；不为兼容保留第二套心智。

---

## 0. 一句话

**密钥是对象、算法是引擎、线格式是策略、业务只拼组合。**  
扩展只做国密原语；不为框架造 SDK，不为场景造 Scenario，不做假「防逆向」。

---

## 1. 为什么必须再破坏一次

0.1→0.2 删了 `Signature` / `Scenario`，方向对，但 0.2.x 仍是**补丁堆叠**：

| 症状 | 根因 |
|------|------|
| `Sm2::sign($hex)` 与 `$sk->sign()` 双轨 | 迁移未完成；两套「正确」用法 |
| `Format::DER_HEX` | 把签名编码 × 传输编码焊死 |
| 长参数列表 + `*WithOptions` | 同一语义三条路；绑定复制粘贴 |
| FastAdmin profiles 只在 examples | 正确的自定义点没进核心 |
| hex 私钥长期在 PHP `string` | 堆/日志/序列化泄露面（0.2.7 handle 仅缓解） |
| hand-rolled GCM + 厚 `sm2.rs` | 可维护性与审计成本高 |

**错误思路（禁止再走）：** Scenario 硬编码场景、官方框架 Packagist SDK、字符串混淆「防破解」、双轨 API 永久共存、「高级 = 接口多」。

---

## 2. 六条硬原则

| # | 原则 | 含义 |
|---|------|------|
| P1 | **密钥是主语** | 唯一推荐入口是 opaque Key；hex 只在 `import` / `export` |
| P2 | **维度正交** | `Sig` × `Wire` × `SigPolicy` × `CipherLayout` × `Sm4Mode`；Profile = 命名快照 |
| P3 | **安全默认** | sign/verify 默认 LowS；主推 GCM；ECB / export / permissive 必须显式 |
| P4 | **一层真相** | 密码学只在 `xhsm-core`；PHP/JS 薄绑定 |
| P5 | **自定义 = Profile + Engine** | 不是子类树；Engine trait 给实现替换，不给业务继承 |
| P6 | **简单优于完备** | v1 做透 SM2/SM3/SM4-GCM；SM9/HSM/全家桶不做 |

---

## 3. 目标分层

```mermaid
flowchart TB
  subgraph bind [Bindings - thin]
    PHP[xhsm PHP cdylib]
    JS[xhsm-verify JS]
  end
  subgraph core [xhsm-core - single source of truth]
    Key[key:: Sm2Sk / Sm2Pk / Sm4Key]
    Prof[profile:: named snapshots]
    Eng[engine traits]
    Kat[kat vectors]
  end
  subgraph be [Backends - swappable]
    Libsm[libsm + current GCM]
    Future[future rustcrypto / HSM]
  end
  PHP --> Key
  PHP --> Prof
  JS --> Kat
  Key --> Eng
  Prof --> Key
  Eng --> Libsm
  Eng -.-> Future
  Kat --> Eng
```

### 3.1 Core 模块（目标形状）

```text
xhsm-core/
  error.rs
  codec/            # hex | b64 | b64url — 业务模块禁止私自 decode
  key/              # Zeroizing newtypes; Import / Export
  profile.rs        # 纯数据 + schema 校验
  engine/{sm2,sm3,sm4}.rs
  default_engine.rs
  kat/
```

业务用户**不**碰 Engine；只碰 Key + Profile。

### 3.2 PHP 表面积（v1）

| 保留 / 新增 | 删除 |
|-------------|------|
| `Sm2PrivateKey` / `Sm2PublicKey` / `Sm4Key` / `Sm2KeyPair` | 全部静态 `Sm2::sign($hex,…)` 等 hex 入口 |
| `Sm3` / `Sm3Hasher` | 四合一 `Format::DER_HEX` |
| `Sig` / `Wire` / `SigPolicy` / `Sm4Mode` / `CipherLayout` | 长参数列表 **与** `*WithOptions` 双轨（只留一种：关联数组 options） |
| `Profile::fromArray`（schema 校验） | Scenario / Signature / 全局 register |
| `Exception` / `xhsm_version()` | 把 `Codec` 当成业务必经（降为可选工具） |

**理想调用：**

```php
$sk = Xhsm\Sm2PrivateKey::import(Xhsm\Encoding::Hex, $envHex);
$sig = $sk->sign($binaryBody, [
    'sig' => Xhsm\Sig::Der,
    'wire' => Xhsm\Wire::Hex,
    'policy' => Xhsm\SigPolicy::LowS,
]);

$key = Xhsm\Sm4Key::import(Xhsm\Encoding::Hex, $keyHex);
$iv  = Xhsm\Sm4::nonce(Xhsm\Sm4Mode::Gcm);
$ct  = $key->encrypt($iv, $jsonBinary, [
    'mode' => Xhsm\Sm4Mode::Gcm,
    'aad' => $aad,
]);
```

### 3.3 Profile（可自定义第一公民）

```php
// 应用 config — 扩展只校验 schema，不读 .env
'api_gcm' => [
    'alg' => 'sm4',
    'mode' => 'GCM',
    'key_env' => 'XHSM_API_KEY',  // 由用户态胶水 getenv + import
],
'pay_sign' => [
    'alg' => 'sm2_sign',
    'sig' => 'RAW',
    'wire' => 'HEX',
    'policy' => 'LOW_S',
    'sk_env' => 'XHSM_PAY_SK',
    'user_id' => '1234567812345678',
],
```

- **进扩展：** `Profile::fromArray` 校验未知键 / 非法组合。  
- **不进扩展：** 读 env、缓存 handle —— 留在 `examples/` 薄胶水（可抽 `_shared`，仍非 Packagist SDK）。

### 3.4 数据契约

| 项 | 规则 |
|----|------|
| 明文 / AAD / 待签 | PHP binary |
| 密钥在 PHP 堆 | **仅** opaque 对象内；业务变量禁止长期 hex sk |
| 线上 ct / sig / digest | 由 `Wire`：Hex / Base64 / Base64Url / Binary |
| 解密输出 | binary |
| 验签失败 | `false`；不可解析 → `ERR_DECODE` |
| Auth 失败 | `ERR_AUTH`（无 padding 细节） |

---

## 4. 安全 / 性能 / 可读性（落地要点）

**安全：** zeroize（已有）+ import 临时 buffer wipe（0.2.7）+ verify 默认 LowS + GCM 主推 + `__toString` redact + 禁止序列化进 session；**不**做混淆壳。

**性能：** Key 内可缓存解析态（随 Drop zeroize）；推 `Wire::Binary` 减 hex 往返；无进程级全局 key cache（FPM/Swoole）；优先 KAT 正确性，不为微基准扭曲 API。

**可读性：** 拆 `sm2.rs`；PHP 绑定「handle → 直接调 core」，消灭 `sm2_bridge` 双轨；断言 `ErrorKind` 不断言英文全文；归档/删除 `docs/archive/trae` 噪音。

---

## 5. 分阶段

| Phase | 内容 | 破坏面 |
|-------|------|--------|
| **A** 冻结减负 | 0.2.x maintenance；README/examples 全面改 handle；stubs `@deprecated` hex API | 文档 only |
| **B** Core 整形 | Engine trait；Format 正交（PHP 仍映射旧常量）；拆文件；GCM 引擎二选一写死 | 内部 |
| **C** PHP 1.0.0 | 删静态 hex；`Sig`/`Wire`；KeyPair only；verify 默认 LowS；`migration-v1.md` | **对外破坏** |
| **D** 1.1+ | `Wire::Binary`；流式 SM4；backend feature（**R14 in 1.3.0**）；SM9 仅内存且默认 off（**R16 in 1.3.1**） | 增量 — **细化 backlog 见 [`design-v1.1.md`](./design-v1.1.md)** |

---

## 6. 明确不做什么

- 复活 Scenario / 业务命名算法  
- 官方 Laravel / ThinkPHP Packagist 包  
- 「防破解」字符串加密 / 壳  
- 默认 ECB / permissive「图方便」  
- 扩展内读 `.env` / Redis 取 key  
- 双轨 API 永久共存  

---

## 7. 成功标准

1. 新同事 10 分钟：只读 README 用 handle 完成 GCM + SM2 签验，不必先懂 hex。  
2. 业务仓 grep 无 `Sm2::sign($skHex`；hex 只出现在 bootstrap `import` 一行。  
3. `xhsm-core` 无 PHP 可单测；KAT 全绿。  
4. PHP 绑定逻辑行较 0.2.7 明显下降（目标 &lt; 70%）。  
5. 威胁模型一页纸，边界无歧义。

---

## 8. 产品决策（已拍板）

| # | 决策 | 结论 | 日期 |
|---|------|------|------|
| D1 | 删除全部静态 hex API？ | **是** | 2026-12-19 |
| D2 | verify 默认改为 LowS？ | **是** | 2026-12-19 |
| D3 | SM4-GCM 引擎 | **保持自研 + KAT** | 2026-12-19 |
| D4 | Options 形态 | **仅关联数组** | 2026-12-19 |
| D5 | Profile | **`fromArray` 进扩展**；env 胶水留 examples | 2026-12-19 |

实施：Phase A（文档/examples）+ Phase B（core 正交枚举）+ Phase C（PHP 1.0.0）按 `docs/migration-v1.md` 推进。

---

## 附录 — 概念对照

| 0.1 / 0.2 | v1 |
|-----------|----|
| Scenario Finance | Profile `gov_der`（sig=Der, wire=Hex） |
| `Signature::register` | 禁止；请求内持有 Key |
| `Format::RAW_HEX` | `sig=Raw, wire=Hex` |
| `Sm2::sign($hex,…)` | `Sm2PrivateKey::import(…)->sign(…)` |
| `allowInsecureEcb` | 显式 insecure 开关 / Profile 字段 |
| 多份 `XhsmCrypto.php` | `examples/_shared` + 各框架薄引用 |

相关：[`threat-model.md`](./threat-model.md) · [`interop.md`](./interop.md) · [`migration-0.2.md`](./migration-0.2.md)
