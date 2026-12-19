# 示例（thin helpers only）

完整中文使用说明书见仓库根目录 [`README.md`](../README.md)（安装、php.ini、快速上手、密钥生命周期、编码、批量/流式、安全、GmSSL、FAQ）。

官方政策：**无** Packagist 框架 SDK（`xhsm/laravel`、`xhsm/webman`、`xhsm/thinkphp`，…）。

```text
examples/
  _shared/       # XhsmCrypto.php — 各框架目录 require
  plain-php/     # CLI / FPM
  laravel/       # Octane 说明
  symfony/       # 构造时 import 一次
  yii/
  hyperf/        # Swoole / 协程说明
  webman/        # workerman 长驻
  thinkphp/      # 仅示例级
  fastadmin/     # 命名 Profile（alg）+ SM4/SM2 helpers
```

模式：`require` `examples/_shared/XhsmCrypto.php`，或直接调用 `Xhsm\Sm2` / `Sm3` / `Sm4` / `Sig` / `Wire`。  
**FastAdmin：** 命名配置 profile（`alg` / `sig` / `wire` / `mode` / `key_encoding`），不是 Scenario 类。  
**生产 HEX 拒绝：** `_shared` / FastAdmin / Symfony 支持 `BASE64` 或 `BINARY` 引导 — 见根 README §5 与 [`docs/migration-v1.1.md`](../docs/migration-v1.1.md)。  
长驻运行时（Hyperf、webman、Octane）：无进程级 crypto registry；勿用密钥 hex 做缓存键；请求结束对句柄 `wipe()`；SM9 默认 Cargo feature 关闭，除非显式 `--features sm9` 重建。
