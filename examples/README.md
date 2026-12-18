# Examples (thin helpers only)

Official policy: **no** Packagist framework SDKs (`xhsm/laravel`, `xhsm/webman`, `xhsm/thinkphp`, …).

```text
examples/
  plain-php/     # CLI / FPM
  laravel/       # Octane note
  symfony/
  yii/
  hyperf/        # Swoole / coroutine note
  webman/        # workerman long-lived workers
  thinkphp/      # example-level only (old php/ package removed)
  fastadmin/     # TP5-style named profiles + thin helper (no Packagist SDK)
```

Pattern: call `Xhsm\Sm2` / `Sm3` / `Sm4` / `Format` directly, or copy a thin Helper.  
**FastAdmin:** named config profiles (`format` / `mode`), not Scenario classes — see `fastadmin/`.  
Long-lived runtimes (Hyperf, webman, Octane): no process-global crypto registry; SM9 stays feature-off (no tempfile).
