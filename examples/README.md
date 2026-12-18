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
```

Pattern: call `Xhsm\Sm2` / `Sm3` / `Sm4` / `Format` directly, or copy a ≤30-line Helper.  
Long-lived runtimes (Hyperf, webman, Octane): no process-global crypto registry; SM9 stays feature-off (no tempfile).
