# Examples (thin helpers only)

Official policy: **no** Packagist framework packages (`xhsm/laravel`, `xhsm/webman`, …).

Planned layout (Phase 4):

```text
examples/
  plain-php/
  laravel/
  symfony/
  yii/
  hyperf/
  webman/      # workerman long-lived workers — same rules as Swoole/Hyperf
  thinkphp/    # example-level only (Phase 0 freeze)
```

Shared pattern: call `Xhsm\Sm2` / `Sm3` / `Sm4` / `Format` directly, or copy a ≤30-line Helper.  
Long-lived runtimes (Hyperf, webman, Octane): no process-global crypto registry; no SM9 tempfile.
