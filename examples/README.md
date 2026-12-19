# Examples (thin helpers only)

Official policy: **no** Packagist framework SDKs (`xhsm/laravel`, `xhsm/webman`, `xhsm/thinkphp`, …).

```text
examples/
  _shared/       # XhsmCrypto.php — require from framework dirs
  plain-php/     # CLI / FPM
  laravel/       # Octane note
  symfony/       # import hex once at construct
  yii/
  hyperf/        # Swoole / coroutine note
  webman/        # workerman long-lived workers
  thinkphp/      # example-level only
  fastadmin/     # named Profile (alg) + SM4/SM2 helpers
```

Pattern: `require` `examples/_shared/XhsmCrypto.php`, or call `Xhsm\Sm2` / `Sm3` / `Sm4` / `Sig` / `Wire` directly.  
**FastAdmin:** named config profiles (`alg` / `sig` / `wire` / `mode`), not Scenario classes.  
Long-lived runtimes (Hyperf, webman, Octane): no process-global crypto registry; do not cache handles keyed by hex; SM9 stays feature-off.
