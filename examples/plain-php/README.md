# plain-php

CLI / FPM: call `Xhsm\*` directly or copy `XhsmCrypto.php`.

```bash
php -d extension=/path/to/libxhsm.so -r 'echo Xhsm\Sm3::hash("abc");'
```

No process-global crypto config. Do not log private keys.
