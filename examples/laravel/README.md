# laravel

Copy `XhsmCrypto.php` → `app/Support/XhsmCrypto.php`.

In `config/services.php`:

```php
'xhsm' => [
    'private_key_hex' => env('XHSM_SK'),
    'public_key_hex'  => env('XHSM_PK'),
],
```

Composer: `"ext-xhsm": "*"` under `require` / `suggest`.  
**Octane:** workers are long-lived — never restore a Signature registry; keys from config each call is fine.
