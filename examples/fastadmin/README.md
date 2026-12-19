# FastAdmin (example-level)

FastAdmin is ThinkPHP-based. There is **no** Packagist `xhsm/fastadmin` package.

## Install

1. Install **ext-xhsm ≥ 1.2** on the PHP that serves FastAdmin (PHP **≥ 8.1**).
2. Copy `config_xhsm.php` → `application/extra/xhsm.php` (or per-addon `addons/<name>/extra/xhsm.php` and load it yourself).
3. Copy `XhsmHelper.php` → e.g. `application/common/XhsmHelper.php` (adjust namespace).
4. Put secrets in `.env` / server env — **never** commit real keys.
5. Hardened prod: `xhsm.allow_hex_keys=0` + profile `'key_encoding' => 'BASE64'` (Base64 of raw key bytes). Migrate once while HEX is still allowed — see [`docs/migration-v1.1.md`](../../docs/migration-v1.1.md).

## Profiles (not Scenario)

| Profile name | Use | Wire |
| --- | --- | --- |
| `api_body_gcm` | Encrypt/decrypt API JSON body | SM4-GCM, `iv`+`ct` hex |
| `payment_raw_hex` | Payment-style SM2 sign | `sig=RAW`, `wire=HEX` |
| `miniprogram_der_b64` | Mini program verifies server sig | `sig=DER`, `wire=BASE64` |
| `sm2_field` | Optional single-field SM2-PKE | `C1C3C2`, C1 **no** `04` |

Config uses **`alg`** (`sm4` / `sm2_sign` / `sm2_pke`); legacy `kind` is still accepted by the helper and by `Profile::fromArray`.

Modules pick a profile **by name** in controller code:

```php
$out = \app\common\XhsmHelper::encryptBody('api_body_gcm', $json);
$ok  = \app\common\XhsmHelper::verify('miniprogram_der_b64', $body, $sig);
```

## Env example

```bash
# key_encoding=HEX (default; needs allow_hex_keys=1)
XHSM_API_SM4_KEY=0123456789abcdef0123456789abcdef
XHSM_PAY_SM2_SK=...
XHSM_PAY_SM2_PK=04...

# key_encoding=BASE64 (prod with allow_hex_keys=0)
# XHSM_API_SM4_KEY=$(php -r 'echo base64_encode(hex2bin("0123456789abcdef0123456789abcdef"));')
```

See in-repo [`docs/interop.md`](../../docs/interop.md) for wire contracts and peer pitfalls.
