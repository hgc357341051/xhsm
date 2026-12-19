# FastAdmin (example-level)

FastAdmin is ThinkPHP-based. There is **no** Packagist `xhsm/fastadmin` package.

## Install

1. Install **ext-xhsm ≥ 1.2** on the PHP that serves FastAdmin (PHP **≥ 8.1**).
2. Copy `config_xhsm.php` → `application/extra/xhsm.php` (or per-addon `addons/<name>/extra/xhsm.php` and load it yourself).
3. Copy `XhsmHelper.php` → e.g. `application/common/XhsmHelper.php` (adjust namespace).
4. Put secrets in `.env` / server env — **never** commit real hex keys.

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
XHSM_API_SM4_KEY=0123456789abcdef0123456789abcdef
XHSM_PAY_SM2_SK=...
XHSM_PAY_SM2_PK=04...
XHSM_MP_SM2_SK=...
XHSM_MP_SM2_PK=04...
```

See in-repo [`docs/interop.md`](../../docs/interop.md) for wire contracts and peer pitfalls.
