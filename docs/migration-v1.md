# Migrating to xhsm 1.0

xhsm **1.0.0 is a breaking release**. Prefer opaque keys; static hex crypto APIs are gone.

## Deleted / replaced

| 0.2 | 1.0 |
| --- | --- |
| `Sm2::sign($hex, …)` / `verify` / `encrypt` / `decrypt` (+ `*WithOptions` / `*WithId`) | `$sk->sign($data, $opts)` / `$pk->verify(…)` / `$pk->encrypt` / `$sk->decrypt` |
| `Sm4::encrypt($keyHex, …)` / `decrypt` (+ `*WithOptions`) | `Sm4Key::import('HEX', $key)->encrypt($iv, $data, $opts)` |
| `Sm2::generateKeyPair()` → `['private_key'=>hex,…]` | `Sm2::generateKeyPair()` → `Sm2KeyPair` handles |
| `generateKeyPairHandles()` | renamed into `generateKeyPair()` |
| `Format::DER_HEX` / `RAW_HEX` / … | `Sig::DER`/`RAW` × `Wire::HEX`/`BASE64` in options |
| Verify default `PERMISSIVE` | Verify default **`LOW_S`** (pass `policy => PERMISSIVE` for legacy peers) |
| SM4 options default CBC | SM4 options default **GCM** |

## Before → after

```php
// 0.2
$pair = Xhsm\Sm2::generateKeyPair();
$sig = Xhsm\Sm2::sign($pair['private_key'], $body, Xhsm\Format::DER_HEX);

// 1.0
$pair = Xhsm\Sm2::generateKeyPair();
$sig = $pair->getPrivateKey()->sign($body, [
    'sig' => Xhsm\Sig::Der,
    'wire' => Xhsm\Wire::Hex,
]);
```

```php
// 0.2
$ct = Xhsm\Sm4::encrypt($keyHex, $iv, $plain, Xhsm\Sm4::MODE_GCM);

// 1.0
$key = Xhsm\Sm4Key::import('HEX', $keyHex);
$ct = $key->encrypt($iv, $plain); // default mode GCM
```

## Profile

```php
Xhsm\Profile::fromArray([
    'alg' => 'sm2_sign',
    'sig' => 'RAW',
    'wire' => 'HEX',
    'policy' => 'LOW_S',
]);
// Env loading stays in application / examples glue — not inside the extension.
```

## Design

See [`design-v1.md`](./design-v1.md) (decisions D1–D5).
