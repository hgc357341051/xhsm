# xhsm-verify

Frontend SM2 **verify-only** helper for PHP [xhsm](../..) 0.2. Converts Format encodings and calls `sm-crypto` / `miniprogram-sm-crypto`.

## Install

```bash
npm install xhsm-verify
npm install sm-crypto            # web / Node
# or: npm install miniprogram-sm-crypto
```

## API (positional — matches `index.d.ts`)

```js
const { verifySignature } = require('xhsm-verify/web');

const ok = verifySignature(
  'hello',                 // msg — same bytes as PHP signed
  sig,                     // hex or base64 depending on format
  '04....',                // public key hex
  { format: 'der-hex', userId: '1234567812345678' }
);
```

`format`: `der-hex` | `raw-hex` | `der-base64` | `raw-base64` (same names as `Xhsm\Format`, kebab-case).

Also: `base64ToHex` / `hexToBase64` — **strict** (illegal chars / odd hex throw).

## Entries

| Entry | Peer |
| --- | --- |
| `xhsm-verify` / `xhsm-verify/web` | `sm-crypto` |
| `xhsm-verify/miniprogram` | `miniprogram-sm-crypto` |

## Vectors

`test/vectors.json` has **no private keys**. Each Format sample may be an independent signature (not four encodings of one).

## Not in scope

Encrypt/decrypt — verify only.
