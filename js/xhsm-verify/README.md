# xhsm-verify

Frontend SM2 **verify-only** helper for PHP [xhsm](../..) **≥ 1.2**. Converts Sig×Wire encodings and calls `sm-crypto` / `miniprogram-sm-crypto`.

Default **LowS** policy matches PHP: signatures with `s > n/2` verify `false`.

## Install

```bash
npm install xhsm-verify
npm install sm-crypto            # web / Node
# or: npm install miniprogram-sm-crypto
```

## API

```js
const { verifySignature } = require('xhsm-verify/web');

// Preferred (1.2+)
const ok = verifySignature(
  'hello',
  sig,
  '04....',
  { sig: 'DER', wire: 'HEX', policy: 'LOW_S', userId: '1234567812345678' }
);

// Legacy combined format still accepted
verifySignature(msg, sig, pk, { format: 'der-hex' });
```

`wire`: `HEX` | `BASE64` | `BASE64URL` | `BINARY`  
`sig`: `DER` | `RAW`  
`policy`: `LOW_S` (default) | `PERMISSIVE`

Also: `base64ToHex` / `hexToBase64` / `base64UrlToHex` / `binaryToHex` — **strict**.

## Entries

| Entry | Peer |
| --- | --- |
| `xhsm-verify` / `xhsm-verify/web` | `sm-crypto` |
| `xhsm-verify/miniprogram` | `miniprogram-sm-crypto` |

## Vectors

`test/vectors.json` has **no private keys**.

## Not in scope

Encrypt/decrypt — verify only. Align SM2-PKE peers with `docs/interop.md` (C1 **64B**, no `04`).
