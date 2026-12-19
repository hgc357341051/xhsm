# xhsm-verify

前端 SM2 **仅验签** 工具，配合 PHP [xhsm](../..) **≥ 1.9**。负责 Sig×Wire 解码后调用 `sm-crypto` / `miniprogram-sm-crypto`。

默认 **LowS**，与 PHP 一致：`s > n/2` 的签名验签为 `false`。坏 wire / 形态 → `false`（不抛 Decode 类错误）。

## 安装

```bash
npm install xhsm-verify
npm install sm-crypto            # Web / Node
# 或: npm install miniprogram-sm-crypto
```

## API

```js
const { verifySignature } = require('xhsm-verify/web');

const ok = verifySignature(
  'hello',
  sig,
  '04....',
  { sig: 'DER', wire: 'HEX', policy: 'LOW_S', userId: '1234567812345678' }
);
```

`wire`: `HEX` | `BASE64` | `BASE64URL` | `BINARY`  
`sig`: `DER` | `RAW`  
`policy`: `LOW_S`（默认）| `PERMISSIVE`

另有：`base64ToHex` / `hexToBase64` / `base64UrlToHex` / `binaryToHex`（严格）。  
批量：`verifyMany([{msg,sig}, …], publicKey, options)`（上限 10_000）。

## 入口

| 入口 | Peer |
| --- | --- |
| `xhsm-verify` / `xhsm-verify/web` | `sm-crypto` |
| `xhsm-verify/miniprogram` | `miniprogram-sm-crypto` |

## 向量

`test/vectors.json` **不含私钥**。

## 不在范围

加解密 — 仅验签。SM2-PKE 互通见仓库 `docs/interop.md`（C1 **64B**，无 `04`）。
