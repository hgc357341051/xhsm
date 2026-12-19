# Interop notes (xhsm 1.0)

Wire / ecosystem notes for PHP clients and peer implementations.  
Migration: [`migration-0.2.md`](./migration-0.2.md). Threat model: [`threat-model.md`](./threat-model.md).

**Client guide (小程序 / H5 / App / FastAdmin ↔ PHP API):** see Project doc  
`docs/client-php-api-crypto.md` in the Agent Store (architecture, gaps, pitfalls).  
This file stays the in-repo wire contract.

---

## PHP versions

| Policy | Value |
| --- | --- |
| Floor | **PHP 8.1** |
| CI | **8.1–8.4** (Linux PR matrix; Release artifacts same) |
| 8.5+ | Welcome if it builds; not claimed until CI green |

---

## Binary-first (PHP boundary)

| Kind | Rule |
| --- | --- |
| Business data (plaintext, sign input, AAD) | PHP **binary** string |
| Keys / IV | **hex** |
| Ciphertext / signature / digest return | hex (or Base64 per `Format`) |
| Decrypt return | **always binary** |

Do **not** `bin2hex` business data before `Sm2::encrypt` / `Sm3::hash`.

---

## SM2 wire

| Item | xhsm 0.2 |
| --- | --- |
| C1 | **64 bytes** `X\|\|Y`, **no** `04` prefix |
| Default order | `C1C3C2` (also `C1C2C3`, `ASN1`) |
| Signature options | `sig` = `DER`\|`RAW`, `wire` = `HEX`\|`BASE64` (legacy combined `fmt` still accepted) |
| JS verify format | `der-hex` / `raw-hex` / `der-base64` / `raw-base64` |
| Default user id | `1234567812345678` (options key `userId`) |
| Signature **s** policy | Sign **and** verify default **low-s**; pass `policy => PERMISSIVE` for legacy high-s peers |
| Public key | Uncompressed `04\|\|X\|\|Y` hex; **compressed rejected** |
| Empty plaintext | Allowed |
| Integrity | C3 checked → `Exception::ERR_AUTH` on tamper |

**Peer pitfall:** GmSSL / many JS stacks use **65-byte** C1 (`04\|\|X\|\|Y`). Lock a vector before SM2-PKE cross-impl.

### Format map (old Scenario / Signature)

| Old | PHP options | JS (`xhsm-verify`) |
| --- | --- | --- |
| s2 / Finance / Government | `sig=DER, wire=HEX` | `der-hex` |
| s3 / Payment / Uniapp | `sig=RAW, wire=HEX` | `raw-hex` |
| s4 / MiniProgram | `sig=DER, wire=BASE64` | `der-base64` |
| Web | `sig=RAW, wire=BASE64` | `raw-base64` |

---

## SM3

- Input = raw business bytes; output = lowercase hex.  
- Never hash the hex *string* of the payload unless that is the explicit contract.

---

## SM4

| Item | Rule |
| --- | --- |
| GCM | 12-byte nonce; wire = `CT \|\| 16-byte Tag` |
| CBC / CTR | 16-byte IV |
| ECB | Requires `allowInsecureEcb=true` — avoid for API traffic |
| IV | `Sm4::generateIv($mode)`; **never reuse** GCM/CTR nonces |
| Auth fail | `ERR_AUTH` |

**Recommended API field crypto:** SM4-GCM with `{ iv, ct }` hex in JSON over HTTPS.

---

## Frontends

| Need | Package |
| --- | --- |
| SM2 **verify** (H5 / Node) | `js/xhsm-verify` + `sm-crypto` |
| SM2 **verify** (WeChat mini program) | `xhsm-verify/miniprogram` + `miniprogram-sm-crypto` |
| **Encrypt / decrypt** | **Not** in `xhsm-verify` — use `sm-crypto*` and align wire with this doc |

---

## vs openssl / sodium / ext-sm\* / pure PHP

| Stack | Role vs xhsm |
| --- | --- |
| openssl / sodium | TLS / classical crypto — **not** SM2/SM3/SM4 by default |
| ext-sm\* / GmSSL / pure PHP | Possible peers — **wire often differs** (C1 prefix, Format) |
| xhsm | Pure-Rust PHP extension; no runtime libssl for 国密 |

Lock vectors before claiming interop with any peer.

---

## Frameworks / FastAdmin

No official Laravel / Symfony / Yii / Hyperf / **webman** / ThinkPHP / **FastAdmin** Composer SDK.

- Copy `examples/*/` thin helpers; call `Xhsm\*` directly.  
- **FastAdmin** (ThinkPHP5-based): see **`examples/fastadmin/`** — `application/extra/xhsm.php` (or per-addon extra) with **named profiles** (`format` / `mode` / `key_env`). Modules select a profile by name. **Do not** revive Scenario / Signature::register.  
- Long-lived workers (Hyperf, webman, Octane): no process-global crypto registry (0.2 already removed `Signature::register`); SM9 stays feature-off.

---

## Recommended client↔API shape (summary)

1. HTTPS for transport.  
2. Sensitive JSON fields: **SM4-GCM** (`generateIv` + encrypt; client mirrors).  
3. Optional integrity/authorship: **SM2 sign/verify** with one shared `Format` + `userId`.  
4. Prefer SM2 for **signatures**, not as the primary PKE channel, until C1 prefix interop is proven.
