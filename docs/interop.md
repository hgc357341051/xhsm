# Interop notes (xhsm 1.9.1)

Workspace **1.9.1**: `Format` removed; `sig`+`wire` only; SM4 AAD capped at **16 MiB** (streams **256 MiB**); SM3 input ≤ **256 MiB**; SM2 messages ≤ **1 MiB**; `Sm2Engine` opts-first; PHP options reject legacy `fmt`/`format` **and unknown keys**; SM2 batch ≤ **10_000** items **and** ≤ **16 MiB** total message bytes (`MAX_BATCH_BYTES`); PHP `xhsm.max_batch` may lower the item ceiling; HEX keys denied by default; SM4 IV raw binary; **ciphertext default Wire BINARY**; `Encoding::BASE64`; `Sm4Key::generate`/`seal`/`wipe`; verify bad wire → `false`; optional RC-only build without libsm.

Wire / ecosystem notes for PHP clients and peer implementations.  
Migration: [`migration-v1.md`](./migration-v1.md), [`migration-v1.1.md`](./migration-v1.1.md).  
Threat model: [`threat-model.md`](./threat-model.md).

**Binary-first; opaque keys; Sig×Wire; no Packagist framework SDKs.**

---

## PHP versions

| Policy | Value |
| --- | --- |
| Floor | **PHP 8.1** |
| CI | **8.1–8.4** (Linux PR matrix) |
| 8.5+ | Welcome if it builds; not claimed until CI green |

---

## Binary-first (PHP boundary)

| Kind | Rule |
| --- | --- |
| Business data (plaintext, sign input, AAD) | PHP **binary** string |
| Keys | Prefer `Encoding::BINARY` or `Encoding::BASE64`; HEX only when `xhsm.allow_hex_keys=1` (**default `0`**) |
| Hardened env keys | `import(Encoding::BASE64, getenv(…))` or BINARY file |
| IV / nonce | **raw binary** (from `nonce` / `generateIv`; ≥1.8.0) |
| Signature return | per options `wire` (default **HEX** with DER) |
| Ciphertext return | per options `wire` (default **BINARY** ≥1.9；also HEX / BASE64 / BASE64URL) |
| SM3 digest return | lowercase hex (`hash`) or raw 32B (`hashBinary`) |
| Decrypt return | **always binary** |
| Decrypt errors | Wire + crypto failures → `ERR_AUTH` |
| Verify errors | Bad wire → **`false`**（≥1.9；无 Decode 预言机） |
| Options typing | Present known keys must be correct PHP types (string/bool); AAD is binary-safe |

Do **not** `bin2hex` business data before encrypt / hash / sign.

**Default `xhsm.allow_hex_keys=0`:** see [`migration-v1.1.md`](./migration-v1.1.md). Sealed SM4 storage: `Sm4Key::seal` / `unseal` or `Codec::packIvCt`.

---

## Sig × Wire matrix (SM2 signatures)

| Sig \ Wire | HEX | BASE64 | BASE64URL | BINARY |
| --- | --- | --- | --- | --- |
| **DER** | PHP ✓ · JS ✓ · `_shared` default | PHP ✓ · JS ✓ | PHP ✓ · JS ✓ | PHP ✓ · JS ✓ |
| **RAW** | PHP ✓ · JS ✓ | PHP ✓ · JS ✓ | PHP ✓ · JS ✓ | PHP ✓ · JS ✓ |

PHP / JS options: **`sig` + `wire` only** (legacy welded `fmt`/`format` removed in 1.6.0).  
Default **LowS** on sign **and** verify (PHP + JS); aliases `LOW-S` / `LEGACY`; unknown policy throws in JS; use `policy => PERMISSIVE` for legacy high-s peers.  
Peer: `sm-crypto` **^0.5.0** (0.3.x has DSA forgery + weak-RNG advisories).

### Format map (old Scenario / Signature → Sig×Wire)

| Old | PHP / JS options |
| --- | --- |
| s2 / Finance / Government | `sig=DER, wire=HEX` |
| s3 / Payment / Uniapp | `sig=RAW, wire=HEX` |
| s4 / MiniProgram | `sig=DER, wire=BASE64` |
| Web | `sig=RAW, wire=BASE64` |

---

## SM2-PKE

| Item | xhsm 1.4 |
| --- | --- |
| C1 | **64 bytes** `X\|\|Y`, **no** `04` prefix |
| Default order | `C1C3C2` (also `C1C2C3`, `ASN1`) |
| Ciphertext `wire` | BINARY (default ≥1.9) / HEX / BASE64 / BASE64URL |
| Public key | Uncompressed `04\|\|X\|\|Y` hex; **compressed rejected** |
| Empty plaintext | Allowed |
| Max plaintext / C2 | **1 MiB** (`MAX_PLAINTEXT`; oversize encrypt → `InvalidParam`; oversize decrypt → `Auth`) |
| Integrity | C3 checked → `Exception::ERR_AUTH` on tamper |
| Decrypt errors | Core + PHP blur wire+malformed+auth → `Auth` / `ERR_AUTH` |

**Peer pitfall:** GmSSL / Tongsuo often use **65-byte** C1 (`04\|\|X\|\|Y`).  
**xhsm ≥ 1.2.3 decrypt:** dual-tries canonical 64B C1, then strips a leading `04` on Auth/Decode fail.  
**Encrypt to those peers:** PHP `['c1Prefix' => true]` or Rust `Sm2EncryptOpts { uncompressed_c1_prefix: true, .. }`.  
**sm-crypto ≥ 0.5:** ciphertext C1 is **64B X‖Y without `04`** (same layout as xhsm); format locked by `tests/vectors/sm2_pke_format.json` + live Node check.  
**GmSSL CLI capture** of third-party CT+SK still optional; synthetic prefix lock is in `sm2_pke_gmssl_c1.json` + core unit tests.

---

## SM3

- Input = raw business bytes; output = lowercase hex (64 chars).  
- No Wire option for digests.  
- Never hash the hex *string* of the payload unless that is the explicit contract.  
- HMAC verify: `Sm3::hmacVerify($key, $data, $tag)` (raw 32B or hex from `hmac`) — constant-time; avoid `$a === $b`.

---

## SM4

| Mode | Nonce/IV | Notes |
| --- | --- | --- |
| **GCM** (default) | 12-byte raw nonce from `nonce` | Wire = `CT \|\| 16-byte Tag`; default ciphertext `wire=BINARY`（≥1.9）；**encrypt stream** `gcmEncryptStream`；**seal**/`unseal` packs IV‖CT；decrypt one-shot |
| **CBC** | 16-byte IV | Padding failures blurred |
| **CTR** | 16-byte IV | + `Sm4Ctr` / `Sm4Key::ctrStream` for large bodies |
| **ECB** | — | Requires `allowInsecureEcb=true`; avoid for API traffic |

**Never reuse** GCM/CTR nonces. Recommended API field crypto: SM4-GCM `{ iv, ct }` hex over HTTPS.

---

## Native PHP / peer matrix

| Stack | SM2 / SM3 / SM4 | Wire vs xhsm | Status |
| --- | --- | --- | --- |
| **Stock PHP `openssl` / `sodium`** | **No** SM* on common distro builds | N/A | Use for TLS/RSA/AES only |
| **Tongsuo / GmSSL-linked PHP** | Possible with custom builds | Often 65B C1 + `04`; ASN.1 habits differ | Decrypt dual-try ≥ 1.2.3; encrypt `c1Prefix` |
| **GmSSL CLI / libgmssl** | Yes | Same C1 form | Synthetic prefix lock in-repo; no CLI bridge |
| **PECL / ext-sm\*** | Varies | Unstandardized | Treat formats as untrusted |
| **pure-PHP SM libs** | Slow; format drift | Often hex + C1-with-04 | Vector-lock required |
| **`sm-crypto` ≥ 0.5 / miniprogram** | Yes | RAW hex default; DER via `der:true`; PKE C1 **64B** (no `04`) | Verify via `xhsm-verify`; encrypt **not** wrapped |
| **xhsm (this repo)** | Pure Rust extension | Canonical Sig×Wire; C1 64B | Reference |

xhsm does **not** link libssl for 国密.

---

## Crypto backends (Rust / R14)

| Feature | Default | Who uses it |
| --- | --- | --- |
| `engine-libsm` | **on** | PHP free functions + `DefaultSm2Engine` (libsm SM2); compile-out with `--no-default-features --features engine-rustcrypto` |
| `engine-rustcrypto` | **off** | Optional `RustCryptoSm2Engine` — same Sig×Wire / 64B C1 contracts when injected |

SM3/SM4 are always RustCrypto crates. Enabling `engine-rustcrypto` does not change PHP wire defaults. Cross-engine sign/PKE roundtrips are covered in core tests when the feature is on.

---

## Frontends

| Need | Package |
| --- | --- |
| SM2 **verify** (H5 / Node) | `js/xhsm-verify` + `sm-crypto` |
| SM2 **verify** (WeChat mini program) | `xhsm-verify/miniprogram` + `miniprogram-sm-crypto` |
| **Encrypt / decrypt** | **Not** in `xhsm-verify` — use `sm-crypto*` + SM2-PKE checklist above |

---

## Frameworks / long-lived workers

No official Laravel / Symfony / Yii / Hyperf / webman / ThinkPHP / FastAdmin / Octane / Swoole Composer SDK.

| Example | Role |
| --- | --- |
| `examples/_shared/XhsmCrypto.php` | Opaque-handle bootstrap; DER×HEX sign/verify; fingerprint cache; HEX\|BASE64\|BINARY |
| `examples/{laravel,yii,thinkphp,webman,hyperf,plain-php}/` | `require` `_shared` |
| `examples/symfony/` | DI-shaped signer; import once at construct (`$encoding`) |
| `examples/fastadmin/` | Named **Profile**s (`alg`, `key_encoding`), SM4-GCM body, multi Sig×Wire, SM2-PKE field |

**Worker rules (Hyperf / webman / Octane / Swoole):** no process-global crypto registry; static handle caches OK for fixed keys; do not key caches by hex material; SM9 stays **Cargo feature-off** unless you explicitly rebuild with `sm9`; rotate keys ⇒ new handle / restart worker.

---

## Vector lock policy

Interop is **claimed only** with committed KAT / cross-lang vectors.

| Exists today | Missing |
| --- | --- |
| Core SM4-GCM KATs; SM2 LowS unit tests; PHP smoke; `xhsm-verify` signature vectors; SM2-PKE **format** lock; GmSSL-style C1 dual-try unit tests + `sm2_pke_gmssl_c1.json` | Third-party GmSSL CLI CT+SK capture (optional polish); full PHP↔sm-crypto PKE roundtrip in CI; PECL peers |
