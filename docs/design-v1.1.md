# xhsm design v1.1 — deeper redesign after 1.0.0

> **Status:** **1.1.0** (R1–R6) + **1.2.x** (R7–R13, R15) + **1.3.0** (R14) + **1.3.1** (R16 SM9) + **1.3.2** (deep-dig) + **1.3.3** (GCM stream / batch / ergonomics) + **1.4.0** (opts-first SM2 / PKE caps / Engine bridge) + **1.5.0** (shared wire / SM4 caps / Engine bridges) + **1.6.0** (Engine opts / Format hard-remove / SM4 AAD·stream caps) + **1.7.0** (options unknown-key / libsm compile-out / MAX_BATCH / Codec Base64URL) + **1.8.0** (HEX default deny / binary IV / timing·DoS).  
> **Baseline:** PHP **1.0.0** on `main` (PR #12) implements design-v1 D1–D5 / Phase C.  
> **Constraints:** Binary-first; no Scenario revival; no fake anti-RE; opaque keys; KATs stay green.

Related: [`design-v1.md`](./design-v1.md) (D1–D5 authority) · [`migration-v1.md`](./migration-v1.md) · [`threat-model.md`](./threat-model.md)

---

## 0. Why another pass

1.0.0 fixed the **PHP public mind** (deleted static hex, Sig×Wire options, LowS default, `Profile::fromArray`). It did **not** finish Phase B/D:

| design-v1 promise | After 1.0.0 |
|-------------------|-------------|
| `engine/` + swappable default | Missing — free functions only |
| Kill welded `Format::{DerHex,…}` | Core still centers `Format`; `from_parts` rejects Binary/Base64Url |
| `Wire::Binary` / Base64Url | Parseable, then `ERR_UNSUPPORTED` |
| Streaming SM4 | Missing |
| Split fat `sm2.rs` (~650 LOC) | Still one file |
| Ciphertext / IV use `Wire` | Still hardcoded hex |
| PHP binding &lt; 70% of 0.2.7 LOC | ~80% |
| JS aligned to Sig×Wire + LowS | Still combined `der-hex`… |
| examples `_shared` | Still copy-paste helpers |

**Phase A–C covered the cut; not the reshape.**

---

## 1. Harder principles (on top of P1–P6)

| # | Rule |
|---|------|
| **P7** | Every on-wire blob (sig, digest, **ciphertext, IV**) uses the same `Wire` vocabulary |
| **P8** | Core crypto consumes `SigEncoding` + raw bytes; Wire lives only at codec boundaries |
| **P9** | `Default` impls match documented safe defaults (`LowS`, SM4 `Gcm`) |

Still refuse: Scenario, Packagist framework SDKs, string obfuscation “anti-RE”, permanent dual APIs, env/Redis inside the extension.

---

## 2. Ranked destructive backlog

| Rank | Item | Break | Notes |
|------|------|-------|-------|
| **R1** | Ship `Wire::Binary` + `Wire::Base64Url` for signatures | Additive | **Done in 1.1.0** |
| **R2** | SM4 + SM2-PKE ciphertext honor `wire` (default Hex); IV binary since **1.8.0** | Soft | **Done in 1.1.0**; IV binary **1.8.0** |
| **R3** | Core path is `SigWire` / `SigEncoding`×`WireEncoding`; `Format` = legacy alias | Core | **Done in 1.1.0** |
| **R4** | Thin `engine::{Sm2,Sm3,Sm4}` traits + Default backends | Additive | **Done in 1.1.0** |
| **R5** | SM4-CTR streaming (core + PHP); GCM stream later | Additive | **Done in 1.1.0** (CTR); **GCM encrypt stream in 1.3.3** |
| R6 | Align `Sm2SigPolicy` / `Sm4Options` `Default` | Soft | **Done in 1.1.0** |
| R7 | Split `sm2.rs` → sign / pke / keygen | None | **Done in 1.2.0** |
| R8 | Gated `export(Encoding)`; deprecate bare `toHex` | Soft | **Done in 1.2.0**; BINARY in 1.2.2; **HEX ini deny + E_USER_DEPRECATED in 1.2.3**; **prod HEX=0 path in 1.2.4**; **default stays 1, deny-before-deprecation in 1.2.5** |
| R9 | Profile reject unknown keys; core `profile.rs`; align FastAdmin `alg` | Soft | **Done in 1.2.0** |
| R10 | `__debugInfo` redact; deny serialization | Soft | **Done in 1.2.0** |
| R11 | JS: Sig×Wire + Base64Url/Binary + LowS; CI runs tests | Soft | **Done in 1.2.0** (legacy format kept) |
| R12 | `examples/_shared`; stop per-call hex import in helpers | Docs | **Done in 1.2.0** |
| R13 | Extract `kat/`; unify dual SM3 digesters | None | **Done in 1.2.0** |
| R14 | Real backend features (`engine-libsm` / rustcrypto) | Feature | **Done in 1.3.0**; **libsm compile-out in 1.7.0** (`--no-default-features --features engine-rustcrypto`) |
| R15 | Remove or quarantine `docs/archive/trae` | Docs | **Done in 1.2.0** (quarantine) |
| R16 | SM9 in-memory only, default off | Feature | **Done in 1.3.1** (libsmx; Cargo `sm9`) |
| — | Scenario / fake anti-RE / official Packagist SDKs | — | **Permanent no** |

---

## 3. Tranche 1.1.0 (implement now)

**In:** R1–R5, plus cheap R6/R10 if clean. Workspace version **1.1.0**.

**Out:** R8 export gate, R11 JS rewrite, R12 examples fold, R14 backend features, R16 SM9.

### Success checks

1. Sign/verify roundtrip with `wire => BINARY` and `BASE64_URL`.
2. SM4 encrypt with `wire => BINARY` returns raw bytes (not hex).
3. `cargo test -p xhsm-core` KATs green; PHP smoke covers Binary.
4. `engine` module exists; Default delegates current implementations.
5. CTR stream output matches one-shot CTR for same key/iv/plaintext.

---

## 4. Queued after 1.1

1. **1.2 security surface:** R8 export gating, R9 Profile unknown keys, finish R10.  
2. **Interop:** R11 JS + CI.  
3. **Hygiene:** R7 split, R12 `_shared`, R13 `kat/`, R15 archive.  
4. **Backends:** R14 landed in 1.3.0 — see §6.

---

## 5. Migration sketch (1.0 → 1.1)

| 1.0 | 1.1 |
|-----|-----|
| `Wire::HEX` / `BASE64` only | + `BINARY`, `BASE64_URL` |
| Ciphertext always hex | Optional `'wire' => Wire::*` on encrypt/decrypt (default Hex) |
| No streaming | `Xhsm\Sm4Ctr` (name may be `Sm4::ctrStream`) for CTR |
| — | No required code change if you keep defaults |

Full table lands in CHANGELOG / a short `migration-v1.1` note with the impl PR.

---

## 6. Backends (R14 / 1.3.0)

| Feature | Default | Effect |
|---------|---------|--------|
| `engine-libsm` | **on** | SM2 free functions + `DefaultSm2Engine` (libsm ECC + in-crate PKE) |
| `engine-rustcrypto` | **off** | Adds `RustCryptoSm2Engine` (`sm2` 0.14); inject via `Sm2Engine` |

- SM3/SM4 already use RustCrypto crates; not switched by these features.
- PHP / Binary / Wire / SigPolicy contracts unchanged; production path stays libsm unless an app injects the RustCrypto engine.
- `engine-rustcrypto` needs a recent rustc (elliptic-curve 0.14 / MSRV ~1.87+). CI runs both feature sets on `stable`.
- Engine traits expose `Sm2SignOpts` / `Sm2EncryptOpts` (user id, LowS, optional C1 `0x04` prefix).
- **1.4.0:** option bags live in `sm2` (engine re-exports); free functions are opts-first; PHP bridge calls `DefaultSm2Engine`; PKE/SM9 size caps (1 MiB).
- **1.5.0:** shared `sm2::wire` for libsm + RustCrypto; SM4 one-shot 16 MiB cap; PHP SM3/SM4/SM9 via `Default*Engine`; `Format` soft-deprecated; batch shorts encoding-only.
- **1.6.0:** `Sm2Engine` encoding-only shorts + `decrypt_with_opts(Sm2EncryptOpts)`; `Format` hard-removed; SM4 AAD 16 MiB + stream 256 MiB; no `sm4-gcm` feature.
- **1.7.0:** PHP options unknown-key reject; R14 libsm compile-out (`--no-default-features --features engine-rustcrypto`); `MAX_BATCH` 10_000; `Codec` Base64URL; HEX stream / bare `Sm3Hasher` deprecated.
- **1.8.0:** `allow_hex_keys` default 0; SM4 IV raw binary; LowS/HMAC timing hygiene; `MAX_HASH_INPUT` / `MAX_SIGN_MESSAGE`; remove empty `ecb` feature; GCM decrypt scratch wipe.
