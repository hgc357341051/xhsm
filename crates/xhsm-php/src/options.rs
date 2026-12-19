//! Parse PHP associative arrays for optional crypto parameters (v1: assoc only).
//!
//! Known keys that are present must have the correct PHP type — wrong types
//! (e.g. `mode => 1`, `allowInsecureEcb => 1`, non-UTF-8 mode strings) are
//! rejected with `InvalidParam` instead of silently falling back to defaults.
//! **Unknown keys are rejected** (parity with Profile) so typos cannot silently
//! leave LowS / GCM / Hex defaults in place.
//! AAD is read as raw zend bytes (binary-safe), not UTF-8 `str()`.

use ext_php_rs::types::array::ArrayKey;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::error::{Error, Result};
use xhsm_core::format::{SigEncoding, SigWire, Sm2CipherMode, Sm2SigPolicy, Sm4Mode, WireEncoding};
use xhsm_core::sm2;
use xhsm_core::sm4::Sm4Options;

pub struct Sm4CryptoOptions {
    pub mode: Sm4Mode,
    pub aad: Vec<u8>,
    pub allow_insecure_ecb: bool,
    pub wire: WireEncoding,
}

const SM4_KEYS: &[&str] = &["mode", "aad", "allowInsecureEcb", "wire"];

pub fn parse_sm4_options(ht: &ZendHashTable) -> Result<Sm4CryptoOptions> {
    reject_unknown_keys(ht, SM4_KEYS)?;
    let mode = match require_string(ht, "mode")? {
        Some(s) => Sm4Mode::parse(&s)?,
        None => Sm4Mode::Gcm,
    };
    let aad = require_bytes(ht, "aad")?.unwrap_or_default();
    let allow_insecure_ecb = require_bool(ht, "allowInsecureEcb")?.unwrap_or(false);
    let wire = parse_wire_opt(ht)?;
    Ok(Sm4CryptoOptions {
        mode,
        aad,
        allow_insecure_ecb,
        wire,
    })
}

impl From<Sm4CryptoOptions> for Sm4Options {
    fn from(o: Sm4CryptoOptions) -> Self {
        Sm4Options {
            mode: o.mode,
            allow_insecure_ecb: o.allow_insecure_ecb,
        }
    }
}

pub struct Sm2SignOptions {
    pub sig_wire: SigWire,
    pub sig_policy: Sm2SigPolicy,
    pub user_id: Option<String>,
}

const SM2_SIGN_KEYS: &[&str] = &[
    "sig",
    "wire",
    "policy",
    "sigPolicy",
    "userId",
    "user_id",
    // Rejected explicitly in parse_sig_wire with a migration message:
    "fmt",
    "format",
];

pub fn parse_sm2_sign_options(ht: &ZendHashTable) -> Result<Sm2SignOptions> {
    reject_unknown_keys(ht, SM2_SIGN_KEYS)?;
    let sig_wire = parse_sig_wire(ht)?;
    let sig_policy = match require_string(ht, "policy")?.or(require_string(ht, "sigPolicy")?) {
        Some(s) => Sm2SigPolicy::parse(&s)?,
        None => sm2::DEFAULT_SIGN_POLICY,
    };
    let user_id = require_string(ht, "userId")?.or(require_string(ht, "user_id")?);
    Ok(Sm2SignOptions {
        sig_wire,
        sig_policy,
        user_id,
    })
}

pub struct Sm2VerifyOptions {
    pub sig_wire: SigWire,
    pub sig_policy: Sm2SigPolicy,
    pub user_id: Option<String>,
}

pub fn parse_sm2_verify_options(ht: &ZendHashTable) -> Result<Sm2VerifyOptions> {
    reject_unknown_keys(ht, SM2_SIGN_KEYS)?;
    let sig_wire = parse_sig_wire(ht)?;
    let sig_policy = match require_string(ht, "policy")?.or(require_string(ht, "sigPolicy")?) {
        Some(s) => Sm2SigPolicy::parse(&s)?,
        None => sm2::DEFAULT_VERIFY_POLICY,
    };
    let user_id = require_string(ht, "userId")?.or(require_string(ht, "user_id")?);
    Ok(Sm2VerifyOptions {
        sig_wire,
        sig_policy,
        user_id,
    })
}

pub struct Sm2CipherOptions {
    pub mode: Sm2CipherMode,
    pub wire: WireEncoding,
    /// When true on encrypt: emit GmSSL-style 65-byte C1 (`04||X||Y`).
    /// Decrypt always dual-tries the prefix; this flag is encrypt-only.
    pub c1_prefix: bool,
}

const SM2_CIPHER_KEYS: &[&str] = &["mode", "wire", "c1Prefix", "c1_prefix"];

pub fn parse_sm2_cipher_options(ht: &ZendHashTable) -> Result<Sm2CipherOptions> {
    reject_unknown_keys(ht, SM2_CIPHER_KEYS)?;
    let mode = match require_string(ht, "mode")? {
        Some(s) => Sm2CipherMode::parse(&s)?,
        None => Sm2CipherMode::C1C3C2,
    };
    let wire = parse_wire_opt(ht)?;
    let c1_prefix = require_bool(ht, "c1Prefix")?
        .or(require_bool(ht, "c1_prefix")?)
        .unwrap_or(false);
    Ok(Sm2CipherOptions {
        mode,
        wire,
        c1_prefix,
    })
}

/// Accept orthogonal `sig`+`wire` only (legacy welded `fmt`/`format` removed in 1.6.0).
fn parse_sig_wire(ht: &ZendHashTable) -> Result<SigWire> {
    if require_string(ht, "fmt")?.is_some() || require_string(ht, "format")?.is_some() {
        return Err(Error::invalid_param(
            "legacy format/fmt removed; use sig+wire (SigEncoding × WireEncoding)",
        ));
    }
    let sig = match require_string(ht, "sig")? {
        Some(s) => SigEncoding::parse(&s)?,
        None => SigEncoding::Der,
    };
    let wire = match require_string(ht, "wire")? {
        Some(s) => WireEncoding::parse(&s)?,
        // Signatures: keep HEX when `wire` omitted (DER×HEX default).
        None => WireEncoding::Hex,
    };
    Ok(SigWire::from_parts(sig, wire))
}

pub fn parse_wire_opt(ht: &ZendHashTable) -> Result<WireEncoding> {
    // Ciphertext wire (SM4 / SM2-PKE / SM9). Omitted → BINARY since 1.9.0.
    match require_string(ht, "wire")? {
        Some(s) => WireEncoding::parse(&s),
        None => Ok(xhsm_core::format::DEFAULT_CIPHER_WIRE),
    }
}

/// SM9 options currently only accept `wire` (plus reject unknowns).
#[cfg(feature = "sm9")]
const SM9_WIRE_KEYS: &[&str] = &["wire"];

/// Parse SM9-style options: only `wire` is accepted.
#[cfg(feature = "sm9")]
pub fn parse_sm9_wire_options(ht: &ZendHashTable) -> Result<WireEncoding> {
    reject_unknown_keys(ht, SM9_WIRE_KEYS)?;
    parse_wire_opt(ht)
}

/// Reject string keys not in the allow-list (Profile parity).
fn reject_unknown_keys(ht: &ZendHashTable, allowed: &[&str]) -> Result<()> {
    for (k, _) in ht.iter() {
        let key = match k {
            ArrayKey::String(s) => s.to_string(),
            ArrayKey::Str(s) => s.to_string(),
            ArrayKey::ZendString(zs) => match zs.as_str() {
                Ok(s) => s.to_string(),
                Err(_) => {
                    return Err(Error::invalid_param("options key must be a UTF-8 string"));
                }
            },
            ArrayKey::Long(_) => continue,
        };
        if !allowed.iter().any(|a| *a == key) {
            let _ = key;
            return Err(Error::invalid_param("options contains unknown key"));
        }
    }
    Ok(())
}

/// Present key must be a UTF-8 PHP string; absent → `None`.
fn require_string(ht: &ZendHashTable, key: &str) -> Result<Option<String>> {
    match ht.get(key) {
        None => Ok(None),
        Some(z) => match z.str() {
            Some(s) => Ok(Some(s.to_string())),
            None => Err(Error::invalid_param(
                "options string key must be a UTF-8 string (wrong type)",
            )),
        },
    }
}

/// Present key must be a PHP bool; absent → `None`. Integers like `1` are rejected.
fn require_bool(ht: &ZendHashTable, key: &str) -> Result<Option<bool>> {
    match ht.get(key) {
        None => Ok(None),
        Some(z) => match z.bool() {
            Some(b) => Ok(Some(b)),
            None => Err(Error::invalid_param(
                "options bool key must be a boolean (wrong type)",
            )),
        },
    }
}

/// Present key must be a PHP string (binary-safe via zend_str); absent → `None`.
fn require_bytes(ht: &ZendHashTable, key: &str) -> Result<Option<Vec<u8>>> {
    match ht.get(key) {
        None => Ok(None),
        Some(z) => match z.zend_str() {
            Some(zs) => Ok(Some(zs.as_bytes().to_vec())),
            None => Err(Error::invalid_param(
                "options aad must be a string (binary-safe)",
            )),
        },
    }
}

pub fn require_assoc(ht: &ZendHashTable) -> Result<()> {
    if ht.is_empty() {
        return Ok(());
    }
    if ht.iter().all(|(k, _)| matches!(k, ArrayKey::Long(_))) {
        return Err(Error::invalid_param(
            "options must be an associative array (string keys)",
        ));
    }
    Ok(())
}
