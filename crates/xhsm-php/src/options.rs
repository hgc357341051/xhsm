//! Parse PHP associative arrays for optional crypto parameters (v1: assoc only).

use ext_php_rs::types::array::ArrayKey;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::error::{Error, Result};
use xhsm_core::format::{
    Format as CoreFormat, SigEncoding, SigWire, Sm2CipherMode, Sm2SigPolicy, Sm4Mode, WireEncoding,
};
use xhsm_core::sm2;
use xhsm_core::sm4::Sm4Options;

pub struct Sm4CryptoOptions {
    pub mode: Sm4Mode,
    pub aad: String,
    pub allow_insecure_ecb: bool,
    pub wire: WireEncoding,
}

pub fn parse_sm4_options(ht: &ZendHashTable) -> Result<Sm4CryptoOptions> {
    let mode = match opt_string(ht, "mode") {
        Some(s) => Sm4Mode::parse(&s)?,
        None => Sm4Mode::Gcm,
    };
    let aad = opt_string(ht, "aad").unwrap_or_default();
    let allow_insecure_ecb = opt_bool(ht, "allowInsecureEcb").unwrap_or(false);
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

pub fn parse_sm2_sign_options(ht: &ZendHashTable) -> Result<Sm2SignOptions> {
    let sig_wire = parse_sig_wire(ht)?;
    let sig_policy = match opt_string(ht, "policy").or_else(|| opt_string(ht, "sigPolicy")) {
        Some(s) => Sm2SigPolicy::parse(&s)?,
        None => sm2::DEFAULT_SIGN_POLICY,
    };
    let user_id = opt_string(ht, "userId").or_else(|| opt_string(ht, "user_id"));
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
    let sig_wire = parse_sig_wire(ht)?;
    let sig_policy = match opt_string(ht, "policy").or_else(|| opt_string(ht, "sigPolicy")) {
        Some(s) => Sm2SigPolicy::parse(&s)?,
        None => sm2::DEFAULT_VERIFY_POLICY,
    };
    let user_id = opt_string(ht, "userId").or_else(|| opt_string(ht, "user_id"));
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

pub fn parse_sm2_cipher_options(ht: &ZendHashTable) -> Result<Sm2CipherOptions> {
    let mode = match opt_string(ht, "mode") {
        Some(s) => Sm2CipherMode::parse(&s)?,
        None => Sm2CipherMode::C1C3C2,
    };
    let wire = parse_wire_opt(ht)?;
    let c1_prefix = opt_bool(ht, "c1Prefix")
        .or_else(|| opt_bool(ht, "c1_prefix"))
        .unwrap_or(false);
    Ok(Sm2CipherOptions {
        mode,
        wire,
        c1_prefix,
    })
}

/// Accept `sig`+`wire`, or legacy combined `fmt` / `format` (`DER_HEX`, …).
/// Mixing welded `format`/`fmt` with orthogonal `sig`/`wire` is rejected.
fn parse_sig_wire(ht: &ZendHashTable) -> Result<SigWire> {
    let has_fmt = opt_string(ht, "fmt")
        .or_else(|| opt_string(ht, "format"))
        .is_some();
    let has_ortho = opt_string(ht, "sig").is_some() || opt_string(ht, "wire").is_some();
    if has_fmt && has_ortho {
        return Err(Error::invalid_param(
            "do not mix format/fmt with sig/wire; pick one vocabulary",
        ));
    }
    if let Some(fmt) = opt_string(ht, "fmt").or_else(|| opt_string(ht, "format")) {
        return Ok(CoreFormat::parse(&fmt)?.into());
    }
    let sig = match opt_string(ht, "sig") {
        Some(s) => SigEncoding::parse(&s)?,
        None => SigEncoding::Der,
    };
    let wire = match opt_string(ht, "wire") {
        Some(s) => WireEncoding::parse(&s)?,
        None => WireEncoding::Hex,
    };
    Ok(SigWire::from_parts(sig, wire))
}

fn parse_wire_opt(ht: &ZendHashTable) -> Result<WireEncoding> {
    match opt_string(ht, "wire") {
        Some(s) => WireEncoding::parse(&s),
        None => Ok(WireEncoding::Hex),
    }
}

fn opt_string(ht: &ZendHashTable, key: &str) -> Option<String> {
    ht.get(key).and_then(|z| z.str().map(|s| s.to_string()))
}

fn opt_bool(ht: &ZendHashTable, key: &str) -> Option<bool> {
    ht.get(key).and_then(|z| z.bool())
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
