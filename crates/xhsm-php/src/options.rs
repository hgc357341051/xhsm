//! Parse PHP associative arrays for optional crypto parameters (v1: assoc only).

use ext_php_rs::types::array::ArrayKey;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::error::{Error, Result};
use xhsm_core::format::{
    Format as CoreFormat, SigEncoding, Sm2CipherMode, Sm2SigPolicy, Sm4Mode, WireEncoding,
};
use xhsm_core::sm2;
use xhsm_core::sm4::Sm4Options;

pub struct Sm4CryptoOptions {
    pub mode: Sm4Mode,
    pub aad: String,
    pub allow_insecure_ecb: bool,
}

pub fn parse_sm4_options(ht: &ZendHashTable) -> Result<Sm4CryptoOptions> {
    let mode = match opt_string(ht, "mode") {
        Some(s) => Sm4Mode::parse(&s)?,
        None => Sm4Mode::Gcm,
    };
    let aad = opt_string(ht, "aad").unwrap_or_default();
    let allow_insecure_ecb = opt_bool(ht, "allowInsecureEcb").unwrap_or(false);
    Ok(Sm4CryptoOptions {
        mode,
        aad,
        allow_insecure_ecb,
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
    pub fmt: CoreFormat,
    pub sig_policy: Sm2SigPolicy,
    pub user_id: Option<String>,
}

pub fn parse_sm2_sign_options(ht: &ZendHashTable) -> Result<Sm2SignOptions> {
    let fmt = parse_sig_wire(ht)?;
    let sig_policy = match opt_string(ht, "policy").or_else(|| opt_string(ht, "sigPolicy")) {
        Some(s) => Sm2SigPolicy::parse(&s)?,
        None => sm2::DEFAULT_SIGN_POLICY,
    };
    let user_id = opt_string(ht, "userId");
    Ok(Sm2SignOptions {
        fmt,
        sig_policy,
        user_id,
    })
}

pub struct Sm2VerifyOptions {
    pub fmt: CoreFormat,
    pub sig_policy: Sm2SigPolicy,
    pub user_id: Option<String>,
}

pub fn parse_sm2_verify_options(ht: &ZendHashTable) -> Result<Sm2VerifyOptions> {
    let fmt = parse_sig_wire(ht)?;
    let sig_policy = match opt_string(ht, "policy").or_else(|| opt_string(ht, "sigPolicy")) {
        Some(s) => Sm2SigPolicy::parse(&s)?,
        None => sm2::DEFAULT_VERIFY_POLICY,
    };
    let user_id = opt_string(ht, "userId");
    Ok(Sm2VerifyOptions {
        fmt,
        sig_policy,
        user_id,
    })
}

pub fn parse_sm2_cipher_mode(ht: &ZendHashTable) -> Result<Sm2CipherMode> {
    match opt_string(ht, "mode") {
        Some(s) => Sm2CipherMode::parse(&s),
        None => Ok(Sm2CipherMode::C1C3C2),
    }
}

/// Accept `sig`+`wire`, or legacy combined `fmt` (`DER_HEX`, …).
fn parse_sig_wire(ht: &ZendHashTable) -> Result<CoreFormat> {
    if let Some(fmt) = opt_string(ht, "fmt") {
        return CoreFormat::parse(&fmt);
    }
    let sig = match opt_string(ht, "sig") {
        Some(s) => SigEncoding::parse(&s)?,
        None => SigEncoding::Der,
    };
    let wire = match opt_string(ht, "wire") {
        Some(s) => WireEncoding::parse(&s)?,
        None => WireEncoding::Hex,
    };
    CoreFormat::from_parts(sig, wire)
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
