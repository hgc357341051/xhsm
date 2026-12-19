//! Parse PHP associative arrays for optional crypto parameters.

use ext_php_rs::types::array::ArrayKey;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::error::{Error, Result};
use xhsm_core::format::{Format as CoreFormat, Sm2CipherMode, Sm2SigPolicy, Sm4Mode};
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
        None => Sm4Mode::Cbc,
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
    let fmt = match opt_string(ht, "fmt") {
        Some(s) => CoreFormat::parse(&s)?,
        None => CoreFormat::parse("DER_HEX")?,
    };
    let sig_policy = match opt_string(ht, "sigPolicy") {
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
    let fmt = match opt_string(ht, "fmt") {
        Some(s) => CoreFormat::parse(&s)?,
        None => CoreFormat::parse("DER_HEX")?,
    };
    let sig_policy = match opt_string(ht, "sigPolicy") {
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
        None => Sm2CipherMode::parse("C1C3C2"),
    }
}

fn opt_string(ht: &ZendHashTable, key: &str) -> Option<String> {
    ht.get(key)
        .and_then(|z| z.str().ok().map(|s| s.to_string()))
}

fn opt_bool(ht: &ZendHashTable, key: &str) -> Option<bool> {
    ht.get(key).and_then(|z| z.bool().ok())
}

pub fn require_assoc(ht: &ZendHashTable) -> Result<()> {
    if ht.is_empty() {
        return Ok(());
    }
    // Reject packed numeric-only arrays mistaken for options.
    if ht.iter().all(|(k, _)| matches!(k, ArrayKey::Long(_))) {
        return Err(Error::invalid_param(
            "options must be an associative array (string keys)",
        ));
    }
    Ok(())
}
