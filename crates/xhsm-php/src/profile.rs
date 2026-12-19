//! Profile schema validation (D5: fromArray in extension; env glue stays in examples).

use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::error::Error;
use xhsm_core::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy, Sm4Mode, WireEncoding};

use crate::exception::{guard, map_err};
use crate::options::require_assoc;

#[php_class]
#[php(name = "Xhsm\\Profile")]
#[derive(Default, Clone)]
pub struct Profile {
    /// Validated associative options snapshot as PHP-visible string keys summary.
    summary: String,
}

#[php_impl]
impl Profile {
    /// Validate a profile associative array; returns a Profile handle on success.
    ///
    /// Required key: `alg` = `sm4` | `sm2_sign` | `sm2_pke`.
    /// Does **not** read env vars — callers import keys themselves.
    #[php(name = "fromArray")]
    pub fn from_array(options: &ZendHashTable) -> Result<Self, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let alg = opt_string(options, "alg")
                .ok_or_else(|| map_err(Error::invalid_param("profile requires string key alg")))?;
            match alg.to_ascii_lowercase().as_str() {
                "sm4" => validate_sm4(options).map_err(map_err)?,
                "sm2_sign" => validate_sm2_sign(options).map_err(map_err)?,
                "sm2_pke" => validate_sm2_pke(options).map_err(map_err)?,
                _ => {
                    return Err(map_err(Error::invalid_param(
                        "alg must be sm4, sm2_sign, or sm2_pke",
                    )))
                }
            }
            Ok(Self {
                summary: format!("xhsm-profile:{alg}"),
            })
        })
    }

    #[php(name = "__toString")]
    pub fn to_string(&self) -> String {
        self.summary.clone()
    }
}

fn validate_sm4(ht: &ZendHashTable) -> xhsm_core::Result<()> {
    if let Some(m) = opt_string(ht, "mode") {
        let mode = Sm4Mode::parse(&m)?;
        if mode == Sm4Mode::Ecb {
            let allow = ht
                .get("allowInsecureEcb")
                .and_then(|z| z.bool())
                .unwrap_or(false);
            if !allow {
                return Err(Error::invalid_param(
                    "sm4 ECB profile requires allowInsecureEcb=true",
                ));
            }
        }
    }
    // key_env is advisory for userland glue — optional string if present.
    if let Some(k) = opt_string(ht, "key_env") {
        if k.is_empty() {
            return Err(Error::invalid_param("key_env must be non-empty when set"));
        }
    }
    Ok(())
}

fn validate_sm2_sign(ht: &ZendHashTable) -> xhsm_core::Result<()> {
    if let Some(s) = opt_string(ht, "sig") {
        SigEncoding::parse(&s)?;
    }
    if let Some(w) = opt_string(ht, "wire") {
        WireEncoding::parse(&w)?;
    }
    if let Some(p) = opt_string(ht, "policy").or_else(|| opt_string(ht, "sigPolicy")) {
        Sm2SigPolicy::parse(&p)?;
    }
    if let Some(fmt) = opt_string(ht, "fmt").or_else(|| opt_string(ht, "format")) {
        xhsm_core::Format::parse(&fmt)?;
    }
    Ok(())
}

fn validate_sm2_pke(ht: &ZendHashTable) -> xhsm_core::Result<()> {
    if let Some(m) = opt_string(ht, "mode") {
        Sm2CipherMode::parse(&m)?;
    }
    Ok(())
}

fn opt_string(ht: &ZendHashTable, key: &str) -> Option<String> {
    ht.get(key).and_then(|z| z.str().map(|s| s.to_string()))
}
