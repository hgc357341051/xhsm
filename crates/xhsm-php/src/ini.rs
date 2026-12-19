//! PHP INI gates for xhsm.
//!
//! - `xhsm.allow_hex_keys` (default `0` since 1.8.0): when `0`, HEX `import`/`export` are denied.
//!   Prefer `Encoding::BINARY` or `Encoding::BASE64`. Set `1` in `php.ini` (SYSTEM) only for
//!   legacy HEX bootstrap. `fromHex`/`toHex` were removed in 1.9.0.
//! - `xhsm.scrub_zend_strings` (default `0`): experimental best-effort wipe of unique
//!   non-interned zend_strings after key material is copied into Rust.
//! - `xhsm.max_batch` (default `10000`): FPM/www pool ceiling for `signMany`/`verifyMany`
//!   item count. Clamped to core [`xhsm_core::sm2::MAX_BATCH`]. Set lower via
//!   `php_admin_value` in the pool — cannot raise above the compile-time max.

use ext_php_rs::flags::IniEntryPermission;
use ext_php_rs::zend::{ExecutorGlobals, IniEntryDef};
use xhsm_core::sm2::MAX_BATCH;

use crate::exception::map_err;

pub fn startup(_ty: i32, mod_num: i32) -> i32 {
    let entries = vec![
        IniEntryDef::new(
            "xhsm.allow_hex_keys".to_owned(),
            "0".to_owned(),
            &IniEntryPermission::System,
        ),
        IniEntryDef::new(
            "xhsm.scrub_zend_strings".to_owned(),
            "0".to_owned(),
            &IniEntryPermission::System,
        ),
        IniEntryDef::new(
            "xhsm.max_batch".to_owned(),
            MAX_BATCH.to_string(),
            &IniEntryPermission::System,
        ),
    ];
    IniEntryDef::register(entries, mod_num);
    0
}

fn ini_truthy(name: &str, default: bool) -> bool {
    let values = ExecutorGlobals::get().ini_values();
    match values.get(name) {
        Some(Some(v)) => {
            let s = v.trim();
            !(s.is_empty()
                || s == "0"
                || s.eq_ignore_ascii_case("off")
                || s.eq_ignore_ascii_case("false")
                || s.eq_ignore_ascii_case("no"))
        }
        Some(None) | None => default,
    }
}

fn ini_raw(name: &str) -> Option<String> {
    let values = ExecutorGlobals::get().ini_values();
    match values.get(name) {
        Some(Some(v)) => Some(v.trim().to_string()),
        Some(None) | None => None,
    }
}

/// When false, HEX key boundary APIs are denied (`Unsupported`).
pub fn allow_hex_keys() -> bool {
    ini_truthy("xhsm.allow_hex_keys", false)
}

/// Experimental Zend-string scrub after key import copy.
pub fn scrub_zend_strings() -> bool {
    ini_truthy("xhsm.scrub_zend_strings", false)
}

/// Effective `signMany` / `verifyMany` item ceiling for this worker.
///
/// Reads `xhsm.max_batch` (SYSTEM). Invalid / missing → [`MAX_BATCH`].
/// Values above [`MAX_BATCH`] are clamped (cannot raise the DoS gate).
pub fn max_batch() -> usize {
    match ini_raw("xhsm.max_batch") {
        None => MAX_BATCH,
        Some(s) if s.is_empty() => MAX_BATCH,
        Some(s) => s
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .map(|n| n.min(MAX_BATCH))
            .unwrap_or(MAX_BATCH),
    }
}

pub fn require_hex_allowed() -> Result<(), ext_php_rs::exception::PhpException> {
    if allow_hex_keys() {
        Ok(())
    } else {
        Err(map_err(xhsm_core::Error::unsupported(
            "HEX key import/export denied (xhsm.allow_hex_keys=0); use Encoding::BINARY",
        )))
    }
}

/// Reject batch lengths above the effective pool ceiling.
pub fn require_batch_len(len: usize) -> Result<(), ext_php_rs::exception::PhpException> {
    let cap = max_batch();
    if len > cap {
        return Err(map_err(xhsm_core::Error::invalid_param(
            "SM2 batch exceeds xhsm.max_batch / MAX_BATCH",
        )));
    }
    Ok(())
}
