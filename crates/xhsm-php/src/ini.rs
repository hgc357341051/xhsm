//! PHP INI gates for xhsm.
//!
//! - `xhsm.allow_hex_keys` (default `0` since 1.8.0): when `0`, HEX `import`/`export` are denied.
//!   Prefer `Encoding::BINARY` or `Encoding::BASE64`. Set `1` in `php.ini` (SYSTEM) only for
//!   legacy HEX bootstrap. `fromHex`/`toHex` were removed in 1.9.0.
//! - `xhsm.scrub_zend_strings` (default `0`): experimental best-effort wipe of unique
//!   non-interned zend_strings after key material is copied into Rust.

use ext_php_rs::flags::IniEntryPermission;
use ext_php_rs::zend::{ExecutorGlobals, IniEntryDef};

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

/// When false, HEX key boundary APIs are denied (`Unsupported`).
pub fn allow_hex_keys() -> bool {
    ini_truthy("xhsm.allow_hex_keys", false)
}

/// Experimental Zend-string scrub after key import copy.
pub fn scrub_zend_strings() -> bool {
    ini_truthy("xhsm.scrub_zend_strings", false)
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
