//! Experimental best-effort wipe of unique, non-interned `zend_string` buffers.
//!
//! PHP COW / interned / shared strings are **not** wiped (returns false).
//! `getenv()` results and interned literals are typically **not** scrubbable.
//! A fresh `base64_decode` / `file_get_contents` buffer is more often unique
//! (refcount==1) and can be wiped when this gate is on.
//! Enable via `xhsm.scrub_zend_strings=1` (php.ini / SYSTEM). Not a substitute
//! for preferring `Encoding::BINARY` and avoiding HEX reinjection.

use ext_php_rs::types::{ZendStr, Zval};
use zeroize::Zeroize;

use crate::ini;

/// PHP `IS_STR_INTERNED` flag bit inside `gc.u.type_info` (PHP 8.x).
const IS_STR_INTERNED: u32 = 1 << 9;
/// PHP `IS_STR_PERMANENT` — never mutate.
const IS_STR_PERMANENT: u32 = 1 << 10;

/// Overwrite the string buffer with zeros when safe. Returns whether scrubbed.
pub fn scrub_zend_str(zs: &ZendStr) -> bool {
    let type_info = unsafe { zs.gc.u.type_info };
    if type_info & (IS_STR_INTERNED | IS_STR_PERMANENT) != 0 {
        return false;
    }
    if zs.gc.refcount != 1 {
        return false;
    }
    let len = zs.len();
    if len == 0 {
        return true;
    }
    // SAFETY: refcount==1 and not interned/permanent ⇒ exclusive owner of `val`.
    unsafe {
        let ptr = zs.val.as_ptr() as *mut u8;
        let buf = std::slice::from_raw_parts_mut(ptr, len);
        buf.zeroize();
        // Clear cached hash so a later use cannot pretend content is unchanged.
        let zs_mut = zs as *const ZendStr as *mut ZendStr;
        (*zs_mut).h = 0;
    }
    true
}

/// If the ini gate is on and `zval` holds a string, best-effort scrub after copy.
pub fn scrub_zval_string_if_enabled(zval: &Zval) -> bool {
    if !ini::scrub_zend_strings() {
        return false;
    }
    match zval.zend_str() {
        Some(zs) => scrub_zend_str(zs),
        None => false,
    }
}
