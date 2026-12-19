//! Key material taken from PHP strings with optional Zend scrub.

use ext_php_rs::convert::FromZval;
use ext_php_rs::flags::DataType;
use ext_php_rs::types::Zval;
use zeroize::Zeroizing;

use crate::zend_scrub;

/// Owned copy of key bytes from a PHP string; source may be scrubbed when enabled.
pub struct KeyMaterial(Zeroizing<Vec<u8>>);

impl KeyMaterial {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> FromZval<'a> for KeyMaterial {
    const TYPE: DataType = DataType::String;

    fn from_zval(zval: &'a Zval) -> Option<Self> {
        let zs = zval.zend_str()?;
        let bytes = zs.as_bytes().to_vec();
        // Best-effort wipe of the caller's buffer when ini enables it.
        let _ = zend_scrub::scrub_zval_string_if_enabled(zval);
        Some(Self(Zeroizing::new(bytes)))
    }
}
