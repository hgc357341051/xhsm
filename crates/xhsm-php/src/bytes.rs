//! PHP binary strings as raw bytes (not UTF-8 `String`).
//!
//! ext-php-rs `String` / `&str` FromZval rejects non-UTF-8 zend_strings, which
//! breaks `Wire::BINARY` signatures and ciphertext. Use [`PhpBytes`] for any
//! argument that may carry opaque crypto bytes.

use ext_php_rs::convert::{FromZval, IntoZval};
use ext_php_rs::error::Result as PhpResult;
use ext_php_rs::flags::DataType;
use ext_php_rs::types::{ZendStr, Zval};
use zeroize::Zeroize;

/// Opaque PHP binary string. Debug redacts contents; Drop zeroizes the Rust copy.
#[derive(Clone, PartialEq, Eq)]
pub struct PhpBytes(pub Vec<u8>);

impl std::fmt::Debug for PhpBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhpBytes([xhsm: redacted])")
    }
}

impl Drop for PhpBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PhpBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        let mut out = Vec::new();
        std::mem::swap(&mut out, &mut self.0);
        out
    }
}

impl From<Vec<u8>> for PhpBytes {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<&[u8]> for PhpBytes {
    fn from(v: &[u8]) -> Self {
        Self(v.to_vec())
    }
}

impl<'a> FromZval<'a> for PhpBytes {
    const TYPE: DataType = DataType::String;

    fn from_zval(zval: &'a Zval) -> Option<Self> {
        zval.zend_str().map(|zs| Self(zs.as_bytes().to_vec()))
    }
}

impl IntoZval for PhpBytes {
    const TYPE: DataType = DataType::String;
    const NULLABLE: bool = false;

    fn set_zval(self, zv: &mut Zval, persistent: bool) -> PhpResult<()> {
        zv.set_zend_string(ZendStr::new(&self.0, persistent));
        Ok(())
    }
}
