use ext_php_rs::prelude::*;

/// Signature encoding (orthogonal to [`Wire`]).
#[php_class]
#[php(name = "Xhsm\\Sig")]
#[derive(Default)]
pub struct Sig;

#[php_impl]
impl Sig {
    pub const DER: &str = "DER";
    pub const RAW: &str = "RAW";
}

/// Wire / transport encoding for signatures, digests, ciphertext, and IVs.
#[php_class]
#[php(name = "Xhsm\\Wire")]
#[derive(Default)]
pub struct Wire;

#[php_impl]
impl Wire {
    pub const HEX: &str = "HEX";
    pub const BASE64: &str = "BASE64";
    #[php(name = "BASE64_URL")]
    pub const BASE64_URL: &str = "BASE64URL";
    pub const BINARY: &str = "BINARY";
}
