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
    // Without explicit name, ext-php-rs mangles to BASE_64.
    #[php(name = "BASE64")]
    pub const BASE64: &str = "BASE64";
    #[php(name = "BASE64_URL")]
    pub const BASE64_URL: &str = "BASE64URL";
    pub const BINARY: &str = "BINARY";
}

/// Key material encoding at import/export boundary.
#[php_class]
#[php(name = "Xhsm\\Encoding")]
#[derive(Default)]
pub struct Encoding;

#[php_impl]
impl Encoding {
    /// Hex text (interop / env bootstrap). Gated by `xhsm.allow_hex_keys` (default 0).
    pub const HEX: &str = "HEX";
    /// Raw key bytes (32 SM2 sk / 65 SM2 pk / 16 SM4) — preferred.
    pub const BINARY: &str = "BINARY";
    /// Standard Base64 of raw key bytes (env-safe; matches Profile `key_encoding`).
    #[php(name = "BASE64")]
    pub const BASE64: &str = "BASE64";
}
