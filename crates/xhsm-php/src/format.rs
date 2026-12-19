use ext_php_rs::prelude::*;

/// Signature Format constants (replaces Signature / Scenario version names).
#[php_class]
#[php(name = "Xhsm\\Format")]
#[derive(Default)]
pub struct Format;

#[php_impl]
impl Format {
    pub const DER_HEX: &str = "DER_HEX";
    pub const RAW_HEX: &str = "RAW_HEX";
    // Without explicit names, ScreamingSnake mangling yields DER_BASE_64 / RAW_BASE_64.
    #[php(name = "DER_BASE64")]
    pub const DER_BASE64: &str = "DER_BASE64";
    #[php(name = "RAW_BASE64")]
    pub const RAW_BASE64: &str = "RAW_BASE64";
}
