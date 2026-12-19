use ext_php_rs::class::RegisteredClass;
use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::zend::ce;
use std::panic::{catch_unwind, AssertUnwindSafe};
use xhsm_core::error::{Error, ErrorKind};

/// Blur attacker-influenced decrypt failures to a single Auth (matches core
/// [`Error::blur_decrypt`]: InvalidFormat / InvalidParam / Decode / Auth).
pub fn map_decrypt_err(err: Error) -> PhpException {
    match err.kind() {
        ErrorKind::InvalidFormat
        | ErrorKind::InvalidParam
        | ErrorKind::Decode
        | ErrorKind::Auth => map_err(Error::auth("decrypt failed")),
        _ => map_err(err),
    }
}

#[php_class]
#[php(name = "Xhsm\\Exception")]
#[php(extends(ce = ce::exception, stub = "\\Exception"))]
#[derive(Default)]
pub struct Exception;

#[php_impl]
impl Exception {
    pub const ERR_INVALID_FORMAT: i32 = ErrorKind::InvalidFormat as i32;
    pub const ERR_INVALID_KEY: i32 = ErrorKind::InvalidKey as i32;
    pub const ERR_INVALID_PARAM: i32 = ErrorKind::InvalidParam as i32;
    pub const ERR_DECODE: i32 = ErrorKind::Decode as i32;
    pub const ERR_INTERNAL: i32 = ErrorKind::Internal as i32;
    pub const ERR_UNSUPPORTED: i32 = ErrorKind::Unsupported as i32;
    /// Authentication / integrity failure (GCM tag, SM2 C3).
    pub const ERR_AUTH: i32 = ErrorKind::Auth as i32;
}

/// Map every core error to a non-zero `Xhsm\Exception` code.
pub fn map_err(err: Error) -> PhpException {
    PhpException::new(
        err.message().to_string(),
        err.kind().as_i32(),
        Exception::get_metadata().ce(),
    )
}

/// FFI panic boundary: never let Rust panics abort the PHP worker.
pub fn guard<T, F>(f: F) -> Result<T, PhpException>
where
    F: FnOnce() -> Result<T, PhpException>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(_) => Err(PhpException::new(
            "internal error".to_string(),
            ErrorKind::Internal as i32,
            Exception::get_metadata().ce(),
        )),
    }
}
