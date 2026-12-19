//! Unified error taxonomy for xhsm-core.
//!
//! Every fallible path returns [`Error`] with a non-zero [`ErrorKind`].
//! PHP bindings map these to `Xhsm\Exception::ERR_*` codes.

use std::fmt;

/// Stable numeric codes (match PHP `Xhsm\Exception` constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ErrorKind {
    InvalidFormat = 1001,
    InvalidKey = 1002,
    InvalidParam = 1003,
    Decode = 1004,
    Internal = 1005,
    Unsupported = 1006,
    /// Authentication / integrity failure (GCM tag, SM2 C3, HMAC verify).
    Auth = 1007,
}

impl ErrorKind {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => write!(f, "invalid_format"),
            Self::InvalidKey => write!(f, "invalid_key"),
            Self::InvalidParam => write!(f, "invalid_param"),
            Self::Decode => write!(f, "decode"),
            Self::Internal => write!(f, "internal"),
            Self::Unsupported => write!(f, "unsupported"),
            Self::Auth => write!(f, "auth"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: &'static str,
}

impl Error {
    pub const fn new(kind: ErrorKind, message: &'static str) -> Self {
        Self { kind, message }
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub const fn message(&self) -> &'static str {
        self.message
    }

    pub const fn invalid_format(message: &'static str) -> Self {
        Self::new(ErrorKind::InvalidFormat, message)
    }

    pub const fn invalid_key(message: &'static str) -> Self {
        Self::new(ErrorKind::InvalidKey, message)
    }

    pub const fn invalid_param(message: &'static str) -> Self {
        Self::new(ErrorKind::InvalidParam, message)
    }

    pub const fn decode(message: &'static str) -> Self {
        Self::new(ErrorKind::Decode, message)
    }

    pub const fn internal(message: &'static str) -> Self {
        Self::new(ErrorKind::Internal, message)
    }

    pub const fn unsupported(message: &'static str) -> Self {
        Self::new(ErrorKind::Unsupported, message)
    }

    pub const fn auth(message: &'static str) -> Self {
        Self::new(ErrorKind::Auth, message)
    }

    /// Blur attacker-influenced decrypt failures to a single [`ErrorKind::Auth`].
    ///
    /// Maps `InvalidFormat` / `InvalidParam` / `Decode` / `Auth` → `Auth` with a
    /// generic message so Rust/FFI consumers cannot oracle wire vs integrity
    /// (PHP bindings already blur; SM2-PKE / SM4 / SM9 / RustCrypto engine decrypt
    /// use this ≥ 1.2.5 / 1.3.2). Leaves `InvalidKey` / `Internal` / `Unsupported`
    /// unchanged (caller key / config errors stay precise).
    pub fn blur_decrypt(self) -> Self {
        match self.kind() {
            ErrorKind::InvalidFormat
            | ErrorKind::InvalidParam
            | ErrorKind::Decode
            | ErrorKind::Auth => Self::auth("decrypt failed"),
            _ => self,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
