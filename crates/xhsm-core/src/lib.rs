//! Pure Rust SM2 / SM3 / SM4 primitives for xhsm 1.1.
//!
//! No PHP / `ext-php-rs` dependency. Binary-first: APIs take and return bytes;
//! hex/base64/base64url live in [`codec`]. SM9 is feature-gated and disabled by default.

#![forbid(unsafe_code)]

pub mod asn1;
pub mod codec;
pub mod engine;
pub mod error;
pub mod format;
pub mod keys;
pub mod sm2;
pub mod sm3;
pub mod sm4;

pub use error::{Error, ErrorKind, Result};
pub use format::{
    Format, SigEncoding, SigWire, Sm2CipherMode, Sm2SigPolicy, Sm4Mode, WireEncoding,
};
pub use keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};
