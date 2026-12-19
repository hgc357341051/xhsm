//! Pure Rust SM2 / SM3 / SM4 primitives for xhsm 1.5.
//!
//! No PHP / `ext-php-rs` dependency. Binary-first: APIs take and return bytes;
//! hex/base64/base64url live in [`codec`]. SM9 is feature-gated and disabled by default.
//!
//! SM2 sign/verify are **opts-first** ([`sm2::sign_with_opts`]); Engine + free functions
//! share [`sm2::Sm2SignOpts`] / [`sm2::Sm2EncryptOpts`]. Shared [`sm2::wire`] layout
//! keeps libsm + RustCrypto PKE contracts aligned.
//!
//! # Crypto backends (R14)
//!
//! - **Default (`engine-libsm`):** SM2 free functions + [`engine::DefaultSm2Engine`] use libsm.
//! - **Optional (`engine-rustcrypto`):** [`engine::RustCryptoSm2Engine`] for Engine injection.
//! - SM3/SM4 always use RustCrypto crates; not switched by these features.

#![forbid(unsafe_code)]
#![allow(deprecated)] // crate-root Format re-export until a later major removes it

pub mod asn1;
pub mod codec;
pub mod engine;
pub mod error;
pub mod format;
pub mod keys;
pub mod profile;
pub mod sm2;
pub mod sm3;
pub mod sm4;

#[cfg(feature = "sm9")]
pub mod sm9;

#[cfg(test)]
mod kat;

pub use error::{Error, ErrorKind, Result};
pub use format::{
    Format, SigEncoding, SigWire, Sm2CipherMode, Sm2SigPolicy, Sm4Mode, WireEncoding,
};
pub use keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};
pub use profile::{validate as validate_profile, Profile, ProfileValue};
pub use sm2::{Sm2EncryptOpts, Sm2SignOpts};
