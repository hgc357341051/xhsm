//! Swappable crypto engines. Bindings and apps use keys + free functions;
//! engines exist so tests / alternate backends can inject implementations
//! without changing the PHP surface.
//!
//! # Backends (R14)
//!
//! | Feature | Default | Role |
//! |---------|---------|------|
//! | `engine-libsm` | **on** | SM2 free functions + [`DefaultSm2Engine`] (libsm ECC) |
//! | `engine-rustcrypto` | **off** | [`RustCryptoSm2Engine`]; with `--no-default-features` becomes free-fn default |
//!
//! SM3 / SM4 already use RustCrypto crates (`sm3` / `sm4` / `cbc` / `ctr` / …)
//! and are not feature-switched. Enabling `engine-rustcrypto` alongside the
//! default does **not** change PHP Binary / Wire / SigPolicy contracts.

mod opts;
mod sm2;
mod sm3;
mod sm4;

#[cfg(feature = "engine-rustcrypto")]
mod rustcrypto;

#[cfg(feature = "sm9")]
mod sm9;

pub use opts::{Sm2EncryptOpts, Sm2SignOpts};
pub use sm2::{DefaultSm2Engine, Sm2Engine};
pub use sm3::{DefaultSm3Engine, Sm3Engine};
pub use sm4::{DefaultSm4Engine, Sm4Engine};

#[cfg(feature = "engine-rustcrypto")]
pub use rustcrypto::RustCryptoSm2Engine;

#[cfg(feature = "sm9")]
pub use sm9::{DefaultSm9Engine, Sm9Engine};

#[cfg(all(test, feature = "engine-rustcrypto", feature = "engine-libsm"))]
mod cross_backend_tests;

/// Name of the SM2 backend used by free functions / [`DefaultSm2Engine`].
pub fn default_sm2_backend() -> &'static str {
    #[cfg(feature = "engine-libsm")]
    {
        "libsm"
    }
    #[cfg(all(not(feature = "engine-libsm"), feature = "engine-rustcrypto"))]
    {
        "rustcrypto"
    }
}

/// Whether the optional RustCrypto SM2 engine is compiled in.
pub const fn rustcrypto_sm2_enabled() -> bool {
    cfg!(feature = "engine-rustcrypto")
}
