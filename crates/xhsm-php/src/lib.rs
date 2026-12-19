#![cfg_attr(windows, feature(abi_vectorcall))]

//! xhsm 1.2 PHP extension — key-centric Binary-first bindings over `xhsm-core`.
//!
//! Public surface: opaque keys, Sig/Wire/Encoding, Profile (unknown-key reject),
//! Sm3/Sm4 helpers, Sm4Ctr streaming + `xhsm_version()`.

use ext_php_rs::prelude::*;

mod bytes;
mod codec;
mod exception;
mod format;
mod key_handles;
mod options;
mod profile;
mod sm2;
mod sm2_bridge;
mod sm3;
mod sm3_hasher;
mod sm4;
mod util;

use codec::Codec;
use exception::Exception;
use format::{Encoding, Sig, Wire};
use key_handles::{Sm2KeyPair, Sm2PrivateKeyHandle, Sm2PublicKeyHandle, Sm4KeyHandle};
use profile::Profile;
use sm2::Sm2;
use sm3::Sm3;
use sm3_hasher::Sm3Hasher;
use sm4::{Sm4, Sm4Ctr};

#[php_function]
pub fn xhsm_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[php_module]
pub fn get_module(module: ModuleBuilder) -> ModuleBuilder {
    module
        .function(wrap_function!(xhsm_version))
        .class::<Exception>()
        .class::<Sig>()
        .class::<Wire>()
        .class::<Encoding>()
        .class::<Codec>()
        .class::<Sm2>()
        .class::<Sm3>()
        .class::<Sm3Hasher>()
        .class::<Sm4>()
        .class::<Sm4Ctr>()
        .class::<Sm2KeyPair>()
        .class::<Sm2PrivateKeyHandle>()
        .class::<Sm2PublicKeyHandle>()
        .class::<Sm4KeyHandle>()
        .class::<Profile>()
}
