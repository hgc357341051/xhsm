#![cfg_attr(windows, feature(abi_vectorcall))]

//! xhsm 1.9 PHP extension — key-centric Binary-first bindings over `xhsm-core`.
//!
//! Public surface: opaque keys, Sig/Wire/Encoding, Profile + crypto options
//! (unknown-key reject), binary SM4 IV, HEX keys denied by default,
//! Sm3/Sm4 helpers, Sm4Ctr / Sm4Gcm streaming, Codec Base64URL + `xhsm_version()`,
//! `wipe()` + pool-tunable `xhsm.max_batch` for www/php-fpm workers.
//! Optional Cargo feature `sm9` registers `Xhsm\Sm9*` (default off).

use ext_php_rs::prelude::*;

mod bytes;
mod codec;
mod exception;
mod format;
mod ini;
mod key_handles;
mod key_material;
mod options;
mod profile;
mod sm2;
mod sm2_bridge;
mod sm3;
mod sm3_hasher;
mod sm4;
mod util;
mod zend_scrub;

#[cfg(feature = "sm9")]
mod sm9;

use codec::Codec;
use exception::Exception;
use format::{Encoding, Sig, Wire};
use key_handles::{Sm2KeyPair, Sm2PrivateKeyHandle, Sm2PublicKeyHandle, Sm4KeyHandle};
use profile::Profile;
use sm2::Sm2;
use sm3::Sm3;
use sm3_hasher::Sm3Hasher;
use sm4::{Sm4, Sm4Ctr, Sm4Gcm};

#[php_function]
pub fn xhsm_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[php_module]
#[php(startup = "startup")]
pub fn get_module(module: ModuleBuilder) -> ModuleBuilder {
    let module = module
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
        .class::<Sm4Gcm>()
        .class::<Sm2KeyPair>()
        .class::<Sm2PrivateKeyHandle>()
        .class::<Sm2PublicKeyHandle>()
        .class::<Sm4KeyHandle>()
        .class::<Profile>();

    #[cfg(feature = "sm9")]
    let module = module
        .class::<sm9::Sm9>()
        .class::<sm9::Sm9SignMasterKeyPair>()
        .class::<sm9::Sm9EncMasterKeyPair>()
        .class::<sm9::Sm9MasterPrivateKeyHandle>()
        .class::<sm9::Sm9SignMasterPublicKeyHandle>()
        .class::<sm9::Sm9EncMasterPublicKeyHandle>()
        .class::<sm9::Sm9UserSignPrivateKeyHandle>()
        .class::<sm9::Sm9UserEncPrivateKeyHandle>();

    module
}

fn startup(ty: i32, mod_num: i32) -> i32 {
    ini::startup(ty, mod_num)
}
