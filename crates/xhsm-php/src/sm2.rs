use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::sm2;

use crate::exception::{guard, map_err};
use crate::key_handles::{Sm2KeyPair, Sm2PrivateKeyHandle, Sm2PublicKeyHandle};

#[php_class]
#[php(name = "Xhsm\\Sm2")]
#[derive(Default)]
pub struct Sm2;

#[php_impl]
impl Sm2 {
    #[php(name = "CIPHER_C1C3C2")]
    pub const CIPHER_C1C3C2: &str = "C1C3C2";
    #[php(name = "CIPHER_C1C2C3")]
    pub const CIPHER_C1C2C3: &str = "C1C2C3";
    #[php(name = "CIPHER_ASN1")]
    pub const CIPHER_ASN1: &str = "ASN1";

    #[php(name = "SIG_POLICY_PERMISSIVE")]
    pub const SIG_POLICY_PERMISSIVE: &str = "PERMISSIVE";
    #[php(name = "SIG_POLICY_LOW_S")]
    pub const SIG_POLICY_LOW_S: &str = "LOW_S";

    /// Generate an opaque key pair (v1 — no hex array return).
    #[php(name = "generateKeyPair")]
    pub fn generate_key_pair() -> Result<Sm2KeyPair, PhpException> {
        guard(|| {
            let kp = sm2::generate_keypair().map_err(map_err)?;
            Ok(Sm2KeyPair {
                sk: Sm2PrivateKeyHandle {
                    inner: kp.private_key,
                },
                pk: Sm2PublicKeyHandle {
                    inner: kp.public_key,
                },
            })
        })
    }
}
