//! SM2 engine trait — default delegates to [`crate::sm2`] free functions.

use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};
use crate::sm2::{self, KeyPair};
use crate::Result;

pub trait Sm2Engine {
    fn generate_keypair(&self) -> Result<KeyPair>;

    fn sign(
        &self,
        sk: &Sm2PrivateKey,
        data: &[u8],
        encoding: SigEncoding,
        policy: Sm2SigPolicy,
    ) -> Result<Vec<u8>>;

    fn verify(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        signature: &[u8],
        encoding: SigEncoding,
        policy: Sm2SigPolicy,
    ) -> Result<bool>;

    fn encrypt(&self, pk: &Sm2PublicKey, data: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>>;

    fn decrypt(&self, sk: &Sm2PrivateKey, ct: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>>;
}

/// Current production engine (libsm ECC + in-crate PKE).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSm2Engine;

impl Sm2Engine for DefaultSm2Engine {
    fn generate_keypair(&self) -> Result<KeyPair> {
        sm2::generate_keypair()
    }

    fn sign(
        &self,
        sk: &Sm2PrivateKey,
        data: &[u8],
        encoding: SigEncoding,
        policy: Sm2SigPolicy,
    ) -> Result<Vec<u8>> {
        sm2::sign_with_policy(sk, data, encoding, policy)
    }

    fn verify(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        signature: &[u8],
        encoding: SigEncoding,
        policy: Sm2SigPolicy,
    ) -> Result<bool> {
        sm2::verify_with_policy(pk, data, signature, encoding, policy)
    }

    fn encrypt(&self, pk: &Sm2PublicKey, data: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
        sm2::encrypt(pk, data, mode)
    }

    fn decrypt(&self, sk: &Sm2PrivateKey, ct: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
        sm2::decrypt_auto(sk, ct, mode)
    }
}
