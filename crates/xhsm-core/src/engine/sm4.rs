//! SM4 engine trait — default delegates to [`crate::sm4`].

use crate::format::Sm4Mode;
use crate::keys::Sm4Key;
use crate::sm4::{self, Sm4Options};
use crate::Result;

pub trait Sm4Engine {
    fn generate_iv(&self, mode: Sm4Mode) -> Result<Vec<u8>>;

    fn encrypt(
        &self,
        key: &Sm4Key,
        iv: &[u8],
        plaintext: &[u8],
        opts: Sm4Options,
        aad: &[u8],
    ) -> Result<Vec<u8>>;

    fn decrypt(
        &self,
        key: &Sm4Key,
        iv: &[u8],
        ciphertext: &[u8],
        opts: Sm4Options,
        aad: &[u8],
    ) -> Result<Vec<u8>>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSm4Engine;

impl Sm4Engine for DefaultSm4Engine {
    fn generate_iv(&self, mode: Sm4Mode) -> Result<Vec<u8>> {
        sm4::generate_iv(mode)
    }

    fn encrypt(
        &self,
        key: &Sm4Key,
        iv: &[u8],
        plaintext: &[u8],
        opts: Sm4Options,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        sm4::encrypt(key, iv, plaintext, opts, aad)
    }

    fn decrypt(
        &self,
        key: &Sm4Key,
        iv: &[u8],
        ciphertext: &[u8],
        opts: Sm4Options,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        sm4::decrypt(key, iv, ciphertext, opts, aad)
    }
}
