//! SM4 engine trait — default delegates to [`crate::sm4`].

use crate::format::Sm4Mode;
use crate::keys::Sm4Key;
use crate::sm4::{self, CtrStream, GcmEncryptStream, Sm4Options};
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

    /// Incremental CTR (encrypt ≡ decrypt).
    fn ctr_stream(&self, key: &Sm4Key, iv: &[u8]) -> Result<CtrStream> {
        CtrStream::new(key, iv)
    }

    /// Incremental GCM encrypt (AAD fixed at open); decrypt stays one-shot.
    fn gcm_encrypt_stream(
        &self,
        key: &Sm4Key,
        iv: &[u8],
        aad: &[u8],
    ) -> Result<GcmEncryptStream> {
        sm4::gcm_encrypt_stream(key, iv, aad)
    }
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
