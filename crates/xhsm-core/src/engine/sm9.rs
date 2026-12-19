//! SM9 engine trait — default delegates to [`crate::sm9`] free functions.

use crate::sm9::{
    self, EncMasterKeyPair, SignMasterKeyPair, Sm9EncMasterPublicKey, Sm9MasterPrivateKey,
    Sm9SignMasterPublicKey, Sm9UserEncPrivateKey, Sm9UserSignPrivateKey,
};
use crate::Result;

pub trait Sm9Engine {
    fn generate_sign_master_keypair(&self) -> SignMasterKeyPair;
    fn generate_enc_master_keypair(&self) -> EncMasterKeyPair;

    fn extract_sign_user_key(
        &self,
        master: &Sm9MasterPrivateKey,
        id: &[u8],
    ) -> Result<Sm9UserSignPrivateKey>;

    fn extract_enc_user_key(
        &self,
        master: &Sm9MasterPrivateKey,
        id: &[u8],
    ) -> Result<Sm9UserEncPrivateKey>;

    fn sign(
        &self,
        user_sk: &Sm9UserSignPrivateKey,
        master_pk: &Sm9SignMasterPublicKey,
        msg: &[u8],
    ) -> Result<Vec<u8>>;

    fn verify(
        &self,
        master_pk: &Sm9SignMasterPublicKey,
        id: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<bool>;

    fn encrypt(
        &self,
        master_pk: &Sm9EncMasterPublicKey,
        id: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    fn decrypt(
        &self,
        user_sk: &Sm9UserEncPrivateKey,
        id: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;
}

/// Current production SM9 engine (libsmx, in-memory).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSm9Engine;

impl Sm9Engine for DefaultSm9Engine {
    fn generate_sign_master_keypair(&self) -> SignMasterKeyPair {
        sm9::generate_sign_master_keypair()
    }

    fn generate_enc_master_keypair(&self) -> EncMasterKeyPair {
        sm9::generate_enc_master_keypair()
    }

    fn extract_sign_user_key(
        &self,
        master: &Sm9MasterPrivateKey,
        id: &[u8],
    ) -> Result<Sm9UserSignPrivateKey> {
        sm9::extract_sign_user_key(master, id)
    }

    fn extract_enc_user_key(
        &self,
        master: &Sm9MasterPrivateKey,
        id: &[u8],
    ) -> Result<Sm9UserEncPrivateKey> {
        sm9::extract_enc_user_key(master, id)
    }

    fn sign(
        &self,
        user_sk: &Sm9UserSignPrivateKey,
        master_pk: &Sm9SignMasterPublicKey,
        msg: &[u8],
    ) -> Result<Vec<u8>> {
        sm9::sign(user_sk, master_pk, msg)
    }

    fn verify(
        &self,
        master_pk: &Sm9SignMasterPublicKey,
        id: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<bool> {
        sm9::verify(master_pk, id, msg, signature)
    }

    fn encrypt(
        &self,
        master_pk: &Sm9EncMasterPublicKey,
        id: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        sm9::encrypt(master_pk, id, plaintext)
    }

    fn decrypt(
        &self,
        user_sk: &Sm9UserEncPrivateKey,
        id: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        sm9::decrypt(user_sk, id, ciphertext)
    }
}
