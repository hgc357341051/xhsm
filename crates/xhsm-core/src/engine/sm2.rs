//! SM2 engine trait — default delegates to [`crate::sm2`] free functions (libsm).

use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};
use crate::sm2::{self, KeyPair};
use crate::Result;

use super::opts::{Sm2EncryptOpts, Sm2SignOpts};

pub trait Sm2Engine {
    fn generate_keypair(&self) -> Result<KeyPair>;

    fn sign(
        &self,
        sk: &Sm2PrivateKey,
        data: &[u8],
        encoding: SigEncoding,
        policy: Sm2SigPolicy,
    ) -> Result<Vec<u8>> {
        self.sign_with_opts(
            sk,
            data,
            Sm2SignOpts {
                encoding,
                policy,
                ..Sm2SignOpts::sign_defaults()
            },
        )
    }

    fn verify(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        signature: &[u8],
        encoding: SigEncoding,
        policy: Sm2SigPolicy,
    ) -> Result<bool> {
        self.verify_with_opts(
            pk,
            data,
            signature,
            Sm2SignOpts {
                encoding,
                policy,
                ..Sm2SignOpts::verify_defaults()
            },
        )
    }

    fn encrypt(&self, pk: &Sm2PublicKey, data: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
        self.encrypt_with_opts(
            pk,
            data,
            Sm2EncryptOpts {
                mode,
                uncompressed_c1_prefix: false,
            },
        )
    }

    fn decrypt(&self, sk: &Sm2PrivateKey, ct: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
        self.decrypt_with_opts(sk, ct, mode)
    }

    /// Sign with explicit user id / encoding / policy.
    fn sign_with_opts(
        &self,
        sk: &Sm2PrivateKey,
        data: &[u8],
        opts: Sm2SignOpts<'_>,
    ) -> Result<Vec<u8>>;

    /// Verify with explicit user id / encoding / policy.
    fn verify_with_opts(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        signature: &[u8],
        opts: Sm2SignOpts<'_>,
    ) -> Result<bool>;

    /// Encrypt; optional GmSSL-style C1 `0x04` prefix via [`Sm2EncryptOpts`].
    fn encrypt_with_opts(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        opts: Sm2EncryptOpts,
    ) -> Result<Vec<u8>>;

    fn decrypt_with_opts(
        &self,
        sk: &Sm2PrivateKey,
        ct: &[u8],
        mode: Sm2CipherMode,
    ) -> Result<Vec<u8>>;
}

/// Production engine: libsm ECC + in-crate PKE (feature `engine-libsm`, default).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSm2Engine;

impl Sm2Engine for DefaultSm2Engine {
    fn generate_keypair(&self) -> Result<KeyPair> {
        sm2::generate_keypair()
    }

    fn sign_with_opts(
        &self,
        sk: &Sm2PrivateKey,
        data: &[u8],
        opts: Sm2SignOpts<'_>,
    ) -> Result<Vec<u8>> {
        if opts.user_id.is_empty() {
            return Err(crate::Error::invalid_param("SM2 user id must be non-empty"));
        }
        sm2::sign_with_id_and_policy(sk, data, opts.user_id, opts.encoding, opts.policy)
    }

    fn verify_with_opts(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        signature: &[u8],
        opts: Sm2SignOpts<'_>,
    ) -> Result<bool> {
        if opts.user_id.is_empty() {
            return Err(crate::Error::invalid_param("SM2 user id must be non-empty"));
        }
        sm2::verify_with_id_and_policy(
            pk,
            data,
            signature,
            opts.user_id,
            opts.encoding,
            opts.policy,
        )
    }

    fn encrypt_with_opts(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        opts: Sm2EncryptOpts,
    ) -> Result<Vec<u8>> {
        let ct = sm2::encrypt(pk, data, opts.mode)?;
        if opts.uncompressed_c1_prefix {
            sm2::with_uncompressed_c1_prefix(&ct, opts.mode)
        } else {
            Ok(ct)
        }
    }

    fn decrypt_with_opts(
        &self,
        sk: &Sm2PrivateKey,
        ct: &[u8],
        mode: Sm2CipherMode,
    ) -> Result<Vec<u8>> {
        sm2::decrypt_auto(sk, ct, mode)
    }
}
