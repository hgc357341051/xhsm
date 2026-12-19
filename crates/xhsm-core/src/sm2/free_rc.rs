//! Free-function SM2 surface when only `engine-rustcrypto` is enabled
//! (`--no-default-features --features engine-rustcrypto`).
//!
//! Thin wrappers over [`crate::engine::RustCryptoSm2Engine`] so the public
//! `sm2::*` free API stays available without linking libsm.

use crate::engine::{RustCryptoSm2Engine, Sm2Engine};
use crate::error::Result;
use crate::format::{SigEncoding, Sm2CipherMode};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};

use super::opts::Sm2EncryptOpts;
use super::opts::Sm2SignOpts;
use super::KeyPair;

const ENGINE: RustCryptoSm2Engine = RustCryptoSm2Engine;

pub fn generate_keypair() -> Result<KeyPair> {
    ENGINE.generate_keypair()
}

pub fn sign(sk: &Sm2PrivateKey, data: &[u8], encoding: SigEncoding) -> Result<Vec<u8>> {
    ENGINE.sign(sk, data, encoding)
}

pub fn sign_with_opts(sk: &Sm2PrivateKey, data: &[u8], opts: Sm2SignOpts<'_>) -> Result<Vec<u8>> {
    ENGINE.sign_with_opts(sk, data, opts)
}

pub fn verify(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    encoding: SigEncoding,
) -> Result<bool> {
    ENGINE.verify(pk, data, signature, encoding)
}

pub fn verify_with_opts(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    opts: Sm2SignOpts<'_>,
) -> Result<bool> {
    ENGINE.verify_with_opts(pk, data, signature, opts)
}

pub fn sign_many(
    sk: &Sm2PrivateKey,
    messages: &[&[u8]],
    encoding: SigEncoding,
) -> Result<Vec<Vec<u8>>> {
    ENGINE.sign_many(
        sk,
        messages,
        Sm2SignOpts {
            encoding,
            ..Sm2SignOpts::sign_defaults()
        },
    )
}

pub fn sign_many_with_opts(
    sk: &Sm2PrivateKey,
    messages: &[&[u8]],
    opts: Sm2SignOpts<'_>,
) -> Result<Vec<Vec<u8>>> {
    ENGINE.sign_many(sk, messages, opts)
}

pub fn verify_many(
    pk: &Sm2PublicKey,
    items: &[(&[u8], &[u8])],
    encoding: SigEncoding,
) -> Result<Vec<bool>> {
    ENGINE.verify_many(
        pk,
        items,
        Sm2SignOpts {
            encoding,
            ..Sm2SignOpts::verify_defaults()
        },
    )
}

pub fn verify_many_with_opts(
    pk: &Sm2PublicKey,
    items: &[(&[u8], &[u8])],
    opts: Sm2SignOpts<'_>,
) -> Result<Vec<bool>> {
    ENGINE.verify_many(pk, items, opts)
}

pub fn encrypt(pk: &Sm2PublicKey, data: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    ENGINE.encrypt(pk, data, mode)
}

pub fn encrypt_with_opts(pk: &Sm2PublicKey, data: &[u8], opts: Sm2EncryptOpts) -> Result<Vec<u8>> {
    ENGINE.encrypt_with_opts(pk, data, opts)
}

pub fn decrypt(sk: &Sm2PrivateKey, ct: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    ENGINE.decrypt(sk, ct, mode)
}
