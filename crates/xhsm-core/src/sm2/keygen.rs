//! SM2 key pair generation and key loading.

use libsm::sm2::ecc::EccCtx;
use libsm::sm2::signature::SigCtx;
use num_bigint::BigUint;
use num_traits::Zero;

use crate::error::{Error, Result};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};

#[derive(Clone)]
pub struct KeyPair {
    pub private_key: Sm2PrivateKey,
    pub public_key: Sm2PublicKey,
}

/// Generate an SM2 key pair. Public key is uncompressed `04||X||Y`.
pub fn generate_keypair() -> Result<KeyPair> {
    let ctx = SigCtx::new();
    let (pk, sk) = ctx
        .new_keypair()
        .map_err(|_| Error::internal("SM2 key generation failed"))?;
    let sk_bytes = ctx
        .serialize_seckey(&sk)
        .map_err(|_| Error::internal("SM2 private key serialize failed"))?;
    let pk_bytes = ctx
        .serialize_pubkey(&pk, false)
        .map_err(|_| Error::internal("SM2 public key serialize failed"))?;
    Ok(KeyPair {
        private_key: Sm2PrivateKey::from_bytes(&sk_bytes)?,
        public_key: Sm2PublicKey::from_uncompressed(&pk_bytes)?,
    })
}

pub(crate) fn load_sk(sk: &Sm2PrivateKey) -> Result<BigUint> {
    let ctx = SigCtx::new();
    let n = ctx
        .load_seckey(sk.as_bytes())
        .map_err(|_| Error::invalid_key("invalid SM2 private key"))?;
    if n.is_zero() {
        return Err(Error::invalid_key("invalid SM2 private key"));
    }
    // Ensure sk < n (load_seckey only checks > n).
    let curve = EccCtx::new();
    if n >= *curve.get_n() {
        return Err(Error::invalid_key("invalid SM2 private key"));
    }
    Ok(n)
}

pub(crate) fn load_pk(pk: &Sm2PublicKey) -> Result<libsm::sm2::ecc::Point> {
    let ctx = SigCtx::new();
    ctx.load_pubkey(pk.as_uncompressed())
        .map_err(|_| Error::invalid_key("invalid SM2 public key"))
}
