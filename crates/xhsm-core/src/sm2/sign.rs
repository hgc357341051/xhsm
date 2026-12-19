//! SM2 sign / verify.

use libsm::sm2::ecc::EccCtx;
use libsm::sm2::signature::{SigCtx, Signature};
use num_bigint::BigUint;

use super::keygen::{load_pk, load_sk};
use crate::asn1;
use crate::error::{Error, Result};
use crate::format::{SigEncoding, Sm2SigPolicy};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};

/// Default SM2 user id (GM/T interoperable default).
pub const DEFAULT_USER_ID: &str = "1234567812345678";

/// Default policy for new signatures: emit low-s to reduce malleability.
pub const DEFAULT_SIGN_POLICY: Sm2SigPolicy = Sm2SigPolicy::LowS;
/// Default verify policy: low-s (v1; use `Permissive` for legacy high-s peers).
pub const DEFAULT_VERIFY_POLICY: Sm2SigPolicy = Sm2SigPolicy::LowS;

/// Sign `data` with default user id. Returns DER or RAW bytes.
pub fn sign(sk: &Sm2PrivateKey, data: &[u8], encoding: SigEncoding) -> Result<Vec<u8>> {
    sign_with_policy(sk, data, encoding, DEFAULT_SIGN_POLICY)
}

pub fn sign_with_policy(
    sk: &Sm2PrivateKey,
    data: &[u8],
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<Vec<u8>> {
    sign_with_id_and_policy(sk, data, DEFAULT_USER_ID, encoding, policy)
}

/// Sign with an explicit user id (must be non-empty UTF-8 / byte string).
pub fn sign_with_id(
    sk: &Sm2PrivateKey,
    data: &[u8],
    user_id: &str,
    encoding: SigEncoding,
) -> Result<Vec<u8>> {
    sign_with_id_and_policy(sk, data, user_id, encoding, DEFAULT_SIGN_POLICY)
}

pub fn sign_with_id_and_policy(
    sk: &Sm2PrivateKey,
    data: &[u8],
    user_id: &str,
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<Vec<u8>> {
    require_nonempty_user_id(user_id)?;
    let ctx = SigCtx::new();
    let sk_n = load_sk(sk)?;
    let pk = ctx
        .pk_from_sk(&sk_n)
        .map_err(|_| Error::invalid_key("invalid SM2 private key"))?;
    let digest = ctx
        .hash(user_id, &pk, data)
        .map_err(|_| Error::invalid_param("SM2 user id / hash failed"))?;
    let sig = sign_raw_with_policy(&ctx, &digest, &sk_n, policy)?;
    encode_signature(&sig, encoding)
}

/// Verify signature. Returns `Ok(true/false)` for cryptographically decided
/// results; `Err` only for unparseable input / bad keys.
pub fn verify(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    encoding: SigEncoding,
) -> Result<bool> {
    verify_with_policy(pk, data, signature, encoding, DEFAULT_VERIFY_POLICY)
}

pub fn verify_with_policy(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<bool> {
    verify_with_id_and_policy(pk, data, signature, DEFAULT_USER_ID, encoding, policy)
}

pub fn verify_with_id(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    user_id: &str,
    encoding: SigEncoding,
) -> Result<bool> {
    verify_with_id_and_policy(
        pk,
        data,
        signature,
        user_id,
        encoding,
        DEFAULT_VERIFY_POLICY,
    )
}

pub fn verify_with_id_and_policy(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    user_id: &str,
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<bool> {
    require_nonempty_user_id(user_id)?;
    let ctx = SigCtx::new();
    let point = load_pk(pk)?;
    let sig = decode_signature(signature, encoding)?;
    if policy == Sm2SigPolicy::LowS && signature_is_high_s(&sig) {
        return Ok(false);
    }
    let digest = ctx
        .hash(user_id, &point, data)
        .map_err(|_| Error::invalid_param("SM2 user id / hash failed"))?;
    // Cryptographic reject → Ok(false). Only unparseable input / bad keys are Err
    // (B-59: callers must distinguish format errors from invalid signatures).
    match ctx.verify_raw(&digest, &point, &sig) {
        Ok(true) => Ok(true),
        Ok(false) => Ok(false),
        Err(_) => Ok(false),
    }
}

fn require_nonempty_user_id(user_id: &str) -> Result<()> {
    if user_id.is_empty() {
        return Err(Error::invalid_param("SM2 user id must be non-empty"));
    }
    Ok(())
}

pub(crate) fn signature_is_high_s(sig: &Signature) -> bool {
    let curve = EccCtx::new();
    let n = curve.get_n();
    sig.get_s() > &(n >> 1)
}

fn sign_raw_with_policy(
    ctx: &SigCtx,
    digest: &[u8],
    sk_n: &BigUint,
    policy: Sm2SigPolicy,
) -> Result<Signature> {
    const MAX_LOW_S_RETRIES: usize = 128;
    for attempt in 0..MAX_LOW_S_RETRIES {
        let sig = ctx
            .sign_raw(digest, sk_n)
            .map_err(|_| Error::internal("SM2 sign produced empty signature"))?;
        if policy == Sm2SigPolicy::Permissive || !signature_is_high_s(&sig) {
            return Ok(sig);
        }
        if attempt + 1 == MAX_LOW_S_RETRIES {
            return Err(Error::internal(
                "SM2 sign could not produce low-s signature",
            ));
        }
    }
    Err(Error::internal(
        "SM2 sign could not produce low-s signature",
    ))
}

fn encode_signature(sig: &Signature, encoding: SigEncoding) -> Result<Vec<u8>> {
    match encoding {
        SigEncoding::Der => {
            let der = sig.der_encode();
            if der.is_empty() {
                return Err(Error::internal("SM2 sign produced empty signature"));
            }
            Ok(der)
        }
        SigEncoding::Raw => {
            let der = sig.der_encode();
            if der.is_empty() {
                return Err(Error::internal("SM2 sign produced empty signature"));
            }
            asn1::der_to_raw(&der)
        }
    }
}

fn decode_signature(signature: &[u8], encoding: SigEncoding) -> Result<Signature> {
    if signature.is_empty() {
        return Err(Error::decode("empty SM2 signature"));
    }
    match encoding {
        SigEncoding::Der => {
            Signature::der_decode(signature).map_err(|_| Error::decode("invalid SM2 DER signature"))
        }
        SigEncoding::Raw => {
            let der = asn1::raw_to_der(signature)?;
            Signature::der_decode(&der).map_err(|_| Error::decode("invalid SM2 RAW signature"))
        }
    }
}
