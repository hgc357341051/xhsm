//! SM2 sign / verify (opts-first).

use libsm::sm2::ecc::EccCtx;
use libsm::sm2::signature::{SigCtx, Signature};
use num_bigint::BigUint;

use super::keygen::{load_pk, load_sk};
use super::opts::Sm2SignOpts;
use crate::asn1;
use crate::error::{Error, Result};
use crate::format::{SigEncoding, Sm2SigPolicy};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};

/// Sign `data` with default opts (default user id, DER, LowS).
pub fn sign(sk: &Sm2PrivateKey, data: &[u8], encoding: SigEncoding) -> Result<Vec<u8>> {
    sign_with_opts(
        sk,
        data,
        Sm2SignOpts {
            encoding,
            ..Sm2SignOpts::sign_defaults()
        },
    )
}

/// Sign with explicit [`Sm2SignOpts`] (preferred over combinatorial helpers).
pub fn sign_with_opts(sk: &Sm2PrivateKey, data: &[u8], opts: Sm2SignOpts<'_>) -> Result<Vec<u8>> {
    require_nonempty_user_id(opts.user_id)?;
    require_message_len(data)?;
    let ctx = SigCtx::new();
    let sk_n = load_sk(sk)?;
    let pk = ctx
        .pk_from_sk(&sk_n)
        .map_err(|_| Error::invalid_key("invalid SM2 private key"))?;
    let digest = ctx
        .hash(opts.user_id, &pk, data)
        .map_err(|_| Error::invalid_param("SM2 user id / hash failed"))?;
    let sig = sign_raw_with_policy(&ctx, &digest, &sk_n, opts.policy)?;
    encode_signature(&sig, opts.encoding)
}

/// Verify signature with default opts (default user id, DER, LowS).
///
/// Returns `Ok(true/false)` for cryptographically decided results; `Err` only
/// for unparseable input / bad keys.
pub fn verify(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    encoding: SigEncoding,
) -> Result<bool> {
    verify_with_opts(
        pk,
        data,
        signature,
        Sm2SignOpts {
            encoding,
            ..Sm2SignOpts::verify_defaults()
        },
    )
}

/// Verify with explicit [`Sm2SignOpts`].
pub fn verify_with_opts(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    opts: Sm2SignOpts<'_>,
) -> Result<bool> {
    require_nonempty_user_id(opts.user_id)?;
    require_message_len(data)?;
    let ctx = SigCtx::new();
    let point = load_pk(pk)?;
    verify_one(
        &ctx,
        &point,
        data,
        signature,
        opts.user_id,
        opts.encoding,
        opts.policy,
    )
}

/// Verify many `(data, signature)` pairs with default opts (encoding only; LowS).
///
/// Reuses `SigCtx` and the loaded public point (fewer allocs than N×[`verify`]).
/// Prefer [`verify_many_with_opts`] when policy / user id differ from defaults.
pub fn verify_many(
    pk: &Sm2PublicKey,
    items: &[(&[u8], &[u8])],
    encoding: SigEncoding,
) -> Result<Vec<bool>> {
    verify_many_with_opts(
        pk,
        items,
        Sm2SignOpts {
            encoding,
            ..Sm2SignOpts::verify_defaults()
        },
    )
}

fn require_batch_len(len: usize) -> Result<()> {
    if len > super::MAX_BATCH {
        return Err(Error::invalid_param(
            "SM2 batch exceeds MAX_BATCH (10000 items)",
        ));
    }
    Ok(())
}

fn require_message_len(data: &[u8]) -> Result<()> {
    if data.len() > super::MAX_SIGN_MESSAGE {
        return Err(Error::invalid_param("SM2 message exceeds MAX_SIGN_MESSAGE"));
    }
    Ok(())
}

/// Batch verify with shared `SigCtx` / public point.
pub fn verify_many_with_opts(
    pk: &Sm2PublicKey,
    items: &[(&[u8], &[u8])],
    opts: Sm2SignOpts<'_>,
) -> Result<Vec<bool>> {
    require_nonempty_user_id(opts.user_id)?;
    require_batch_len(items.len())?;
    let ctx = SigCtx::new();
    let point = load_pk(pk)?;
    let mut out = Vec::with_capacity(items.len());
    for (data, signature) in items {
        out.push(verify_one(
            &ctx,
            &point,
            data,
            signature,
            opts.user_id,
            opts.encoding,
            opts.policy,
        )?);
    }
    Ok(out)
}

/// Sign many messages with default opts (encoding only; LowS + default user id).
/// Prefer [`sign_many_with_opts`] when policy / user id differ from defaults.
pub fn sign_many(
    sk: &Sm2PrivateKey,
    messages: &[&[u8]],
    encoding: SigEncoding,
) -> Result<Vec<Vec<u8>>> {
    sign_many_with_opts(
        sk,
        messages,
        Sm2SignOpts {
            encoding,
            ..Sm2SignOpts::sign_defaults()
        },
    )
}

/// Batch sign with shared `SigCtx` + sk/pk load.
pub fn sign_many_with_opts(
    sk: &Sm2PrivateKey,
    messages: &[&[u8]],
    opts: Sm2SignOpts<'_>,
) -> Result<Vec<Vec<u8>>> {
    require_nonempty_user_id(opts.user_id)?;
    require_batch_len(messages.len())?;
    for data in messages {
        require_message_len(data)?;
    }
    let ctx = SigCtx::new();
    let sk_n = load_sk(sk)?;
    let pk = ctx
        .pk_from_sk(&sk_n)
        .map_err(|_| Error::invalid_key("invalid SM2 private key"))?;
    let mut out = Vec::with_capacity(messages.len());
    for data in messages {
        let digest = ctx
            .hash(opts.user_id, &pk, data)
            .map_err(|_| Error::invalid_param("SM2 user id / hash failed"))?;
        let sig = sign_raw_with_policy(&ctx, &digest, &sk_n, opts.policy)?;
        out.push(encode_signature(&sig, opts.encoding)?);
    }
    Ok(out)
}

fn verify_one(
    ctx: &SigCtx,
    point: &libsm::sm2::ecc::Point,
    data: &[u8],
    signature: &[u8],
    user_id: &str,
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<bool> {
    require_message_len(data)?;
    let sig = decode_signature(signature, encoding)?;
    let digest = ctx
        .hash(user_id, point, data)
        .map_err(|_| Error::invalid_param("SM2 user id / hash failed"))?;
    // Always run ECC verify before LowS gate so high-s rejects are not a fast
    // timing oracle vs cryptographically invalid signatures.
    let crypto_ok = match ctx.verify_raw(&digest, point, &sig) {
        Ok(true) => true,
        Ok(false) | Err(_) => false,
    };
    let low_s_ok = policy != Sm2SigPolicy::LowS || !signature_is_high_s(&sig);
    Ok(crypto_ok && low_s_ok)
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
