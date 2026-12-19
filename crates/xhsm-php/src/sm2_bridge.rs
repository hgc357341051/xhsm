//! SM2 operations shared by opaque key handles — thin over [`DefaultSm2Engine`].

use ext_php_rs::exception::PhpException;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::engine::{DefaultSm2Engine, Sm2EncryptOpts, Sm2Engine, Sm2SignOpts};
use xhsm_core::error::Error;
use xhsm_core::format::{SigWire, Sm2CipherMode, DEFAULT_CIPHER_WIRE};
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey};
use xhsm_core::sm2;

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_decrypt_err, map_err};
use crate::ini;
use crate::options::{
    parse_sm2_cipher_options, parse_sm2_sign_options, parse_sm2_verify_options, require_assoc,
    Sm2CipherOptions, Sm2SignOptions, Sm2VerifyOptions,
};
use crate::util::{decode_wire, encode_wire};

const ENGINE: DefaultSm2Engine = DefaultSm2Engine;

pub fn encrypt_with_pk(
    pk: &Sm2PublicKey,
    data: PhpBytes,
    options: Option<&ZendHashTable>,
) -> Result<PhpBytes, PhpException> {
    guard(|| {
        let parsed = parse_cipher_opts(options)?;
        let ct = ENGINE
            .encrypt_with_opts(
                pk,
                data.as_slice(),
                Sm2EncryptOpts {
                    mode: parsed.mode,
                    uncompressed_c1_prefix: parsed.c1_prefix,
                },
            )
            .map_err(map_err)?;
        Ok(encode_wire(&ct, parsed.wire))
    })
}

pub fn decrypt_with_sk(
    sk: &Sm2PrivateKey,
    data: PhpBytes,
    options: Option<&ZendHashTable>,
) -> Result<PhpBytes, PhpException> {
    guard(|| {
        let parsed = parse_cipher_opts(options)?;
        let ct = decode_wire(data.as_slice(), parsed.wire).map_err(map_decrypt_err)?;
        let pt = ENGINE
            .decrypt_with_opts(
                sk,
                &ct,
                Sm2EncryptOpts {
                    mode: parsed.mode,
                    uncompressed_c1_prefix: false,
                },
            )
            .map_err(map_decrypt_err)?;
        Ok(PhpBytes(pt))
    })
}

pub fn sign_with_sk(
    sk: &Sm2PrivateKey,
    data: PhpBytes,
    options: Option<&ZendHashTable>,
) -> Result<PhpBytes, PhpException> {
    guard(|| {
        let parsed = parse_sign_opts(options)?;
        let opts = sign_opts_from(&parsed);
        let sig = ENGINE
            .sign_with_opts(sk, data.as_slice(), opts)
            .map_err(map_err)?;
        Ok(encode_wire(&sig, parsed.sig_wire.wire))
    })
}

pub fn verify_with_pk(
    pk: &Sm2PublicKey,
    data: PhpBytes,
    signature: PhpBytes,
    options: Option<&ZendHashTable>,
) -> Result<bool, PhpException> {
    guard(|| {
        let parsed = parse_verify_opts(options)?;
        // Bad wire → false (no ERR_DECODE oracle vs crypto fail); matches hmacVerify.
        let Ok(sig) = decode_wire(signature.as_slice(), parsed.sig_wire.wire) else {
            return Ok(false);
        };
        let opts = verify_opts_from(&parsed);
        ENGINE
            .verify_with_opts(pk, data.as_slice(), &sig, opts)
            .map_err(map_err)
    })
}

/// Batch sign: shared SigCtx / key load. Returns wire-encoded signatures.
pub fn sign_many_with_sk(
    sk: &Sm2PrivateKey,
    messages: Vec<PhpBytes>,
    options: Option<&ZendHashTable>,
) -> Result<Vec<PhpBytes>, PhpException> {
    guard(|| {
        // Pool ceiling first (may be below core MAX_BATCH via xhsm.max_batch).
        ini::require_batch_len(messages.len())?;
        let msgs: Vec<&[u8]> = messages.iter().map(|m| m.as_slice()).collect();
        sm2::check_batch_message_bytes(msgs.iter().copied()).map_err(map_err)?;
        let parsed = parse_sign_opts(options)?;
        let wire = parsed.sig_wire.wire;
        let opts = sign_opts_from(&parsed);
        let raw = ENGINE.sign_many(sk, &msgs, opts).map_err(map_err)?;
        Ok(raw.into_iter().map(|sig| encode_wire(&sig, wire)).collect())
    })
}

/// Batch verify: parallel `messages` / `signatures` (same length). Shared PK load.
///
/// Applies `xhsm.max_batch` / [`sm2::MAX_BATCH`] **before** per-item work (1.9.1:
/// prior PHP path looped `verify_with_opts` and skipped the batch DoS gate).
pub fn verify_many_with_pk(
    pk: &Sm2PublicKey,
    messages: Vec<PhpBytes>,
    signatures: Vec<PhpBytes>,
    options: Option<&ZendHashTable>,
) -> Result<Vec<bool>, PhpException> {
    guard(|| {
        if messages.len() != signatures.len() {
            return Err(map_err(Error::invalid_param(
                "verifyMany: messages and signatures length mismatch",
            )));
        }
        ini::require_batch_len(messages.len())?;
        sm2::check_batch_message_bytes(messages.iter().map(|m| m.as_slice())).map_err(map_err)?;
        let parsed = parse_verify_opts(options)?;
        let wire = parsed.sig_wire.wire;
        let mut decoded: Vec<Option<Vec<u8>>> = Vec::with_capacity(signatures.len());
        for sig in &signatures {
            // Per-item soft-fail on bad wire (no batch-wide Decode oracle).
            decoded.push(decode_wire(sig.as_slice(), wire).ok());
        }
        let opts = verify_opts_from(&parsed);
        let mut out = Vec::with_capacity(messages.len());
        for (msg, sig_opt) in messages.iter().zip(decoded.iter()) {
            match sig_opt {
                None => out.push(false),
                Some(sig) => {
                    let ok = ENGINE
                        .verify_with_opts(pk, msg.as_slice(), sig, opts)
                        .map_err(map_err)?;
                    out.push(ok);
                }
            }
        }
        Ok(out)
    })
}

fn sign_opts_from(parsed: &Sm2SignOptions) -> Sm2SignOpts<'_> {
    Sm2SignOpts {
        user_id: parsed.user_id.as_deref().unwrap_or(sm2::DEFAULT_USER_ID),
        encoding: parsed.sig_wire.sig,
        policy: parsed.sig_policy,
    }
}

fn verify_opts_from(parsed: &Sm2VerifyOptions) -> Sm2SignOpts<'_> {
    Sm2SignOpts {
        user_id: parsed.user_id.as_deref().unwrap_or(sm2::DEFAULT_USER_ID),
        encoding: parsed.sig_wire.sig,
        policy: parsed.sig_policy,
    }
}

fn parse_sign_opts(options: Option<&ZendHashTable>) -> Result<Sm2SignOptions, PhpException> {
    match options {
        None => Ok(Sm2SignOptions {
            sig_wire: SigWire::der_hex(),
            sig_policy: sm2::DEFAULT_SIGN_POLICY,
            user_id: None,
        }),
        Some(ht) => {
            require_assoc(ht).map_err(map_err)?;
            parse_sm2_sign_options(ht).map_err(map_err)
        }
    }
}

fn parse_verify_opts(options: Option<&ZendHashTable>) -> Result<Sm2VerifyOptions, PhpException> {
    match options {
        None => Ok(Sm2VerifyOptions {
            sig_wire: SigWire::der_hex(),
            sig_policy: sm2::DEFAULT_VERIFY_POLICY,
            user_id: None,
        }),
        Some(ht) => {
            require_assoc(ht).map_err(map_err)?;
            parse_sm2_verify_options(ht).map_err(map_err)
        }
    }
}

fn parse_cipher_opts(options: Option<&ZendHashTable>) -> Result<Sm2CipherOptions, PhpException> {
    match options {
        None => Ok(Sm2CipherOptions {
            mode: Sm2CipherMode::C1C3C2,
            wire: DEFAULT_CIPHER_WIRE,
            c1_prefix: false,
        }),
        Some(ht) => {
            require_assoc(ht).map_err(map_err)?;
            parse_sm2_cipher_options(ht).map_err(map_err)
        }
    }
}
