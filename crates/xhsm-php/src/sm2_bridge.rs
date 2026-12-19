//! SM2 operations shared by opaque key handles.

use ext_php_rs::exception::PhpException;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::error::{Error, ErrorKind};
use xhsm_core::format::{SigWire, Sm2CipherMode, WireEncoding};
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey};
use xhsm_core::sm2;

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};
use crate::options::{
    parse_sm2_cipher_options, parse_sm2_sign_options, parse_sm2_verify_options, require_assoc,
    Sm2CipherOptions, Sm2SignOptions, Sm2VerifyOptions,
};
use crate::util::{decode_wire, encode_wire};

/// Blur wire + crypto decrypt failures so callers cannot oracle format vs integrity.
/// Includes InvalidFormat (default Hex wire decode) and Decode — not only Auth.
fn map_decrypt_err(err: Error) -> PhpException {
    match err.kind() {
        ErrorKind::InvalidFormat | ErrorKind::Decode | ErrorKind::Auth => {
            map_err(Error::auth("decrypt failed"))
        }
        _ => map_err(err),
    }
}

pub fn encrypt_with_pk(
    pk: &Sm2PublicKey,
    data: PhpBytes,
    options: Option<&ZendHashTable>,
) -> Result<PhpBytes, PhpException> {
    guard(|| {
        let parsed = parse_cipher_opts(options)?;
        let mut ct = sm2::encrypt(pk, data.as_slice(), parsed.mode).map_err(map_err)?;
        if parsed.c1_prefix {
            ct = sm2::with_uncompressed_c1_prefix(&ct, parsed.mode).map_err(map_err)?;
        }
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
        let pt = sm2::decrypt_auto(sk, &ct, parsed.mode).map_err(map_decrypt_err)?;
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
        let encoding = parsed.sig_wire.sig;
        let sig = if let Some(uid) = parsed.user_id {
            sm2::sign_with_id_and_policy(sk, data.as_slice(), &uid, encoding, parsed.sig_policy)
                .map_err(map_err)?
        } else {
            sm2::sign_with_policy(sk, data.as_slice(), encoding, parsed.sig_policy)
                .map_err(map_err)?
        };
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
        let sig = decode_wire(signature.as_slice(), parsed.sig_wire.wire).map_err(map_err)?;
        let encoding = parsed.sig_wire.sig;
        if let Some(uid) = parsed.user_id {
            sm2::verify_with_id_and_policy(
                pk,
                data.as_slice(),
                &sig,
                &uid,
                encoding,
                parsed.sig_policy,
            )
            .map_err(map_err)
        } else {
            sm2::verify_with_policy(pk, data.as_slice(), &sig, encoding, parsed.sig_policy)
                .map_err(map_err)
        }
    })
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
            wire: WireEncoding::Hex,
            c1_prefix: false,
        }),
        Some(ht) => {
            require_assoc(ht).map_err(map_err)?;
            parse_sm2_cipher_options(ht).map_err(map_err)
        }
    }
}
