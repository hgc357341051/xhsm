//! SM2 operations shared by opaque key handles.

use ext_php_rs::exception::PhpException;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::codec;
use xhsm_core::format::Sm2CipherMode;
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey};
use xhsm_core::sm2;

use crate::exception::map_err;
use crate::options::{
    parse_sm2_cipher_mode, parse_sm2_sign_options, parse_sm2_verify_options, require_assoc,
    Sm2SignOptions, Sm2VerifyOptions,
};
use crate::util::{bytes_to_php_binary, decode_wire, encode_wire};

pub fn encrypt_with_pk(
    pk: &Sm2PublicKey,
    data: String,
    options: Option<&ZendHashTable>,
) -> Result<String, PhpException> {
    let mode = match options {
        None => Sm2CipherMode::C1C3C2,
        Some(ht) => {
            require_assoc(ht).map_err(map_err)?;
            parse_sm2_cipher_mode(ht).map_err(map_err)?
        }
    };
    let ct = sm2::encrypt(pk, data.as_bytes(), mode).map_err(map_err)?;
    Ok(codec::hex_encode(&ct))
}

pub fn decrypt_with_sk(
    sk: &Sm2PrivateKey,
    data: String,
    options: Option<&ZendHashTable>,
) -> Result<String, PhpException> {
    let mode = match options {
        None => Sm2CipherMode::C1C3C2,
        Some(ht) => {
            require_assoc(ht).map_err(map_err)?;
            parse_sm2_cipher_mode(ht).map_err(map_err)?
        }
    };
    let ct = codec::hex_decode(&data).map_err(map_err)?;
    let pt = sm2::decrypt_auto(sk, &ct, mode).map_err(map_err)?;
    Ok(bytes_to_php_binary(pt))
}

pub fn sign_with_sk(
    sk: &Sm2PrivateKey,
    data: String,
    options: Option<&ZendHashTable>,
) -> Result<String, PhpException> {
    let parsed = parse_sign_opts(options)?;
    let encoding = parsed.fmt.sig_encoding();
    let sig = if let Some(uid) = parsed.user_id {
        sm2::sign_with_id_and_policy(sk, data.as_bytes(), &uid, encoding, parsed.sig_policy)
            .map_err(map_err)?
    } else {
        sm2::sign_with_policy(sk, data.as_bytes(), encoding, parsed.sig_policy).map_err(map_err)?
    };
    Ok(encode_wire(&sig, parsed.fmt).map_err(map_err)?)
}

pub fn verify_with_pk(
    pk: &Sm2PublicKey,
    data: String,
    signature: String,
    options: Option<&ZendHashTable>,
) -> Result<bool, PhpException> {
    let parsed = parse_verify_opts(options)?;
    let sig = decode_wire(&signature, parsed.fmt).map_err(map_err)?;
    let encoding = parsed.fmt.sig_encoding();
    if let Some(uid) = parsed.user_id {
        sm2::verify_with_id_and_policy(pk, data.as_bytes(), &sig, &uid, encoding, parsed.sig_policy)
            .map_err(map_err)
    } else {
        sm2::verify_with_policy(pk, data.as_bytes(), &sig, encoding, parsed.sig_policy)
            .map_err(map_err)
    }
}

fn parse_sign_opts(options: Option<&ZendHashTable>) -> Result<Sm2SignOptions, PhpException> {
    match options {
        None => Ok(Sm2SignOptions {
            fmt: xhsm_core::Format::DerHex,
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
            fmt: xhsm_core::Format::DerHex,
            sig_policy: sm2::DEFAULT_VERIFY_POLICY,
            user_id: None,
        }),
        Some(ht) => {
            require_assoc(ht).map_err(map_err)?;
            parse_sm2_verify_options(ht).map_err(map_err)
        }
    }
}
