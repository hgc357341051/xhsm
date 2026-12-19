//! SM2 operations shared by static `Sm2` methods and opaque key handles.

use ext_php_rs::exception::PhpException;
use xhsm_core::codec;
use xhsm_core::format::{Format as CoreFormat, Sm2CipherMode, Sm2SigPolicy};
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey};
use xhsm_core::sm2;

use crate::exception::map_err;
use crate::util::{bytes_to_php_binary, decode_wire, encode_wire};

pub fn encrypt_with_pk(
    pk: &Sm2PublicKey,
    data: String,
    mode: Option<String>,
    default_mode: &str,
) -> Result<String, PhpException> {
    let mode = Sm2CipherMode::parse(mode.as_deref().unwrap_or(default_mode)).map_err(map_err)?;
    let ct = sm2::encrypt(pk, data.as_bytes(), mode).map_err(map_err)?;
    Ok(codec::hex_encode(&ct))
}

pub fn decrypt_with_sk(
    sk: &Sm2PrivateKey,
    data: String,
    mode: Option<String>,
    default_mode: &str,
) -> Result<String, PhpException> {
    let mode = Sm2CipherMode::parse(mode.as_deref().unwrap_or(default_mode)).map_err(map_err)?;
    let ct = codec::hex_decode(&data).map_err(map_err)?;
    let pt = sm2::decrypt_auto(sk, &ct, mode).map_err(map_err)?;
    Ok(bytes_to_php_binary(pt))
}

pub fn sign_with_sk(
    sk: &Sm2PrivateKey,
    data: String,
    fmt: Option<String>,
    sig_policy: Option<String>,
) -> Result<String, PhpException> {
    let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
    let policy = parse_sign_policy(sig_policy.as_deref()).map_err(map_err)?;
    let sig = sm2::sign_with_policy(sk, data.as_bytes(), format.sig_encoding(), policy)
        .map_err(map_err)?;
    Ok(encode_wire(&sig, format))
}

pub fn sign_with_id_sk(
    sk: &Sm2PrivateKey,
    data: String,
    user_id: String,
    fmt: Option<String>,
    sig_policy: Option<String>,
) -> Result<String, PhpException> {
    let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
    let policy = parse_sign_policy(sig_policy.as_deref()).map_err(map_err)?;
    let sig =
        sm2::sign_with_id_and_policy(sk, data.as_bytes(), &user_id, format.sig_encoding(), policy)
            .map_err(map_err)?;
    Ok(encode_wire(&sig, format))
}

pub fn verify_with_pk(
    pk: &Sm2PublicKey,
    data: String,
    signature: String,
    fmt: Option<String>,
    sig_policy: Option<String>,
) -> Result<bool, PhpException> {
    let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
    let sig = decode_wire(&signature, format).map_err(map_err)?;
    let policy = parse_verify_policy(sig_policy.as_deref()).map_err(map_err)?;
    sm2::verify_with_policy(pk, data.as_bytes(), &sig, format.sig_encoding(), policy)
        .map_err(map_err)
}

pub fn verify_with_id_pk(
    pk: &Sm2PublicKey,
    data: String,
    signature: String,
    user_id: String,
    fmt: Option<String>,
    sig_policy: Option<String>,
) -> Result<bool, PhpException> {
    let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
    let sig = decode_wire(&signature, format).map_err(map_err)?;
    let policy = parse_verify_policy(sig_policy.as_deref()).map_err(map_err)?;
    sm2::verify_with_id_and_policy(
        pk,
        data.as_bytes(),
        &sig,
        &user_id,
        format.sig_encoding(),
        policy,
    )
    .map_err(map_err)
}

fn parse_sign_policy(s: Option<&str>) -> xhsm_core::Result<Sm2SigPolicy> {
    match s {
        None => Ok(sm2::DEFAULT_SIGN_POLICY),
        Some(v) => Sm2SigPolicy::parse(v),
    }
}

fn parse_verify_policy(s: Option<&str>) -> xhsm_core::Result<Sm2SigPolicy> {
    match s {
        None => Ok(sm2::DEFAULT_VERIFY_POLICY),
        Some(v) => Sm2SigPolicy::parse(v),
    }
}
