use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::codec;
use xhsm_core::format::Format as CoreFormat;
use xhsm_core::sm2;

use crate::exception::{guard, map_err};
use crate::key_handles::{Sm2KeyPair, Sm2PrivateKeyHandle, Sm2PublicKeyHandle};
use crate::options::{
    parse_sm2_cipher_mode, parse_sm2_sign_options, parse_sm2_verify_options, require_assoc,
};
use crate::sm2_bridge;
use crate::util::{bytes_to_php_binary, decode_wire, encode_wire, sm2_pk_hex, sm2_sk_hex};

#[php_class]
#[php(name = "Xhsm\\Sm2")]
#[derive(Default)]
pub struct Sm2;

#[php_impl]
impl Sm2 {
    #[php(name = "CIPHER_C1C3C2")]
    pub const CIPHER_C1C3C2: &str = "C1C3C2";
    #[php(name = "CIPHER_C1C2C3")]
    pub const CIPHER_C1C2C3: &str = "C1C2C3";
    #[php(name = "CIPHER_ASN1")]
    pub const CIPHER_ASN1: &str = "ASN1";

    #[php(name = "SIG_POLICY_PERMISSIVE")]
    pub const SIG_POLICY_PERMISSIVE: &str = "PERMISSIVE";
    #[php(name = "SIG_POLICY_LOW_S")]
    pub const SIG_POLICY_LOW_S: &str = "LOW_S";

    #[php(name = "generateKeyPair")]
    pub fn generate_key_pair() -> Result<Vec<(String, String)>, PhpException> {
        guard(|| {
            let kp = sm2::generate_keypair().map_err(map_err)?;
            Ok(vec![
                ("private_key".to_string(), kp.private_key.to_hex()),
                ("public_key".to_string(), kp.public_key.to_hex()),
            ])
        })
    }

    /// Opaque key pair — prefer over keeping hex in PHP variables.
    #[php(name = "generateKeyPairHandles")]
    pub fn generate_key_pair_handles() -> Result<Sm2KeyPair, PhpException> {
        guard(|| {
            let kp = sm2::generate_keypair().map_err(map_err)?;
            Ok(Sm2KeyPair {
                private_key: Sm2PrivateKeyHandle {
                    inner: kp.private_key,
                },
                public_key: Sm2PublicKeyHandle {
                    inner: kp.public_key,
                },
            })
        })
    }

    #[php(optional = mode)]
    pub fn encrypt(
        public_key: String,
        data: String,
        mode: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let pk = sm2_pk_hex(&public_key)?;
            sm2_bridge::encrypt_with_pk(&pk, data, mode, Self::CIPHER_C1C3C2)
        })
    }

    #[php(optional = mode)]
    pub fn decrypt(
        private_key: String,
        data: String,
        mode: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = sm2_sk_hex(&private_key)?;
            sm2_bridge::decrypt_with_sk(&sk, data, mode, Self::CIPHER_C1C3C2)
        })
    }

    #[php(optional = fmt)]
    pub fn sign(
        private_key: String,
        data: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = sm2_sk_hex(&private_key)?;
            sm2_bridge::sign_with_sk(&sk, data, fmt, sig_policy)
        })
    }

    #[php(optional = fmt)]
    pub fn verify(
        public_key: String,
        data: String,
        signature: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<bool, PhpException> {
        guard(|| {
            let pk = sm2_pk_hex(&public_key)?;
            sm2_bridge::verify_with_pk(&pk, data, signature, fmt, sig_policy)
        })
    }

    #[php(name = "signWithId")]
    #[php(optional = fmt)]
    pub fn sign_with_id(
        private_key: String,
        data: String,
        user_id: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = sm2_sk_hex(&private_key)?;
            sm2_bridge::sign_with_id_sk(&sk, data, user_id, fmt, sig_policy)
        })
    }

    #[php(name = "signWithOptions")]
    pub fn sign_with_options(
        private_key: String,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = sm2_sk_hex(&private_key)?;
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm2_sign_options(options).map_err(map_err)?;
            let encoding = parsed.fmt.sig_encoding();
            let sig = if let Some(uid) = parsed.user_id {
                sm2::sign_with_id_and_policy(
                    &sk,
                    data.as_bytes(),
                    &uid,
                    encoding,
                    parsed.sig_policy,
                )
                .map_err(map_err)?
            } else {
                sm2::sign_with_policy(&sk, data.as_bytes(), encoding, parsed.sig_policy)
                    .map_err(map_err)?
            };
            Ok(encode_wire(&sig, parsed.fmt))
        })
    }

    #[php(name = "verifyWithOptions")]
    pub fn verify_with_options(
        public_key: String,
        data: String,
        signature: String,
        options: &ZendHashTable,
    ) -> Result<bool, PhpException> {
        guard(|| {
            let pk = sm2_pk_hex(&public_key)?;
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm2_verify_options(options).map_err(map_err)?;
            let sig = decode_wire(&signature, parsed.fmt).map_err(map_err)?;
            let encoding = parsed.fmt.sig_encoding();
            if let Some(uid) = parsed.user_id {
                sm2::verify_with_id_and_policy(
                    &pk,
                    data.as_bytes(),
                    &sig,
                    &uid,
                    encoding,
                    parsed.sig_policy,
                )
                .map_err(map_err)
            } else {
                sm2::verify_with_policy(&pk, data.as_bytes(), &sig, encoding, parsed.sig_policy)
                    .map_err(map_err)
            }
        })
    }

    #[php(name = "encryptWithOptions")]
    pub fn encrypt_with_options(
        public_key: String,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            let pk = sm2_pk_hex(&public_key)?;
            require_assoc(options).map_err(map_err)?;
            let mode = parse_sm2_cipher_mode(options).map_err(map_err)?;
            let ct = sm2::encrypt(&pk, data.as_bytes(), mode).map_err(map_err)?;
            Ok(codec::hex_encode(&ct))
        })
    }

    #[php(name = "decryptWithOptions")]
    pub fn decrypt_with_options(
        private_key: String,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = sm2_sk_hex(&private_key)?;
            require_assoc(options).map_err(map_err)?;
            let mode = parse_sm2_cipher_mode(options).map_err(map_err)?;
            let ct = codec::hex_decode(&data).map_err(map_err)?;
            let pt = sm2::decrypt_auto(&sk, &ct, mode).map_err(map_err)?;
            Ok(bytes_to_php_binary(pt))
        })
    }

    #[php(name = "verifyWithId")]
    #[php(optional = fmt)]
    pub fn verify_with_id(
        public_key: String,
        data: String,
        signature: String,
        user_id: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<bool, PhpException> {
        guard(|| {
            let pk = sm2_pk_hex(&public_key)?;
            sm2_bridge::verify_with_id_pk(&pk, data, signature, user_id, fmt, sig_policy)
        })
    }
}
