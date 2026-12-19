//! Opaque in-process key handles — keys stay in Rust zeroizing newtypes until used.

use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::codec;
use xhsm_core::sm2;

use crate::exception::{guard, map_err};
use crate::options::{
    parse_sm2_cipher_mode, parse_sm2_sign_options, parse_sm2_verify_options, parse_sm4_options,
    require_assoc,
};
use crate::sm2::Sm2;
use crate::sm2_bridge;
use crate::sm4::Sm4;
use crate::util::{
    bytes_to_php_binary, decode_wire, encode_wire, sm2_pk_hex, sm2_sk_hex, sm4_key_hex,
};
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};

const REDACTED: &str = "[xhsm: redacted]";

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm2KeyPair")]
pub struct Sm2KeyPair {
    pub(crate) private_key: Sm2PrivateKeyHandle,
    pub(crate) public_key: Sm2PublicKeyHandle,
}

#[php_impl]
impl Sm2KeyPair {
    #[php(getter, name = "privateKey")]
    pub fn private_key(&self) -> Sm2PrivateKeyHandle {
        self.private_key.clone()
    }

    #[php(getter, name = "publicKey")]
    pub fn public_key(&self) -> Sm2PublicKeyHandle {
        self.public_key.clone()
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm2PrivateKey")]
pub struct Sm2PrivateKeyHandle {
    pub(crate) inner: Sm2PrivateKey,
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm2PublicKey")]
pub struct Sm2PublicKeyHandle {
    pub(crate) inner: Sm2PublicKey,
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm4Key")]
pub struct Sm4KeyHandle {
    pub(crate) inner: Sm4Key,
}

#[php_impl]
impl Sm2PrivateKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(hex: String) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: sm2_sk_hex(&hex)?,
            })
        })
    }

    #[php(name = "toHex")]
    pub fn to_hex(&self) -> Result<String, PhpException> {
        guard(|| Ok(self.inner.to_hex()))
    }

    #[php(name = "__toString")]
    pub fn to_string_redacted(&self) -> String {
        REDACTED.to_string()
    }

    #[php(optional = fmt)]
    pub fn sign(
        &self,
        data: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<String, PhpException> {
        sm2_bridge::sign_with_sk(&self.inner, data, fmt, sig_policy)
    }

    #[php(name = "signWithId")]
    #[php(optional = fmt)]
    pub fn sign_with_id(
        &self,
        data: String,
        user_id: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<String, PhpException> {
        sm2_bridge::sign_with_id_sk(&self.inner, data, user_id, fmt, sig_policy)
    }

    #[php(name = "signWithOptions")]
    pub fn sign_with_options(
        &self,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm2_sign_options(options).map_err(map_err)?;
            let encoding = parsed.fmt.sig_encoding();
            let sig = if let Some(uid) = parsed.user_id {
                sm2::sign_with_id_and_policy(
                    &self.inner,
                    data.as_bytes(),
                    &uid,
                    encoding,
                    parsed.sig_policy,
                )
                .map_err(map_err)?
            } else {
                sm2::sign_with_policy(&self.inner, data.as_bytes(), encoding, parsed.sig_policy)
                    .map_err(map_err)?
            };
            Ok(encode_wire(&sig, parsed.fmt))
        })
    }

    #[php(optional = mode)]
    pub fn decrypt(&self, data: String, mode: Option<String>) -> Result<String, PhpException> {
        sm2_bridge::decrypt_with_sk(&self.inner, data, mode, Sm2::CIPHER_C1C3C2)
    }

    #[php(name = "decryptWithOptions")]
    pub fn decrypt_with_options(
        &self,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let mode = parse_sm2_cipher_mode(options).map_err(map_err)?;
            let ct = codec::hex_decode(&data).map_err(map_err)?;
            let pt = sm2::decrypt_auto(&self.inner, &ct, mode).map_err(map_err)?;
            Ok(bytes_to_php_binary(pt))
        })
    }
}

#[php_impl]
impl Sm2PublicKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(hex: String) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: sm2_pk_hex(&hex)?,
            })
        })
    }

    #[php(name = "toHex")]
    pub fn to_hex(&self) -> Result<String, PhpException> {
        guard(|| Ok(self.inner.to_hex()))
    }

    #[php(name = "__toString")]
    pub fn to_string_redacted(&self) -> String {
        REDACTED.to_string()
    }

    #[php(optional = mode)]
    pub fn encrypt(&self, data: String, mode: Option<String>) -> Result<String, PhpException> {
        sm2_bridge::encrypt_with_pk(&self.inner, data, mode, Sm2::CIPHER_C1C3C2)
    }

    #[php(name = "encryptWithOptions")]
    pub fn encrypt_with_options(
        &self,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let mode = parse_sm2_cipher_mode(options).map_err(map_err)?;
            let ct = sm2::encrypt(&self.inner, data.as_bytes(), mode).map_err(map_err)?;
            Ok(codec::hex_encode(&ct))
        })
    }

    #[php(optional = fmt)]
    pub fn verify(
        &self,
        data: String,
        signature: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<bool, PhpException> {
        sm2_bridge::verify_with_pk(&self.inner, data, signature, fmt, sig_policy)
    }

    #[php(name = "verifyWithId")]
    #[php(optional = fmt)]
    pub fn verify_with_id(
        &self,
        data: String,
        signature: String,
        user_id: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<bool, PhpException> {
        sm2_bridge::verify_with_id_pk(&self.inner, data, signature, user_id, fmt, sig_policy)
    }

    #[php(name = "verifyWithOptions")]
    pub fn verify_with_options(
        &self,
        data: String,
        signature: String,
        options: &ZendHashTable,
    ) -> Result<bool, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm2_verify_options(options).map_err(map_err)?;
            let sig = decode_wire(&signature, parsed.fmt).map_err(map_err)?;
            let encoding = parsed.fmt.sig_encoding();
            if let Some(uid) = parsed.user_id {
                sm2::verify_with_id_and_policy(
                    &self.inner,
                    data.as_bytes(),
                    &sig,
                    &uid,
                    encoding,
                    parsed.sig_policy,
                )
                .map_err(map_err)
            } else {
                sm2::verify_with_policy(
                    &self.inner,
                    data.as_bytes(),
                    &sig,
                    encoding,
                    parsed.sig_policy,
                )
                .map_err(map_err)
            }
        })
    }
}

#[php_impl]
impl Sm4KeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(hex: String) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: sm4_key_hex(&hex)?,
            })
        })
    }

    #[php(name = "__toString")]
    pub fn to_string_redacted(&self) -> String {
        REDACTED.to_string()
    }

    #[php(optional = mode)]
    pub fn encrypt(
        &self,
        iv: String,
        data: String,
        mode: Option<String>,
        aad: Option<String>,
        allow_insecure_ecb: Option<bool>,
    ) -> Result<String, PhpException> {
        Sm4::encrypt_with_key(&self.inner, iv, data, mode, aad, allow_insecure_ecb)
    }

    #[php(optional = mode)]
    pub fn decrypt(
        &self,
        iv: String,
        data: String,
        mode: Option<String>,
        aad: Option<String>,
        allow_insecure_ecb: Option<bool>,
    ) -> Result<String, PhpException> {
        Sm4::decrypt_with_key(&self.inner, iv, data, mode, aad, allow_insecure_ecb)
    }

    #[php(name = "encryptWithOptions")]
    pub fn encrypt_with_options(
        &self,
        iv: String,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm4_options(options).map_err(map_err)?;
            Sm4::encrypt_with_key_opts(&self.inner, iv, data, parsed)
        })
    }

    #[php(name = "decryptWithOptions")]
    pub fn decrypt_with_options(
        &self,
        iv: String,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm4_options(options).map_err(map_err)?;
            Sm4::decrypt_with_key_opts(&self.inner, iv, data, parsed)
        })
    }
}
