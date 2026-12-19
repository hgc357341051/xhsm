//! Opaque in-process key handles — keys stay in Rust zeroizing newtypes.

use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};
use crate::sm2_bridge;
use crate::sm4::Sm4;
use crate::util::{sm2_pk_hex, sm2_sk_hex, sm4_key_hex};

const REDACTED: &str = "[xhsm: redacted]";

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm2KeyPair")]
pub struct Sm2KeyPair {
    pub(crate) sk: Sm2PrivateKeyHandle,
    pub(crate) pk: Sm2PublicKeyHandle,
}

#[php_impl]
impl Sm2KeyPair {
    #[php(name = "getPrivateKey")]
    pub fn get_private_key(&self) -> Sm2PrivateKeyHandle {
        self.sk.clone()
    }

    #[php(name = "getPublicKey")]
    pub fn get_public_key(&self) -> Sm2PublicKeyHandle {
        self.pk.clone()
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

    #[php(name = "import")]
    pub fn import(encoding: String, material: String) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => Ok(Self {
                inner: sm2_sk_hex(&material)?,
            }),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use HEX)",
            ))),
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

    #[php(name = "__debugInfo")]
    pub fn debug_info(&self) -> Vec<(String, String)> {
        vec![("xhsm".into(), REDACTED.into())]
    }

    #[php(optional = options)]
    pub fn sign(
        &self,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        sm2_bridge::sign_with_sk(&self.inner, data, options)
    }

    #[php(optional = options)]
    pub fn decrypt(
        &self,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        sm2_bridge::decrypt_with_sk(&self.inner, data, options)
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

    #[php(name = "import")]
    pub fn import(encoding: String, material: String) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => Ok(Self {
                inner: sm2_pk_hex(&material)?,
            }),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use HEX)",
            ))),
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

    #[php(name = "__debugInfo")]
    pub fn debug_info(&self) -> Vec<(String, String)> {
        vec![("xhsm".into(), REDACTED.into())]
    }

    #[php(optional = options)]
    pub fn encrypt(
        &self,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        sm2_bridge::encrypt_with_pk(&self.inner, data, options)
    }

    #[php(optional = options)]
    pub fn verify(
        &self,
        data: PhpBytes,
        signature: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<bool, PhpException> {
        sm2_bridge::verify_with_pk(&self.inner, data, signature, options)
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

    #[php(name = "import")]
    pub fn import(encoding: String, material: String) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => Ok(Self {
                inner: sm4_key_hex(&material)?,
            }),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use HEX)",
            ))),
        })
    }

    #[php(name = "__toString")]
    pub fn to_string_redacted(&self) -> String {
        REDACTED.to_string()
    }

    #[php(name = "__debugInfo")]
    pub fn debug_info(&self) -> Vec<(String, String)> {
        vec![("xhsm".into(), REDACTED.into())]
    }

    #[php(optional = options)]
    pub fn encrypt(
        &self,
        iv: String,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        let parsed = Sm4::parse_opts(options)?;
        Sm4::encrypt_with_key_opts(&self.inner, iv, data, parsed)
    }

    #[php(optional = options)]
    pub fn decrypt(
        &self,
        iv: String,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        let parsed = Sm4::parse_opts(options)?;
        Sm4::decrypt_with_key_opts(&self.inner, iv, data, parsed)
    }
}
