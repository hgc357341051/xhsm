//! Opaque in-process key handles — keys stay in Rust zeroizing newtypes.

use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};
use crate::ini;
use crate::key_material::KeyMaterial;
use crate::sm2_bridge;
use crate::sm4::Sm4;
use crate::util::{sm2_pk_hex, sm2_sk_hex, sm4_key_hex};

const REDACTED: &str = "[xhsm: redacted]";

fn export_denied() -> PhpException {
    map_err(xhsm_core::Error::unsupported(
        "key serialization is denied; use export('HEX') or export('BINARY') explicitly",
    ))
}

fn hex_from_material(material: &KeyMaterial) -> Result<Zeroizing<String>, PhpException> {
    let s = std::str::from_utf8(material.as_slice()).map_err(|_| {
        map_err(xhsm_core::Error::invalid_format(
            "HEX key material must be UTF-8 hex text",
        ))
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn emit_to_hex_deprecated() {
    // Soft deprecation while HEX remains allowed via ini.
    ext_php_rs::error::php_error(
        &ext_php_rs::flags::ErrorType::UserDeprecated,
        "Xhsm\\*Key::toHex() is deprecated; prefer export(Encoding::BINARY) or export(Encoding::HEX)",
    );
}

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
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            ini::require_hex_allowed()?;
            let mut hex = hex_from_material(&material)?;
            let out = Self {
                inner: sm2_sk_hex(hex.as_str())?,
            };
            hex.zeroize();
            Ok(out)
        })
    }

    /// Import key material. Prefer `Encoding::BINARY` (raw 32 bytes) over HEX.
    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = hex_from_material(&material)?;
                let inner = sm2_sk_hex(hex.as_str())?;
                hex.zeroize();
                Ok(Self { inner })
            }
            "BINARY" => Ok(Self {
                inner: Sm2PrivateKey::from_bytes(material.as_slice()).map_err(map_err)?,
            }),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
            ))),
        })
    }

    /// Explicit export. Prefer `Encoding::BINARY` to avoid hex reinjection.
    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = Zeroizing::new(self.inner.to_hex());
                let out = PhpBytes(hex.as_bytes().to_vec());
                hex.zeroize();
                Ok(out)
            }
            "BINARY" => Ok(PhpBytes(self.inner.as_bytes().to_vec())),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
            ))),
        })
    }

    /// @deprecated Prefer `export(Encoding::BINARY)` or `export(Encoding::HEX)`.
    #[php(name = "toHex")]
    pub fn to_hex(&self) -> Result<PhpBytes, PhpException> {
        // Deny before deprecation noise when HEX is gated off.
        ini::require_hex_allowed()?;
        emit_to_hex_deprecated();
        self.export("HEX".into())
    }

    #[php(name = "__toString")]
    pub fn to_string_redacted(&self) -> String {
        REDACTED.to_string()
    }

    #[php(name = "__debugInfo")]
    pub fn debug_info(&self) -> Vec<(String, String)> {
        vec![("xhsm".into(), REDACTED.into())]
    }

    #[php(name = "__serialize")]
    pub fn serialize_deny(&self) -> Result<Vec<(String, String)>, PhpException> {
        Err(export_denied())
    }

    #[php(name = "__unserialize")]
    pub fn unserialize_deny(&mut self, _data: &ZendHashTable) -> Result<(), PhpException> {
        Err(export_denied())
    }

    #[php(name = "__sleep")]
    pub fn sleep_deny(&self) -> Result<Vec<String>, PhpException> {
        Err(export_denied())
    }

    #[php(name = "__wakeup")]
    pub fn wakeup_deny(&mut self) -> Result<(), PhpException> {
        Err(export_denied())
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

    /// Batch sign many messages (shared key load). Returns wire-encoded signatures.
    #[php(name = "signMany", optional = options)]
    pub fn sign_many(
        &self,
        messages: Vec<PhpBytes>,
        options: Option<&ZendHashTable>,
    ) -> Result<Vec<PhpBytes>, PhpException> {
        sm2_bridge::sign_many_with_sk(&self.inner, messages, options)
    }
}

#[php_impl]
impl Sm2PublicKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            ini::require_hex_allowed()?;
            let mut hex = hex_from_material(&material)?;
            let out = Self {
                inner: sm2_pk_hex(hex.as_str())?,
            };
            hex.zeroize();
            Ok(out)
        })
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = hex_from_material(&material)?;
                let inner = sm2_pk_hex(hex.as_str())?;
                hex.zeroize();
                Ok(Self { inner })
            }
            "BINARY" => Ok(Self {
                inner: Sm2PublicKey::from_uncompressed(material.as_slice()).map_err(map_err)?,
            }),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
            ))),
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = Zeroizing::new(self.inner.to_hex());
                let out = PhpBytes(hex.as_bytes().to_vec());
                hex.zeroize();
                Ok(out)
            }
            "BINARY" => Ok(PhpBytes(self.inner.as_uncompressed().to_vec())),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
            ))),
        })
    }

    #[php(name = "toHex")]
    pub fn to_hex(&self) -> Result<PhpBytes, PhpException> {
        ini::require_hex_allowed()?;
        emit_to_hex_deprecated();
        self.export("HEX".into())
    }

    #[php(name = "__toString")]
    pub fn to_string_redacted(&self) -> String {
        REDACTED.to_string()
    }

    #[php(name = "__debugInfo")]
    pub fn debug_info(&self) -> Vec<(String, String)> {
        vec![("xhsm".into(), REDACTED.into())]
    }

    #[php(name = "__serialize")]
    pub fn serialize_deny(&self) -> Result<Vec<(String, String)>, PhpException> {
        Err(export_denied())
    }

    #[php(name = "__unserialize")]
    pub fn unserialize_deny(&mut self, _data: &ZendHashTable) -> Result<(), PhpException> {
        Err(export_denied())
    }

    #[php(name = "__sleep")]
    pub fn sleep_deny(&self) -> Result<Vec<String>, PhpException> {
        Err(export_denied())
    }

    #[php(name = "__wakeup")]
    pub fn wakeup_deny(&mut self) -> Result<(), PhpException> {
        Err(export_denied())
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

    /// Batch verify parallel message/signature lists (shared public-key load).
    #[php(name = "verifyMany", optional = options)]
    pub fn verify_many(
        &self,
        messages: Vec<PhpBytes>,
        signatures: Vec<PhpBytes>,
        options: Option<&ZendHashTable>,
    ) -> Result<Vec<bool>, PhpException> {
        sm2_bridge::verify_many_with_pk(&self.inner, messages, signatures, options)
    }
}

#[php_impl]
impl Sm4KeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            ini::require_hex_allowed()?;
            let mut hex = hex_from_material(&material)?;
            let out = Self {
                inner: sm4_key_hex(hex.as_str())?,
            };
            hex.zeroize();
            Ok(out)
        })
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = hex_from_material(&material)?;
                let inner = sm4_key_hex(hex.as_str())?;
                hex.zeroize();
                Ok(Self { inner })
            }
            "BINARY" => Ok(Self {
                inner: Sm4Key::from_bytes(material.as_slice()).map_err(map_err)?,
            }),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
            ))),
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = Zeroizing::new(xhsm_core::codec::hex_encode(self.inner.as_bytes()));
                let out = PhpBytes(hex.as_bytes().to_vec());
                hex.zeroize();
                Ok(out)
            }
            "BINARY" => Ok(PhpBytes(self.inner.as_bytes().to_vec())),
            _ => Err(map_err(xhsm_core::Error::invalid_param(
                "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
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

    #[php(name = "__serialize")]
    pub fn serialize_deny(&self) -> Result<Vec<(String, String)>, PhpException> {
        Err(export_denied())
    }

    #[php(name = "__unserialize")]
    pub fn unserialize_deny(&mut self, _data: &ZendHashTable) -> Result<(), PhpException> {
        Err(export_denied())
    }

    #[php(name = "__sleep")]
    pub fn sleep_deny(&self) -> Result<Vec<String>, PhpException> {
        Err(export_denied())
    }

    #[php(name = "__wakeup")]
    pub fn wakeup_deny(&mut self) -> Result<(), PhpException> {
        Err(export_denied())
    }

    #[php(optional = options)]
    pub fn encrypt(
        &self,
        iv: String,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        // parse_opts inside guard so Zend iteration panics → ERR_INTERNAL.
        guard(|| {
            let parsed = Sm4::parse_opts(options)?;
            // Nested guard in encrypt_with_key_opts is fine (catch_unwind).
            Sm4::encrypt_with_key_opts(&self.inner, iv, data, parsed)
        })
    }

    #[php(optional = options)]
    pub fn decrypt(
        &self,
        iv: String,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let parsed = Sm4::parse_opts(options)?;
            Sm4::decrypt_with_key_opts(&self.inner, iv, data, parsed)
        })
    }

    /// Incremental SM4-CTR from opaque key + hex IV (no key hex on the PHP heap).
    #[php(name = "ctrStream")]
    pub fn ctr_stream(&self, iv_hex: String) -> Result<crate::sm4::Sm4Ctr, PhpException> {
        crate::sm4::Sm4Ctr::from_core_key(&self.inner, &iv_hex)
    }

    /// Incremental SM4-GCM encrypt. `$aad` is binary (default empty). Tag via `finalize()`.
    #[php(name = "gcmEncryptStream", optional = aad)]
    pub fn gcm_encrypt_stream(
        &self,
        iv_hex: String,
        aad: Option<PhpBytes>,
    ) -> Result<crate::sm4::Sm4Gcm, PhpException> {
        let aad_bytes = aad.as_ref().map(|b| b.as_slice()).unwrap_or(&[]);
        crate::sm4::Sm4Gcm::from_core_key(&self.inner, &iv_hex, aad_bytes)
    }

    /// @deprecated Prefer `export(Encoding::BINARY)` or `export(Encoding::HEX)`.
    #[php(name = "toHex")]
    pub fn to_hex(&self) -> Result<PhpBytes, PhpException> {
        ini::require_hex_allowed()?;
        emit_to_hex_deprecated();
        self.export("HEX".into())
    }
}
