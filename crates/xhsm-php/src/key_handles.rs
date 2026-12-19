//! Opaque in-process key handles — keys stay in Rust zeroizing newtypes.

use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::engine::{DefaultSm4Engine, Sm4Engine};
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};
use xhsm_core::sm4::{self, Sm4Options};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_decrypt_err, map_err};
use crate::ini;
use crate::key_material::KeyMaterial;
use crate::options::Sm4CryptoOptions;
use crate::sm2_bridge;
use crate::sm4::Sm4;
use crate::util::{decode_wire, encode_wire, sm2_pk_hex, sm2_sk_hex, sm4_key_hex};

const REDACTED: &str = "[xhsm: redacted]";
const SM4_ENGINE: DefaultSm4Engine = DefaultSm4Engine;
const ENC_HINT: &str = "unsupported key encoding (use Encoding::HEX, BINARY, or BASE64)";
const WIPED: &str = "key wiped; import or generate a new handle";

fn export_denied() -> PhpException {
    map_err(xhsm_core::Error::unsupported(
        "key serialization is denied; use export('BINARY'), export('BASE64'), or export('HEX') explicitly",
    ))
}

fn wiped_err() -> PhpException {
    map_err(xhsm_core::Error::invalid_param(WIPED))
}

fn hex_from_material(material: &KeyMaterial) -> Result<Zeroizing<String>, PhpException> {
    let s = std::str::from_utf8(material.as_slice()).map_err(|_| {
        map_err(xhsm_core::Error::invalid_format(
            "HEX key material must be UTF-8 hex text",
        ))
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn b64_text_from_material(material: &KeyMaterial) -> Result<Zeroizing<String>, PhpException> {
    let s = std::str::from_utf8(material.as_slice()).map_err(|_| {
        map_err(xhsm_core::Error::invalid_format(
            "BASE64 key material must be UTF-8 text",
        ))
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn decode_b64_key(material: &KeyMaterial) -> Result<Zeroizing<Vec<u8>>, PhpException> {
    let mut text = b64_text_from_material(material)?;
    let raw = xhsm_core::codec::base64_decode(text.as_str()).map_err(map_err)?;
    text.zeroize();
    Ok(Zeroizing::new(raw))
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
    wiped: bool,
}

impl Sm2PrivateKeyHandle {
    pub(crate) fn live(inner: Sm2PrivateKey) -> Self {
        Self {
            inner,
            wiped: false,
        }
    }

    fn ensure_live(&self) -> Result<(), PhpException> {
        if self.wiped {
            Err(wiped_err())
        } else {
            Ok(())
        }
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm2PublicKey")]
pub struct Sm2PublicKeyHandle {
    pub(crate) inner: Sm2PublicKey,
    wiped: bool,
}

impl Sm2PublicKeyHandle {
    pub(crate) fn live(inner: Sm2PublicKey) -> Self {
        Self {
            inner,
            wiped: false,
        }
    }

    fn ensure_live(&self) -> Result<(), PhpException> {
        if self.wiped {
            Err(wiped_err())
        } else {
            Ok(())
        }
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm4Key")]
pub struct Sm4KeyHandle {
    pub(crate) inner: Sm4Key,
    wiped: bool,
}

impl Sm4KeyHandle {
    pub(crate) fn live(inner: Sm4Key) -> Self {
        Self {
            inner,
            wiped: false,
        }
    }

    fn ensure_live(&self) -> Result<(), PhpException> {
        if self.wiped {
            Err(wiped_err())
        } else {
            Ok(())
        }
    }
}

#[php_impl]
impl Sm2PrivateKeyHandle {
    /// Import key material. Prefer `Encoding::BINARY` or `BASE64`; HEX needs `allow_hex_keys=1`.
    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = hex_from_material(&material)?;
                let inner = sm2_sk_hex(hex.as_str())?;
                hex.zeroize();
                Ok(Self::live(inner))
            }
            "BINARY" => Ok(Self::live(
                Sm2PrivateKey::from_bytes(material.as_slice()).map_err(map_err)?,
            )),
            "BASE64" | "B64" => {
                let mut raw = decode_b64_key(&material)?;
                let inner = Sm2PrivateKey::from_bytes(raw.as_slice()).map_err(map_err)?;
                raw.zeroize();
                Ok(Self::live(inner))
            }
            _ => Err(map_err(xhsm_core::Error::invalid_param(ENC_HINT))),
        })
    }

    /// Explicit export. Prefer `BINARY` or `BASE64`.
    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            self.ensure_live()?;
            match encoding.to_ascii_uppercase().as_str() {
                "HEX" => {
                    ini::require_hex_allowed()?;
                    let mut hex = Zeroizing::new(self.inner.to_hex());
                    let out = PhpBytes(hex.as_bytes().to_vec());
                    hex.zeroize();
                    Ok(out)
                }
                "BINARY" => Ok(PhpBytes(self.inner.as_bytes().to_vec())),
                "BASE64" | "B64" => Ok(PhpBytes(
                    xhsm_core::codec::base64_encode(self.inner.as_bytes()).into_bytes(),
                )),
                _ => Err(map_err(xhsm_core::Error::invalid_param(ENC_HINT))),
            }
        })
    }

    /// Zeroize key bytes early (FPM/www request end). Further crypto / export fails.
    pub fn wipe(&mut self) {
        self.inner.zeroize();
        self.wiped = true;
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
        self.ensure_live()?;
        sm2_bridge::sign_with_sk(&self.inner, data, options)
    }

    #[php(optional = options)]
    pub fn decrypt(
        &self,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        self.ensure_live()?;
        sm2_bridge::decrypt_with_sk(&self.inner, data, options)
    }

    /// Batch sign many messages (shared key load). Returns wire-encoded signatures.
    #[php(name = "signMany", optional = options)]
    pub fn sign_many(
        &self,
        messages: Vec<PhpBytes>,
        options: Option<&ZendHashTable>,
    ) -> Result<Vec<PhpBytes>, PhpException> {
        self.ensure_live()?;
        sm2_bridge::sign_many_with_sk(&self.inner, messages, options)
    }
}

#[php_impl]
impl Sm2PublicKeyHandle {
    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = hex_from_material(&material)?;
                let inner = sm2_pk_hex(hex.as_str())?;
                hex.zeroize();
                Ok(Self::live(inner))
            }
            "BINARY" => Ok(Self::live(
                Sm2PublicKey::from_uncompressed(material.as_slice()).map_err(map_err)?,
            )),
            "BASE64" | "B64" => {
                let mut raw = decode_b64_key(&material)?;
                let inner = Sm2PublicKey::from_uncompressed(raw.as_slice()).map_err(map_err)?;
                raw.zeroize();
                Ok(Self::live(inner))
            }
            _ => Err(map_err(xhsm_core::Error::invalid_param(ENC_HINT))),
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            self.ensure_live()?;
            match encoding.to_ascii_uppercase().as_str() {
                "HEX" => {
                    ini::require_hex_allowed()?;
                    let mut hex = Zeroizing::new(self.inner.to_hex());
                    let out = PhpBytes(hex.as_bytes().to_vec());
                    hex.zeroize();
                    Ok(out)
                }
                "BINARY" => Ok(PhpBytes(self.inner.as_uncompressed().to_vec())),
                "BASE64" | "B64" => Ok(PhpBytes(
                    xhsm_core::codec::base64_encode(self.inner.as_uncompressed()).into_bytes(),
                )),
                _ => Err(map_err(xhsm_core::Error::invalid_param(ENC_HINT))),
            }
        })
    }

    /// Zeroize key bytes early (FPM/www request end). Further crypto / export fails.
    pub fn wipe(&mut self) {
        self.inner.zeroize();
        self.wiped = true;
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
        self.ensure_live()?;
        sm2_bridge::encrypt_with_pk(&self.inner, data, options)
    }

    #[php(optional = options)]
    pub fn verify(
        &self,
        data: PhpBytes,
        signature: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<bool, PhpException> {
        self.ensure_live()?;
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
        self.ensure_live()?;
        sm2_bridge::verify_many_with_pk(&self.inner, messages, signatures, options)
    }
}

#[php_impl]
impl Sm4KeyHandle {
    /// Generate a cryptographically random 16-byte SM4 key.
    pub fn generate() -> Result<Self, PhpException> {
        guard(|| Ok(Self::live(Sm4Key::generate().map_err(map_err)?)))
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| match encoding.to_ascii_uppercase().as_str() {
            "HEX" => {
                ini::require_hex_allowed()?;
                let mut hex = hex_from_material(&material)?;
                let inner = sm4_key_hex(hex.as_str())?;
                hex.zeroize();
                Ok(Self::live(inner))
            }
            "BINARY" => Ok(Self::live(
                Sm4Key::from_bytes(material.as_slice()).map_err(map_err)?,
            )),
            "BASE64" | "B64" => {
                let mut raw = decode_b64_key(&material)?;
                let inner = Sm4Key::from_bytes(raw.as_slice()).map_err(map_err)?;
                raw.zeroize();
                Ok(Self::live(inner))
            }
            _ => Err(map_err(xhsm_core::Error::invalid_param(ENC_HINT))),
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            self.ensure_live()?;
            match encoding.to_ascii_uppercase().as_str() {
                "HEX" => {
                    ini::require_hex_allowed()?;
                    let mut hex =
                        Zeroizing::new(xhsm_core::codec::hex_encode(self.inner.as_bytes()));
                    let out = PhpBytes(hex.as_bytes().to_vec());
                    hex.zeroize();
                    Ok(out)
                }
                "BINARY" => Ok(PhpBytes(self.inner.as_bytes().to_vec())),
                "BASE64" | "B64" => Ok(PhpBytes(
                    xhsm_core::codec::base64_encode(self.inner.as_bytes()).into_bytes(),
                )),
                _ => Err(map_err(xhsm_core::Error::invalid_param(ENC_HINT))),
            }
        })
    }

    /// Zeroize key bytes early (FPM/www request end). Further crypto / export fails.
    pub fn wipe(&mut self) {
        self.inner.zeroize();
        self.wiped = true;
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
        iv: PhpBytes,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            self.ensure_live()?;
            let parsed = Sm4::parse_opts(options)?;
            Sm4::encrypt_with_key_opts(&self.inner, iv, data, parsed)
        })
    }

    #[php(optional = options)]
    pub fn decrypt(
        &self,
        iv: PhpBytes,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            self.ensure_live()?;
            let parsed = Sm4::parse_opts(options)?;
            Sm4::decrypt_with_key_opts(&self.inner, iv, data, parsed)
        })
    }

    /// Encrypt and pack `IV ‖ ciphertext` into one wire blob (default GCM × BINARY).
    ///
    /// IV length follows mode (GCM 12 / CBC·CTR 16 / ECB 0). Outer `wire` encodes the pack.
    #[php(optional = options)]
    pub fn seal(
        &self,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            self.ensure_live()?;
            let parsed = Sm4::parse_opts(options)?;
            let Sm4CryptoOptions {
                mode,
                aad,
                allow_insecure_ecb,
                wire,
            } = parsed;
            let opts = Sm4Options {
                mode,
                allow_insecure_ecb,
            };
            let iv_len = mode.iv_len();
            let mut iv = if iv_len == 0 {
                Vec::new()
            } else {
                SM4_ENGINE.generate_iv(mode).map_err(map_err)?
            };
            let ct = SM4_ENGINE
                .encrypt(&self.inner, &iv, data.as_slice(), opts, aad.as_slice())
                .map_err(map_err)?;
            let mut packed = Vec::with_capacity(iv.len() + ct.len());
            packed.extend_from_slice(&iv);
            packed.extend_from_slice(&ct);
            sm4::zeroize_iv(&mut iv);
            Ok(encode_wire(&packed, wire))
        })
    }

    /// Unpack `IV ‖ ciphertext` from `seal` and decrypt (Auth-blur on wire/shape fail).
    #[php(optional = options)]
    pub fn unseal(
        &self,
        blob: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            self.ensure_live()?;
            let parsed = Sm4::parse_opts(options)?;
            let Sm4CryptoOptions {
                mode,
                aad,
                allow_insecure_ecb,
                wire,
            } = parsed;
            let opts = Sm4Options {
                mode,
                allow_insecure_ecb,
            };
            let packed = decode_wire(blob.as_slice(), wire).map_err(map_decrypt_err)?;
            let iv_len = mode.iv_len();
            if packed.len() < iv_len {
                return Err(map_decrypt_err(xhsm_core::Error::auth("decrypt failed")));
            }
            let mut iv = packed[..iv_len].to_vec();
            let ct = &packed[iv_len..];
            let pt = SM4_ENGINE
                .decrypt(&self.inner, &iv, ct, opts, aad.as_slice())
                .map_err(map_decrypt_err)?;
            sm4::zeroize_iv(&mut iv);
            Ok(PhpBytes(pt))
        })
    }

    /// Incremental SM4-CTR from opaque key + **raw binary** IV.
    #[php(name = "ctrStream")]
    pub fn ctr_stream(&self, iv: PhpBytes) -> Result<crate::sm4::Sm4Ctr, PhpException> {
        self.ensure_live()?;
        crate::sm4::Sm4Ctr::from_core_key(&self.inner, iv.as_slice())
    }

    /// Incremental SM4-GCM encrypt. `$iv` is raw binary; `$aad` binary (default empty).
    #[php(name = "gcmEncryptStream", optional = aad)]
    pub fn gcm_encrypt_stream(
        &self,
        iv: PhpBytes,
        aad: Option<PhpBytes>,
    ) -> Result<crate::sm4::Sm4Gcm, PhpException> {
        self.ensure_live()?;
        let aad_bytes = aad.as_ref().map(|b| b.as_slice()).unwrap_or(&[]);
        crate::sm4::Sm4Gcm::from_core_key(&self.inner, iv.as_slice(), aad_bytes)
    }
}
