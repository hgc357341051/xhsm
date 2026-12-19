//! SM9 PHP bindings — opaque handles, Binary-first, feature `sm9` only.

use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::engine::{DefaultSm9Engine, Sm9Engine};
use xhsm_core::error::Error;
use xhsm_core::format::WireEncoding;
use xhsm_core::sm9::{
    Sm9EncMasterPublicKey, Sm9MasterPrivateKey, Sm9SignMasterPublicKey, Sm9UserEncPrivateKey,
    Sm9UserSignPrivateKey,
};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_decrypt_err, map_err};
use crate::ini;
use crate::key_material::KeyMaterial;
use crate::options::{parse_sm9_wire_options, require_assoc};
use crate::util::{decode_wire, encode_wire};

const ENGINE: DefaultSm9Engine = DefaultSm9Engine;
const REDACTED: &str = "[xhsm: redacted]";

fn export_denied() -> PhpException {
    map_err(Error::unsupported(
        "key serialization is denied; use export('HEX') or export('BINARY') explicitly",
    ))
}

fn hex_from_material(material: &KeyMaterial) -> Result<Zeroizing<String>, PhpException> {
    let s = std::str::from_utf8(material.as_slice()).map_err(|_| {
        map_err(Error::invalid_format(
            "HEX key material must be UTF-8 hex text",
        ))
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn emit_to_hex_deprecated() {
    ext_php_rs::error::php_error(
        &ext_php_rs::flags::ErrorType::UserDeprecated,
        "Xhsm\\*Key::toHex() is deprecated; prefer export(Encoding::BINARY) or export(Encoding::HEX)",
    );
}

fn wire_from_options(options: Option<&ZendHashTable>) -> Result<WireEncoding, PhpException> {
    let Some(ht) = options else {
        return Ok(WireEncoding::Hex);
    };
    require_assoc(ht).map_err(map_err)?;
    parse_sm9_wire_options(ht).map_err(map_err)
}

fn import_hex<T, F>(material: KeyMaterial, from_hex: F) -> Result<T, PhpException>
where
    F: FnOnce(&str) -> xhsm_core::Result<T>,
{
    ini::require_hex_allowed()?;
    let mut hex = hex_from_material(&material)?;
    let out = from_hex(hex.as_str()).map_err(map_err)?;
    hex.zeroize();
    Ok(out)
}

fn import_key<T, FHex, FBin>(
    encoding: String,
    material: KeyMaterial,
    from_hex: FHex,
    from_bytes: FBin,
) -> Result<T, PhpException>
where
    FHex: FnOnce(&str) -> xhsm_core::Result<T>,
    FBin: FnOnce(&[u8]) -> xhsm_core::Result<T>,
{
    match encoding.to_ascii_uppercase().as_str() {
        "HEX" => import_hex(material, from_hex),
        "BINARY" => from_bytes(material.as_slice()).map_err(map_err),
        _ => Err(map_err(Error::invalid_param(
            "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
        ))),
    }
}

fn export_key(encoding: String, hex: String, binary: &[u8]) -> Result<PhpBytes, PhpException> {
    match encoding.to_ascii_uppercase().as_str() {
        "HEX" => {
            ini::require_hex_allowed()?;
            let mut hex = Zeroizing::new(hex);
            let out = PhpBytes(hex.as_bytes().to_vec());
            hex.zeroize();
            Ok(out)
        }
        "BINARY" => Ok(PhpBytes(binary.to_vec())),
        _ => Err(map_err(Error::invalid_param(
            "unsupported key encoding (use Encoding::HEX or Encoding::BINARY)",
        ))),
    }
}

#[php_class]
#[php(name = "Xhsm\\Sm9")]
#[derive(Default)]
pub struct Sm9;

#[php_impl]
impl Sm9 {
    /// Generate opaque signature-role master key pair (KGC).
    #[php(name = "generateSignMasterKeyPair")]
    pub fn generate_sign_master_key_pair() -> Result<Sm9SignMasterKeyPair, PhpException> {
        guard(|| {
            let kp = ENGINE.generate_sign_master_keypair();
            Ok(Sm9SignMasterKeyPair {
                sk: Sm9MasterPrivateKeyHandle {
                    inner: kp.private_key,
                },
                pk: Sm9SignMasterPublicKeyHandle {
                    inner: kp.public_key,
                },
            })
        })
    }

    /// Generate opaque encryption-role master key pair (KGC).
    #[php(name = "generateEncMasterKeyPair")]
    pub fn generate_enc_master_key_pair() -> Result<Sm9EncMasterKeyPair, PhpException> {
        guard(|| {
            let kp = ENGINE.generate_enc_master_keypair();
            Ok(Sm9EncMasterKeyPair {
                sk: Sm9MasterPrivateKeyHandle {
                    inner: kp.private_key,
                },
                pk: Sm9EncMasterPublicKeyHandle {
                    inner: kp.public_key,
                },
            })
        })
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm9SignMasterKeyPair")]
pub struct Sm9SignMasterKeyPair {
    pub(crate) sk: Sm9MasterPrivateKeyHandle,
    pub(crate) pk: Sm9SignMasterPublicKeyHandle,
}

#[php_impl]
impl Sm9SignMasterKeyPair {
    #[php(name = "getPrivateKey")]
    pub fn get_private_key(&self) -> Sm9MasterPrivateKeyHandle {
        self.sk.clone()
    }

    #[php(name = "getPublicKey")]
    pub fn get_public_key(&self) -> Sm9SignMasterPublicKeyHandle {
        self.pk.clone()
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
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm9EncMasterKeyPair")]
pub struct Sm9EncMasterKeyPair {
    pub(crate) sk: Sm9MasterPrivateKeyHandle,
    pub(crate) pk: Sm9EncMasterPublicKeyHandle,
}

#[php_impl]
impl Sm9EncMasterKeyPair {
    #[php(name = "getPrivateKey")]
    pub fn get_private_key(&self) -> Sm9MasterPrivateKeyHandle {
        self.sk.clone()
    }

    #[php(name = "getPublicKey")]
    pub fn get_public_key(&self) -> Sm9EncMasterPublicKeyHandle {
        self.pk.clone()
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
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm9MasterPrivateKey")]
pub struct Sm9MasterPrivateKeyHandle {
    pub(crate) inner: Sm9MasterPrivateKey,
}

#[php_impl]
impl Sm9MasterPrivateKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_hex(material, Sm9MasterPrivateKey::from_hex)?,
            })
        })
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_key(
                    encoding,
                    material,
                    Sm9MasterPrivateKey::from_hex,
                    Sm9MasterPrivateKey::from_bytes,
                )?,
            })
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            export_key(
                encoding,
                self.inner.to_hex(),
                self.inner.as_bytes().as_slice(),
            )
        })
    }

    #[php(name = "toHex")]
    pub fn to_hex(&self) -> Result<PhpBytes, PhpException> {
        // Deny before deprecation so allow_hex_keys=0 does not emit E_USER_DEPRECATED.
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

    #[php(name = "extractSignUserKey")]
    pub fn extract_sign_user_key(
        &self,
        id: PhpBytes,
    ) -> Result<Sm9UserSignPrivateKeyHandle, PhpException> {
        guard(|| {
            let usk = ENGINE
                .extract_sign_user_key(&self.inner, id.as_slice())
                .map_err(map_err)?;
            Ok(Sm9UserSignPrivateKeyHandle { inner: usk })
        })
    }

    #[php(name = "extractEncUserKey")]
    pub fn extract_enc_user_key(
        &self,
        id: PhpBytes,
    ) -> Result<Sm9UserEncPrivateKeyHandle, PhpException> {
        guard(|| {
            let usk = ENGINE
                .extract_enc_user_key(&self.inner, id.as_slice())
                .map_err(map_err)?;
            Ok(Sm9UserEncPrivateKeyHandle { inner: usk })
        })
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm9SignMasterPublicKey")]
pub struct Sm9SignMasterPublicKeyHandle {
    pub(crate) inner: Sm9SignMasterPublicKey,
}

#[php_impl]
impl Sm9SignMasterPublicKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_hex(material, Sm9SignMasterPublicKey::from_hex)?,
            })
        })
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_key(
                    encoding,
                    material,
                    Sm9SignMasterPublicKey::from_hex,
                    Sm9SignMasterPublicKey::from_bytes,
                )?,
            })
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            export_key(
                encoding,
                self.inner.to_hex(),
                self.inner.as_bytes().as_slice(),
            )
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
    pub fn verify(
        &self,
        id: PhpBytes,
        data: PhpBytes,
        signature: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<bool, PhpException> {
        guard(|| {
            let wire = wire_from_options(options)?;
            let sig = decode_wire(signature.as_slice(), wire).map_err(map_err)?;
            ENGINE
                .verify(&self.inner, id.as_slice(), data.as_slice(), &sig)
                .map_err(map_err)
        })
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm9EncMasterPublicKey")]
pub struct Sm9EncMasterPublicKeyHandle {
    pub(crate) inner: Sm9EncMasterPublicKey,
}

#[php_impl]
impl Sm9EncMasterPublicKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_hex(material, Sm9EncMasterPublicKey::from_hex)?,
            })
        })
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_key(
                    encoding,
                    material,
                    Sm9EncMasterPublicKey::from_hex,
                    Sm9EncMasterPublicKey::from_bytes,
                )?,
            })
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            export_key(
                encoding,
                self.inner.to_hex(),
                self.inner.as_bytes().as_slice(),
            )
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
        id: PhpBytes,
        data: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let wire = wire_from_options(options)?;
            let ct = ENGINE
                .encrypt(&self.inner, id.as_slice(), data.as_slice())
                .map_err(map_err)?;
            Ok(encode_wire(&ct, wire))
        })
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm9UserSignPrivateKey")]
pub struct Sm9UserSignPrivateKeyHandle {
    pub(crate) inner: Sm9UserSignPrivateKey,
}

#[php_impl]
impl Sm9UserSignPrivateKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_hex(material, Sm9UserSignPrivateKey::from_hex)?,
            })
        })
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_key(
                    encoding,
                    material,
                    Sm9UserSignPrivateKey::from_hex,
                    Sm9UserSignPrivateKey::from_bytes,
                )?,
            })
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            export_key(
                encoding,
                self.inner.to_hex(),
                self.inner.as_bytes().as_slice(),
            )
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
    pub fn sign(
        &self,
        data: PhpBytes,
        master_public_key: &Sm9SignMasterPublicKeyHandle,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let wire = wire_from_options(options)?;
            let sig = ENGINE
                .sign(&self.inner, &master_public_key.inner, data.as_slice())
                .map_err(map_err)?;
            Ok(encode_wire(&sig, wire))
        })
    }
}

#[derive(Clone)]
#[php_class]
#[php(name = "Xhsm\\Sm9UserEncPrivateKey")]
pub struct Sm9UserEncPrivateKeyHandle {
    pub(crate) inner: Sm9UserEncPrivateKey,
}

#[php_impl]
impl Sm9UserEncPrivateKeyHandle {
    #[php(name = "fromHex")]
    pub fn from_hex(material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_hex(material, Sm9UserEncPrivateKey::from_hex)?,
            })
        })
    }

    #[php(name = "import")]
    pub fn import(encoding: String, material: KeyMaterial) -> Result<Self, PhpException> {
        guard(|| {
            Ok(Self {
                inner: import_key(
                    encoding,
                    material,
                    Sm9UserEncPrivateKey::from_hex,
                    Sm9UserEncPrivateKey::from_bytes,
                )?,
            })
        })
    }

    pub fn export(&self, encoding: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            export_key(
                encoding,
                self.inner.to_hex(),
                self.inner.as_bytes().as_slice(),
            )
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
    pub fn decrypt(
        &self,
        id: PhpBytes,
        ciphertext: PhpBytes,
        options: Option<&ZendHashTable>,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let wire = wire_from_options(options)?;
            let ct = decode_wire(ciphertext.as_slice(), wire).map_err(map_decrypt_err)?;
            let pt = ENGINE
                .decrypt(&self.inner, id.as_slice(), &ct)
                .map_err(map_decrypt_err)?;
            Ok(PhpBytes(pt))
        })
    }
}
