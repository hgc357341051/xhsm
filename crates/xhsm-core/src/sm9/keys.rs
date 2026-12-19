//! Zeroizing SM9 key newtypes (binary; hex helpers at the boundary).

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec;
use crate::error::{Error, Result};
use crate::sm9::map_libsmx;

/// SM9 master private scalar (32 bytes) — shared by sign and enc KGC roles.
pub struct Sm9MasterPrivateKey(Zeroizing<[u8; 32]>);

impl Zeroize for Sm9MasterPrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for Sm9MasterPrivateKey {}
impl Drop for Sm9MasterPrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl Clone for Sm9MasterPrivateKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl Sm9MasterPrivateKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::invalid_key(
                "SM9 master private key must be 32 bytes",
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        // Validate via libsmx range check.
        let _ = libsmx::sm9::Sm9MasterPrivKey::from_bytes(&arr).map_err(map_libsmx)?;
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut bytes = codec::hex_decode(hex_str)?;
        let out = Self::from_bytes(&bytes);
        bytes.zeroize();
        out
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(self.0.as_ref())
    }

    pub(crate) fn to_libsmx(&self) -> Result<libsmx::sm9::Sm9MasterPrivKey> {
        libsmx::sm9::Sm9MasterPrivKey::from_bytes(&self.0).map_err(map_libsmx)
    }

    pub(crate) fn from_libsmx(k: &libsmx::sm9::Sm9MasterPrivKey) -> Self {
        Self(Zeroizing::new(*k.as_bytes()))
    }
}

/// SM9 signature master public key (G2, 128 bytes).
pub struct Sm9SignMasterPublicKey(Zeroizing<[u8; 128]>);

impl Zeroize for Sm9SignMasterPublicKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for Sm9SignMasterPublicKey {}
impl Drop for Sm9SignMasterPublicKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl Clone for Sm9SignMasterPublicKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl Sm9SignMasterPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 128 {
            return Err(Error::invalid_key(
                "SM9 sign master public key must be 128 bytes",
            ));
        }
        let mut arr = [0u8; 128];
        arr.copy_from_slice(bytes);
        let _ = libsmx::sm9::Sm9SignPubKey::from_bytes(&arr).map_err(map_libsmx)?;
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut bytes = codec::hex_decode(hex_str)?;
        let out = Self::from_bytes(&bytes);
        bytes.zeroize();
        out
    }

    pub fn as_bytes(&self) -> &[u8; 128] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(self.0.as_ref())
    }

    pub(crate) fn to_libsmx(&self) -> Result<libsmx::sm9::Sm9SignPubKey> {
        libsmx::sm9::Sm9SignPubKey::from_bytes(&self.0).map_err(map_libsmx)
    }

    pub(crate) fn from_libsmx(k: &libsmx::sm9::Sm9SignPubKey) -> Self {
        Self(Zeroizing::new(*k.as_bytes()))
    }
}

/// SM9 encryption master public key (G2, 128 bytes).
pub struct Sm9EncMasterPublicKey(Zeroizing<[u8; 128]>);

impl Zeroize for Sm9EncMasterPublicKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for Sm9EncMasterPublicKey {}
impl Drop for Sm9EncMasterPublicKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl Clone for Sm9EncMasterPublicKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl Sm9EncMasterPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 128 {
            return Err(Error::invalid_key(
                "SM9 enc master public key must be 128 bytes",
            ));
        }
        let mut arr = [0u8; 128];
        arr.copy_from_slice(bytes);
        let _ = libsmx::sm9::Sm9EncPubKey::from_bytes(&arr).map_err(map_libsmx)?;
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut bytes = codec::hex_decode(hex_str)?;
        let out = Self::from_bytes(&bytes);
        bytes.zeroize();
        out
    }

    pub fn as_bytes(&self) -> &[u8; 128] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(self.0.as_ref())
    }

    pub(crate) fn to_libsmx(&self) -> Result<libsmx::sm9::Sm9EncPubKey> {
        libsmx::sm9::Sm9EncPubKey::from_bytes(&self.0).map_err(map_libsmx)
    }

    pub(crate) fn from_libsmx(k: &libsmx::sm9::Sm9EncPubKey) -> Self {
        Self(Zeroizing::new(*k.as_bytes()))
    }
}

/// SM9 user signing private key (G1 point, 65 bytes `04||x||y`).
pub struct Sm9UserSignPrivateKey(Zeroizing<[u8; 65]>);

impl Zeroize for Sm9UserSignPrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for Sm9UserSignPrivateKey {}
impl Drop for Sm9UserSignPrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl Clone for Sm9UserSignPrivateKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl Sm9UserSignPrivateKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 65 {
            return Err(Error::invalid_key(
                "SM9 user sign private key must be 65 bytes",
            ));
        }
        let mut arr = [0u8; 65];
        arr.copy_from_slice(bytes);
        let _ = libsmx::sm9::Sm9SignPrivKey::from_bytes(&arr).map_err(map_libsmx)?;
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut bytes = codec::hex_decode(hex_str)?;
        let out = Self::from_bytes(&bytes);
        bytes.zeroize();
        out
    }

    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(self.0.as_ref())
    }

    pub(crate) fn to_libsmx(&self) -> Result<libsmx::sm9::Sm9SignPrivKey> {
        libsmx::sm9::Sm9SignPrivKey::from_bytes(&self.0).map_err(map_libsmx)
    }

    pub(crate) fn from_libsmx(k: &libsmx::sm9::Sm9SignPrivKey) -> Self {
        Self(Zeroizing::new(*k.as_bytes()))
    }
}

/// SM9 user encryption private key (G1 point, 65 bytes `04||x||y`).
pub struct Sm9UserEncPrivateKey(Zeroizing<[u8; 65]>);

impl Zeroize for Sm9UserEncPrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for Sm9UserEncPrivateKey {}
impl Drop for Sm9UserEncPrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl Clone for Sm9UserEncPrivateKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl Sm9UserEncPrivateKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 65 {
            return Err(Error::invalid_key(
                "SM9 user enc private key must be 65 bytes",
            ));
        }
        let mut arr = [0u8; 65];
        arr.copy_from_slice(bytes);
        let _ = libsmx::sm9::Sm9SignPrivKey::from_bytes(&arr).map_err(map_libsmx)?;
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut bytes = codec::hex_decode(hex_str)?;
        let out = Self::from_bytes(&bytes);
        bytes.zeroize();
        out
    }

    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(self.0.as_ref())
    }

    pub(crate) fn to_libsmx(&self) -> Result<libsmx::sm9::Sm9SignPrivKey> {
        libsmx::sm9::Sm9SignPrivKey::from_bytes(&self.0).map_err(map_libsmx)
    }

    pub(crate) fn from_libsmx(k: &libsmx::sm9::Sm9SignPrivKey) -> Self {
        Self(Zeroizing::new(*k.as_bytes()))
    }
}
