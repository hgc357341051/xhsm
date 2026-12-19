use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::engine::{DefaultSm4Engine, Sm4Engine};
use xhsm_core::format::{Sm4Mode, WireEncoding};
use xhsm_core::keys::Sm4Key;
use xhsm_core::sm4::{self, CtrStream, GcmEncryptStream, Sm4Options};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_decrypt_err, map_err};
use crate::ini;
use crate::options::{parse_sm4_options, require_assoc, Sm4CryptoOptions};
use crate::util::{decode_wire, encode_wire, sm4_key_hex};

const ENGINE: DefaultSm4Engine = DefaultSm4Engine;

#[php_class]
#[php(name = "Xhsm\\Sm4")]
#[derive(Default)]
pub struct Sm4;

#[php_impl]
impl Sm4 {
    pub const MODE_ECB: &str = "ECB";
    pub const MODE_CBC: &str = "CBC";
    pub const MODE_CTR: &str = "CTR";
    pub const MODE_GCM: &str = "GCM";

    /// Generate a random IV/nonce as hex for the given mode.
    #[php(name = "generateIv")]
    pub fn generate_iv(mode: String) -> Result<String, PhpException> {
        guard(|| {
            let mode = Sm4Mode::parse(&mode).map_err(map_err)?;
            let iv = ENGINE.generate_iv(mode).map_err(map_err)?;
            Ok(xhsm_core::codec::hex_encode(&iv))
        })
    }

    /// Alias of generateIv (v1 naming).
    pub fn nonce(mode: String) -> Result<String, PhpException> {
        Self::generate_iv(mode)
    }

    /// Create an incremental SM4-CTR cipher (encrypt ≡ decrypt).
    ///
    /// **Deprecated:** prefer `Sm4Key::ctrStream` (opaque key). Hex key path
    /// respects `xhsm.allow_hex_keys` and remains for bootstrap only.
    #[php(name = "ctrStream")]
    pub fn ctr_stream(key_hex: String, iv_hex: String) -> Result<Sm4Ctr, PhpException> {
        // Deprecation emitted inside Sm4Ctr::fromHex.
        Sm4Ctr::from_hex(key_hex, iv_hex)
    }
}

fn emit_hex_stream_deprecated(msg: &str) {
    ext_php_rs::error::php_error(&ext_php_rs::flags::ErrorType::UserDeprecated, msg);
}

impl Sm4 {
    pub(crate) fn encrypt_with_key_opts(
        key: &Sm4Key,
        iv: String,
        data: PhpBytes,
        parsed: Sm4CryptoOptions,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let wire = parsed.wire;
            // IV from Sm4::nonce / generateIv is always hex; only ciphertext uses `wire`.
            let mut iv_bytes = decode_iv_hex(&iv)?;
            let Sm4CryptoOptions {
                mode,
                aad,
                allow_insecure_ecb,
                wire: _,
            } = parsed;
            let opts = Sm4Options {
                mode,
                allow_insecure_ecb,
            };
            let ct = ENGINE
                .encrypt(key, &iv_bytes, data.as_slice(), opts, aad.as_slice())
                .map_err(map_err)?;
            sm4::zeroize_iv(&mut iv_bytes);
            Ok(encode_wire(&ct, wire))
        })
    }

    pub(crate) fn decrypt_with_key_opts(
        key: &Sm4Key,
        iv: String,
        data: PhpBytes,
        parsed: Sm4CryptoOptions,
    ) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let wire = parsed.wire;
            // Blur IV hex / length with wire+crypto so callers cannot oracle format.
            let mut iv_bytes = decode_iv_hex_core(&iv).map_err(map_decrypt_err)?;
            let ct = decode_wire(data.as_slice(), wire).map_err(map_decrypt_err)?;
            let Sm4CryptoOptions {
                mode,
                aad,
                allow_insecure_ecb,
                wire: _,
            } = parsed;
            let opts = Sm4Options {
                mode,
                allow_insecure_ecb,
            };
            let pt = ENGINE
                .decrypt(key, &iv_bytes, &ct, opts, aad.as_slice())
                .map_err(map_decrypt_err)?;
            sm4::zeroize_iv(&mut iv_bytes);
            Ok(PhpBytes(pt))
        })
    }

    pub(crate) fn parse_opts(
        options: Option<&ZendHashTable>,
    ) -> Result<Sm4CryptoOptions, PhpException> {
        match options {
            None => Ok(Sm4CryptoOptions {
                mode: Sm4Mode::Gcm,
                aad: Vec::new(),
                allow_insecure_ecb: false,
                wire: WireEncoding::Hex,
            }),
            Some(ht) => {
                require_assoc(ht).map_err(map_err)?;
                parse_sm4_options(ht).map_err(map_err)
            }
        }
    }
}

/// Incremental SM4-CTR (encrypt ≡ decrypt). Key material stays in Rust.
#[php_class]
#[php(name = "Xhsm\\Sm4Ctr")]
pub struct Sm4Ctr {
    inner: CtrStream,
}

#[php_impl]
impl Sm4Ctr {
    /// Build from hex key + hex IV (16 bytes).
    ///
    /// **Deprecated:** prefer `Sm4Key::ctrStream` with opaque key material.
    #[php(name = "fromHex")]
    pub fn from_hex(key_hex: String, iv_hex: String) -> Result<Self, PhpException> {
        emit_hex_stream_deprecated(
            "Xhsm\\Sm4Ctr::fromHex / Sm4::ctrStream(hex) is deprecated; prefer Sm4Key::ctrStream",
        );
        guard(|| {
            ini::require_hex_allowed()?;
            let key = sm4_key_hex(&key_hex)?;
            let mut iv = xhsm_core::codec::hex_decode(&iv_hex).map_err(map_err)?;
            let stream = ENGINE.ctr_stream(&key, &iv).map_err(map_err)?;
            sm4::zeroize_iv(&mut iv);
            Ok(Self { inner: stream })
        })
    }

    /// XOR keystream over a binary chunk; returns binary.
    pub fn update(&mut self, data: PhpBytes) -> Result<PhpBytes, PhpException> {
        guard(|| {
            Ok(PhpBytes(
                self.inner.update(data.as_slice()).map_err(map_err)?,
            ))
        })
    }
}

impl Sm4Ctr {
    pub(crate) fn from_core_key(key: &Sm4Key, iv_hex: &str) -> Result<Self, PhpException> {
        guard(|| {
            let mut iv = xhsm_core::codec::hex_decode(iv_hex).map_err(map_err)?;
            let stream = ENGINE.ctr_stream(key, &iv).map_err(map_err)?;
            sm4::zeroize_iv(&mut iv);
            Ok(Self { inner: stream })
        })
    }
}

/// Incremental SM4-GCM encrypt. AAD is fixed at construction; call `update` then `finalize`.
/// Wire blob = concat(CT chunks) ‖ 16-byte tag from `finalize`. Decrypt stays one-shot.
#[php_class]
#[php(name = "Xhsm\\Sm4Gcm")]
pub struct Sm4Gcm {
    inner: Option<GcmEncryptStream>,
}

#[php_impl]
impl Sm4Gcm {
    /// Encrypt a plaintext chunk; returns ciphertext bytes (same length, binary).
    pub fn update(&mut self, data: PhpBytes) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let stream = self
                .inner
                .as_mut()
                .ok_or_else(|| map_err(xhsm_core::Error::invalid_param("GCM stream finalized")))?;
            Ok(PhpBytes(stream.update(data.as_slice()).map_err(map_err)?))
        })
    }

    /// Finish and return the 16-byte authentication tag (binary).
    pub fn finalize(&mut self) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let stream = self
                .inner
                .take()
                .ok_or_else(|| map_err(xhsm_core::Error::invalid_param("GCM stream finalized")))?;
            let tag = stream.finalize().map_err(map_err)?;
            Ok(PhpBytes(tag.to_vec()))
        })
    }
}

impl Sm4Gcm {
    pub(crate) fn from_core_key(
        key: &Sm4Key,
        iv_hex: &str,
        aad: &[u8],
    ) -> Result<Self, PhpException> {
        guard(|| {
            let mut iv = xhsm_core::codec::hex_decode(iv_hex).map_err(map_err)?;
            if iv.len() != 12 {
                sm4::zeroize_iv(&mut iv);
                return Err(map_err(xhsm_core::Error::invalid_param(
                    "GCM nonce must be 12 bytes",
                )));
            }
            let stream = ENGINE.gcm_encrypt_stream(key, &iv, aad).map_err(map_err)?;
            sm4::zeroize_iv(&mut iv);
            Ok(Self {
                inner: Some(stream),
            })
        })
    }
}

fn decode_iv_hex(iv: &str) -> Result<Vec<u8>, PhpException> {
    decode_iv_hex_core(iv).map_err(map_err)
}

fn decode_iv_hex_core(iv: &str) -> Result<Vec<u8>, xhsm_core::Error> {
    if iv.is_empty() {
        Ok(Vec::new())
    } else {
        xhsm_core::codec::hex_decode(iv)
    }
}
