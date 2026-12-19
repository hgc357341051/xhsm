use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use ext_php_rs::types::ZendHashTable;
use xhsm_core::codec;
use xhsm_core::format::Sm4Mode;
use xhsm_core::keys::Sm4Key;
use xhsm_core::sm4::{self, Sm4Options};

use crate::exception::{guard, map_err};
use crate::options::{parse_sm4_options, require_assoc, Sm4CryptoOptions};
use crate::util::{bytes_to_php_binary, sm4_key_hex};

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

    #[php(optional = mode)]
    pub fn encrypt(
        key: String,
        iv: String,
        data: String,
        mode: Option<String>,
        aad: Option<String>,
        allow_insecure_ecb: Option<bool>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let key = sm4_key_hex(&key)?;
            Self::encrypt_with_key(&key, iv, data, mode, aad, allow_insecure_ecb)
        })
    }

    #[php(optional = mode)]
    pub fn decrypt(
        key: String,
        iv: String,
        data: String,
        mode: Option<String>,
        aad: Option<String>,
        allow_insecure_ecb: Option<bool>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let key = sm4_key_hex(&key)?;
            Self::decrypt_with_key(&key, iv, data, mode, aad, allow_insecure_ecb)
        })
    }

    #[php(name = "encryptWithOptions")]
    pub fn encrypt_with_options(
        key: String,
        iv: String,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            let key = sm4_key_hex(&key)?;
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm4_options(options).map_err(map_err)?;
            Self::encrypt_with_key_opts(&key, iv, data, parsed)
        })
    }

    #[php(name = "decryptWithOptions")]
    pub fn decrypt_with_options(
        key: String,
        iv: String,
        data: String,
        options: &ZendHashTable,
    ) -> Result<String, PhpException> {
        guard(|| {
            let key = sm4_key_hex(&key)?;
            require_assoc(options).map_err(map_err)?;
            let parsed = parse_sm4_options(options).map_err(map_err)?;
            Self::decrypt_with_key_opts(&key, iv, data, parsed)
        })
    }

    #[php(name = "generateIv")]
    pub fn generate_iv(mode: String) -> Result<String, PhpException> {
        guard(|| {
            let mode = Sm4Mode::parse(&mode).map_err(map_err)?;
            sm4::generate_iv_hex(mode).map_err(map_err)
        })
    }
}

impl Sm4 {
    pub(crate) fn encrypt_with_key(
        key: &Sm4Key,
        iv: String,
        data: String,
        mode: Option<String>,
        aad: Option<String>,
        allow_insecure_ecb: Option<bool>,
    ) -> Result<String, PhpException> {
        let mut iv_bytes = decode_iv(&iv)?;
        let mode = Sm4Mode::parse(mode.as_deref().unwrap_or(Self::MODE_CBC)).map_err(map_err)?;
        let opts = Sm4Options {
            mode,
            allow_insecure_ecb: allow_insecure_ecb.unwrap_or(false),
        };
        let aad_bytes = aad.unwrap_or_default();
        let ct = sm4::encrypt(key, &iv_bytes, data.as_bytes(), opts, aad_bytes.as_bytes())
            .map_err(map_err)?;
        sm4::zeroize_iv(&mut iv_bytes);
        Ok(codec::hex_encode(&ct))
    }

    pub(crate) fn decrypt_with_key(
        key: &Sm4Key,
        iv: String,
        data: String,
        mode: Option<String>,
        aad: Option<String>,
        allow_insecure_ecb: Option<bool>,
    ) -> Result<String, PhpException> {
        let mut iv_bytes = decode_iv(&iv)?;
        let ct = codec::hex_decode(&data).map_err(map_err)?;
        let mode = Sm4Mode::parse(mode.as_deref().unwrap_or(Self::MODE_CBC)).map_err(map_err)?;
        let opts = Sm4Options {
            mode,
            allow_insecure_ecb: allow_insecure_ecb.unwrap_or(false),
        };
        let aad_bytes = aad.unwrap_or_default();
        let pt = sm4::decrypt(key, &iv_bytes, &ct, opts, aad_bytes.as_bytes()).map_err(map_err)?;
        sm4::zeroize_iv(&mut iv_bytes);
        Ok(bytes_to_php_binary(pt))
    }

    pub(crate) fn encrypt_with_key_opts(
        key: &Sm4Key,
        iv: String,
        data: String,
        parsed: Sm4CryptoOptions,
    ) -> Result<String, PhpException> {
        let mut iv_bytes = decode_iv(&iv)?;
        let Sm4CryptoOptions {
            mode,
            aad,
            allow_insecure_ecb,
        } = parsed;
        let opts = Sm4Options {
            mode,
            allow_insecure_ecb,
        };
        let ct =
            sm4::encrypt(key, &iv_bytes, data.as_bytes(), opts, aad.as_bytes()).map_err(map_err)?;
        sm4::zeroize_iv(&mut iv_bytes);
        Ok(codec::hex_encode(&ct))
    }

    pub(crate) fn decrypt_with_key_opts(
        key: &Sm4Key,
        iv: String,
        data: String,
        parsed: Sm4CryptoOptions,
    ) -> Result<String, PhpException> {
        let mut iv_bytes = decode_iv(&iv)?;
        let ct = codec::hex_decode(&data).map_err(map_err)?;
        let Sm4CryptoOptions {
            mode,
            aad,
            allow_insecure_ecb,
        } = parsed;
        let opts = Sm4Options {
            mode,
            allow_insecure_ecb,
        };
        let pt = sm4::decrypt(key, &iv_bytes, &ct, opts, aad.as_bytes()).map_err(map_err)?;
        sm4::zeroize_iv(&mut iv_bytes);
        Ok(bytes_to_php_binary(pt))
    }
}

fn decode_iv(iv: &str) -> Result<Vec<u8>, PhpException> {
    if iv.is_empty() {
        Ok(Vec::new())
    } else {
        codec::hex_decode(iv).map_err(map_err)
    }
}
