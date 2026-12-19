use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::codec;
use xhsm_core::format::{Format as CoreFormat, Sm2CipherMode, Sm2SigPolicy};
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey};
use xhsm_core::sm2;

use crate::exception::{guard, map_err};

#[php_class]
#[php(name = "Xhsm\\Sm2")]
#[derive(Default)]
pub struct Sm2;

#[php_impl]
impl Sm2 {
    // Explicit PHP names: ext-php-rs ScreamingSnake would turn C1C3C2 → C_1_C_3_C_2.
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

    /// Generate key pair. Keys returned as hex (`private_key`, `public_key` with `04`).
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

    /// Encrypt binary `$data`. Returns hex ciphertext.
    #[php(optional = mode)]
    pub fn encrypt(
        public_key: String,
        data: String,
        mode: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let pk = Sm2PublicKey::from_hex(&public_key).map_err(map_err)?;
            let mode = Sm2CipherMode::parse(mode.as_deref().unwrap_or(Self::CIPHER_C1C3C2))
                .map_err(map_err)?;
            let ct = sm2::encrypt(&pk, data.as_bytes(), mode).map_err(map_err)?;
            Ok(codec::hex_encode(&ct))
        })
    }

    /// Decrypt hex ciphertext. Returns **binary** plaintext.
    #[php(optional = mode)]
    pub fn decrypt(
        private_key: String,
        data: String,
        mode: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = Sm2PrivateKey::from_hex(&private_key).map_err(map_err)?;
            let mode = Sm2CipherMode::parse(mode.as_deref().unwrap_or(Self::CIPHER_C1C3C2))
                .map_err(map_err)?;
            let ct = codec::hex_decode(&data).map_err(map_err)?;
            let pt = sm2::decrypt_auto(&sk, &ct, mode).map_err(map_err)?;
            Ok(unsafe { String::from_utf8_unchecked(pt) })
        })
    }

    /// Sign binary `$data`. `$fmt` is a Format constant (default DER_HEX).
    /// Default `$sigPolicy` is low-s (normalizes **s**); use `SIG_POLICY_PERMISSIVE` for legacy wire.
    #[php(optional = [fmt, sig_policy])]
    pub fn sign(
        private_key: String,
        data: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = Sm2PrivateKey::from_hex(&private_key).map_err(map_err)?;
            let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
            let policy = parse_sign_policy(sig_policy.as_deref()).map_err(map_err)?;
            let sig =
                sm2::sign_with_policy(&sk, data.as_bytes(), format.sig_encoding(), policy)
                    .map_err(map_err)?;
            Ok(encode_wire(&sig, format))
        })
    }

    /// Verify. `$data` is binary; `$signature` matches `$fmt` encoding.
    /// Returns `false` for invalid signatures; throws only on unparseable input / bad keys.
    /// Default `$sigPolicy` is permissive; pass `SIG_POLICY_LOW_S` to reject high-s malleants.
    #[php(optional = [fmt, sig_policy])]
    pub fn verify(
        public_key: String,
        data: String,
        signature: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<bool, PhpException> {
        guard(|| {
            let pk = Sm2PublicKey::from_hex(&public_key).map_err(map_err)?;
            let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
            let sig = decode_wire(&signature, format).map_err(map_err)?;
            let policy = parse_verify_policy(sig_policy.as_deref()).map_err(map_err)?;
            sm2::verify_with_policy(&pk, data.as_bytes(), &sig, format.sig_encoding(), policy)
                .map_err(map_err)
        })
    }

    /// Sign with explicit user id (real Options — engine supports custom IDs).
    #[php(name = "signWithId")]
    #[php(optional = [fmt, sig_policy])]
    pub fn sign_with_id(
        private_key: String,
        data: String,
        user_id: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<String, PhpException> {
        guard(|| {
            let sk = Sm2PrivateKey::from_hex(&private_key).map_err(map_err)?;
            let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
            let policy = parse_sign_policy(sig_policy.as_deref()).map_err(map_err)?;
            let sig = sm2::sign_with_id_and_policy(
                &sk,
                data.as_bytes(),
                &user_id,
                format.sig_encoding(),
                policy,
            )
            .map_err(map_err)?;
            Ok(encode_wire(&sig, format))
        })
    }

    #[php(name = "verifyWithId")]
    #[php(optional = [fmt, sig_policy])]
    pub fn verify_with_id(
        public_key: String,
        data: String,
        signature: String,
        user_id: String,
        fmt: Option<String>,
        sig_policy: Option<String>,
    ) -> Result<bool, PhpException> {
        guard(|| {
            let pk = Sm2PublicKey::from_hex(&public_key).map_err(map_err)?;
            let format = CoreFormat::parse(fmt.as_deref().unwrap_or("DER_HEX")).map_err(map_err)?;
            let sig = decode_wire(&signature, format).map_err(map_err)?;
            let policy = parse_verify_policy(sig_policy.as_deref()).map_err(map_err)?;
            sm2::verify_with_id_and_policy(
                &pk,
                data.as_bytes(),
                &sig,
                &user_id,
                format.sig_encoding(),
                policy,
            )
            .map_err(map_err)
        })
    }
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

fn encode_wire(sig: &[u8], format: CoreFormat) -> String {
    match format.wire_encoding() {
        xhsm_core::format::WireEncoding::Hex => codec::hex_encode(sig),
        xhsm_core::format::WireEncoding::Base64 => codec::base64_encode(sig),
    }
}

fn decode_wire(sig: &str, format: CoreFormat) -> xhsm_core::Result<Vec<u8>> {
    match format.wire_encoding() {
        xhsm_core::format::WireEncoding::Hex => codec::hex_decode(sig),
        xhsm_core::format::WireEncoding::Base64 => codec::base64_decode(sig),
    }
}
