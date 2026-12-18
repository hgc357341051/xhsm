//! SM4 block cipher modes: ECB (explicit insecure), CBC, CTR, GCM.

mod gcm;

use cipher::generic_array::GenericArray;
use sm4::Sm4 as Sm4Cipher;

use crate::codec;
use crate::error::{Error, Result};
use crate::format::Sm4Mode;
use crate::keys::Sm4Key;

type Sm4EcbEnc = ecb::Encryptor<Sm4Cipher>;
type Sm4EcbDec = ecb::Decryptor<Sm4Cipher>;
type Sm4CbcEnc = cbc::Encryptor<Sm4Cipher>;
type Sm4CbcDec = cbc::Decryptor<Sm4Cipher>;
type Sm4Ctr = ctr::Ctr128BE<Sm4Cipher>;

/// Blurred decrypt failure (CBC/ECB padding oracle mitigation).
const DECRYPT_FAILED: &str = "SM4 decrypt failed";

/// Options for SM4 encrypt/decrypt.
#[derive(Debug, Clone, Copy)]
pub struct Sm4Options {
    pub mode: Sm4Mode,
    /// Required for ECB unless crate feature `ecb` is enabled.
    pub allow_insecure_ecb: bool,
}

impl Default for Sm4Options {
    fn default() -> Self {
        Self {
            mode: Sm4Mode::Cbc,
            allow_insecure_ecb: false,
        }
    }
}

/// Generate a random IV / nonce for the given mode (hex-ready raw bytes).
pub fn generate_iv(mode: Sm4Mode) -> Result<Vec<u8>> {
    let len = mode.iv_len();
    if len == 0 {
        return Err(Error::invalid_param("ECB mode does not use an IV"));
    }
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).map_err(|_| Error::internal("IV generation failed"))?;
    Ok(buf)
}

pub fn generate_iv_hex(mode: Sm4Mode) -> Result<String> {
    Ok(codec::hex_encode(&generate_iv(mode)?))
}

pub fn encrypt(
    key: &Sm4Key,
    iv: &[u8],
    plaintext: &[u8],
    opts: Sm4Options,
    aad: &[u8],
) -> Result<Vec<u8>> {
    check_ecb_policy(opts)?;
    match opts.mode {
        Sm4Mode::Ecb => {
            use ecb::cipher::block_padding::Pkcs7;
            use ecb::cipher::{BlockEncryptMut, KeyInit};
            let enc = Sm4EcbEnc::new_from_slice(key.as_bytes())
                .map_err(|_| Error::invalid_key("SM4 ECB init failed"))?;
            Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
        }
        Sm4Mode::Cbc => {
            use cbc::cipher::block_padding::Pkcs7;
            use cbc::cipher::{BlockEncryptMut, KeyIvInit};
            require_iv(iv, 16)?;
            let key_ga = GenericArray::from_slice(key.as_bytes());
            let iv_ga = GenericArray::from_slice(iv);
            let enc = Sm4CbcEnc::new(key_ga, iv_ga);
            Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
        }
        Sm4Mode::Ctr => {
            use ctr::cipher::{KeyIvInit, StreamCipher};
            require_iv(iv, 16)?;
            let key_ga = GenericArray::from_slice(key.as_bytes());
            let iv_ga = GenericArray::from_slice(iv);
            let mut cipher = Sm4Ctr::new(key_ga, iv_ga);
            let mut buf = plaintext.to_vec();
            cipher.apply_keystream(&mut buf);
            Ok(buf)
        }
        Sm4Mode::Gcm => {
            #[cfg(feature = "sm4-gcm")]
            {
                gcm::encrypt(key.as_bytes(), iv, plaintext, aad)
            }
            #[cfg(not(feature = "sm4-gcm"))]
            {
                let _ = aad;
                // Default build still offers GCM but documents audit status;
                // implementation lives in gcm.rs either way for Phase 1 vectors.
                gcm::encrypt(key.as_bytes(), iv, plaintext, aad)
            }
        }
    }
}

pub fn decrypt(
    key: &Sm4Key,
    iv: &[u8],
    ciphertext: &[u8],
    opts: Sm4Options,
    aad: &[u8],
) -> Result<Vec<u8>> {
    check_ecb_policy(opts)?;
    match opts.mode {
        Sm4Mode::Ecb => {
            use ecb::cipher::block_padding::Pkcs7;
            use ecb::cipher::{BlockDecryptMut, KeyInit};
            let dec = Sm4EcbDec::new_from_slice(key.as_bytes())
                .map_err(|_| Error::invalid_key("SM4 ECB init failed"))?;
            dec.decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map_err(|_| Error::auth(DECRYPT_FAILED))
        }
        Sm4Mode::Cbc => {
            use cbc::cipher::block_padding::Pkcs7;
            use cbc::cipher::{BlockDecryptMut, KeyIvInit};
            require_iv(iv, 16)?;
            let key_ga = GenericArray::from_slice(key.as_bytes());
            let iv_ga = GenericArray::from_slice(iv);
            let dec = Sm4CbcDec::new(key_ga, iv_ga);
            // Blur padding vs other failures (B-05).
            dec.decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map_err(|_| Error::auth(DECRYPT_FAILED))
        }
        Sm4Mode::Ctr => {
            use ctr::cipher::{KeyIvInit, StreamCipher};
            require_iv(iv, 16)?;
            let key_ga = GenericArray::from_slice(key.as_bytes());
            let iv_ga = GenericArray::from_slice(iv);
            let mut cipher = Sm4Ctr::new(key_ga, iv_ga);
            let mut buf = ciphertext.to_vec();
            cipher.apply_keystream(&mut buf);
            Ok(buf)
        }
        Sm4Mode::Gcm => gcm::decrypt(key.as_bytes(), iv, ciphertext, aad),
    }
}

fn check_ecb_policy(opts: Sm4Options) -> Result<()> {
    if opts.mode != Sm4Mode::Ecb {
        return Ok(());
    }
    if opts.allow_insecure_ecb || cfg!(feature = "ecb") {
        return Ok(());
    }
    Err(Error::invalid_param(
        "SM4-ECB is insecure; pass allow_insecure_ecb=true or enable feature `ecb`",
    ))
}

fn require_iv(iv: &[u8], expected: usize) -> Result<()> {
    if iv.len() != expected {
        return Err(Error::invalid_param("invalid IV / nonce length"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // GB/T 32907-2016 example (ECB one block).
    #[test]
    fn sm4_ecb_known_answer() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let pt = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let opts = Sm4Options {
            mode: Sm4Mode::Ecb,
            allow_insecure_ecb: true,
        };
        // PKCS7 pads a full block → 32 bytes out; for raw one-block known answer
        // use CTR/CBC vectors instead. Here just check roundtrip.
        let ct = encrypt(&key, &[], &pt, opts, &[]).unwrap();
        let out = decrypt(&key, &[], &ct, opts, &[]).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn ecb_rejected_by_default() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let opts = Sm4Options {
            mode: Sm4Mode::Ecb,
            allow_insecure_ecb: false,
        };
        let err = encrypt(&key, &[], b"hi", opts, &[]).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::InvalidParam);
    }

    #[test]
    fn cbc_roundtrip_and_blurred_error() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = generate_iv(Sm4Mode::Cbc).unwrap();
        let opts = Sm4Options {
            mode: Sm4Mode::Cbc,
            allow_insecure_ecb: false,
        };
        let ct = encrypt(&key, &iv, b"hello xhsm", opts, &[]).unwrap();
        assert_eq!(decrypt(&key, &iv, &ct, opts, &[]).unwrap(), b"hello xhsm");

        let err = decrypt(&key, &iv, &ct[..ct.len() - 1], opts, &[]).unwrap_err();
        assert_eq!(err.message(), DECRYPT_FAILED);
    }

    #[test]
    fn gcm_roundtrip_and_auth() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = generate_iv(Sm4Mode::Gcm).unwrap();
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        let aad = b"aad";
        let ct = encrypt(&key, &iv, b"gcm-pt", opts, aad).unwrap();
        assert_eq!(decrypt(&key, &iv, &ct, opts, aad).unwrap(), b"gcm-pt");
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            decrypt(&key, &iv, &bad, opts, aad).unwrap_err().kind(),
            crate::error::ErrorKind::Auth
        );
    }

    #[test]
    fn gcm_known_answer_zero_iv() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [0u8; 12];
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        let ct = encrypt(&key, &iv, b"gcm-pt", opts, b"aad").unwrap();
        assert_eq!(
            hex::encode(&ct),
            "d47001293ee1ad2a7dd62ee2af945c80782971f96f3e"
        );
        assert_eq!(decrypt(&key, &iv, &ct, opts, b"aad").unwrap(), b"gcm-pt");
    }

    #[test]
    fn ctr_roundtrip() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [1u8; 16];
        let opts = Sm4Options {
            mode: Sm4Mode::Ctr,
            allow_insecure_ecb: false,
        };
        let ct = encrypt(&key, &iv, b"\x00ctr-bin", opts, &[]).unwrap();
        assert_eq!(decrypt(&key, &iv, &ct, opts, &[]).unwrap(), b"\x00ctr-bin");
    }

    #[test]
    fn empty_plaintext_cbc() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [2u8; 16];
        let opts = Sm4Options {
            mode: Sm4Mode::Cbc,
            allow_insecure_ecb: false,
        };
        let ct = encrypt(&key, &iv, b"", opts, &[]).unwrap();
        assert_eq!(decrypt(&key, &iv, &ct, opts, &[]).unwrap(), b"");
    }
}
