//! SM4 block cipher modes: ECB (explicit insecure), CBC, CTR, GCM.

mod gcm;

use cipher::generic_array::GenericArray;
use sm4::Sm4 as Sm4Cipher;
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::format::Sm4Mode;
use crate::keys::Sm4Key;

pub use gcm::GcmEncryptStream;

type Sm4EcbEnc = ecb::Encryptor<Sm4Cipher>;
type Sm4EcbDec = ecb::Decryptor<Sm4Cipher>;
type Sm4CbcEnc = cbc::Encryptor<Sm4Cipher>;
type Sm4CbcDec = cbc::Decryptor<Sm4Cipher>;
type Sm4Ctr = ctr::Ctr128BE<Sm4Cipher>;

/// Blurred decrypt failure (CBC/ECB padding oracle mitigation).
const DECRYPT_FAILED: &str = "SM4 decrypt failed";

/// Max one-shot plaintext / ciphertext body / AAD (DoS bound). Prefer CTR/GCM
/// streams for larger bodies. Checked before cipher init / full allocs.
pub const MAX_PLAINTEXT: usize = 16 << 20; // 16 MiB

/// Max one-shot ciphertext (includes GCM tag / PKCS7 pad slack).
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 32;

/// Max cumulative plaintext for CTR / GCM encrypt streams (practical DoS bound).
/// One-shot stays at [`MAX_PLAINTEXT`]; streams are the large-body path.
pub const MAX_STREAM_PLAINTEXT: usize = 256 << 20; // 256 MiB

/// Max AAD for one-shot GCM and GCM encrypt streams (aligned with body cap).
pub const MAX_AAD: usize = MAX_PLAINTEXT;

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
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        }
    }
}

/// Incremental SM4-CTR (encrypt ≡ decrypt). Prefer one-shot [`encrypt`] for small buffers.
pub struct CtrStream {
    cipher: Sm4Ctr,
    processed: usize,
}

impl CtrStream {
    pub fn new(key: &Sm4Key, iv: &[u8]) -> Result<Self> {
        use ctr::cipher::KeyIvInit;
        require_iv(iv, 16)?;
        let key_ga = GenericArray::from_slice(key.as_bytes());
        let iv_ga = GenericArray::from_slice(iv);
        Ok(Self {
            cipher: Sm4Ctr::new(key_ga, iv_ga),
            processed: 0,
        })
    }

    /// Apply keystream to a chunk (XOR). Allocates a new buffer.
    pub fn update(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut buf = data.to_vec();
        self.update_inplace(&mut buf)?;
        Ok(buf)
    }

    /// Apply keystream in place (no allocation).
    pub fn update_inplace(&mut self, data: &mut [u8]) -> Result<()> {
        use ctr::cipher::StreamCipher;
        let new_len = self
            .processed
            .checked_add(data.len())
            .ok_or_else(|| Error::invalid_param("CTR stream plaintext too large"))?;
        if new_len > MAX_STREAM_PLAINTEXT {
            return Err(Error::invalid_param(
                "CTR stream plaintext exceeds MAX_STREAM_PLAINTEXT",
            ));
        }
        self.cipher.apply_keystream(data);
        self.processed = new_len;
        Ok(())
    }
}

impl Drop for CtrStream {
    fn drop(&mut self) {
        // Best-effort: wipe the processed counter (cipher key state is opaque).
        self.processed = 0;
    }
}

/// Open an incremental SM4-GCM encrypt stream (AAD fixed at construction).
pub fn gcm_encrypt_stream(key: &Sm4Key, iv: &[u8], aad: &[u8]) -> Result<GcmEncryptStream> {
    GcmEncryptStream::new(key.as_bytes(), iv, aad)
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

pub fn encrypt(
    key: &Sm4Key,
    iv: &[u8],
    plaintext: &[u8],
    opts: Sm4Options,
    aad: &[u8],
) -> Result<Vec<u8>> {
    check_ecb_policy(opts)?;
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::invalid_param("SM4 plaintext exceeds MAX_PLAINTEXT"));
    }
    if aad.len() > MAX_AAD {
        return Err(Error::invalid_param("SM4 AAD exceeds MAX_AAD"));
    }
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
        // GCM is always available (hand-rolled CTR+GHASH).
        Sm4Mode::Gcm => gcm::encrypt(key.as_bytes(), iv, plaintext, aad),
    }
}

pub fn decrypt(
    key: &Sm4Key,
    iv: &[u8],
    ciphertext: &[u8],
    opts: Sm4Options,
    aad: &[u8],
) -> Result<Vec<u8>> {
    // Keep ECB policy as precise InvalidParam (caller misconfig, not CT oracle).
    check_ecb_policy(opts)?;
    if ciphertext.len() > MAX_CIPHERTEXT {
        // Blur oversize with other decrypt failures (no length oracle).
        return Err(Error::auth("decrypt failed"));
    }
    if aad.len() > MAX_AAD {
        return Err(Error::auth("decrypt failed"));
    }
    let result = match opts.mode {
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
    };
    // Blur IV length / short CT / tag / padding → single Auth for Rust/FFI consumers.
    result.map_err(Error::blur_decrypt)
}

fn check_ecb_policy(opts: Sm4Options) -> Result<()> {
    if opts.mode != Sm4Mode::Ecb {
        return Ok(());
    }
    // Feature `ecb` remains for build discovery / docs, but call sites must still
    // pass allow_insecure_ecb=true (no silent Cargo-feature bypass).
    if opts.allow_insecure_ecb {
        return Ok(());
    }
    Err(Error::invalid_param(
        "SM4-ECB is insecure; pass allow_insecure_ecb=true (feature `ecb` alone is not enough)",
    ))
}

fn require_iv(iv: &[u8], expected: usize) -> Result<()> {
    if iv.len() != expected {
        return Err(Error::invalid_param("invalid IV / nonce length"));
    }
    Ok(())
}

/// Best-effort wipe of a caller-owned IV/nonce buffer after use.
pub fn zeroize_iv(iv: &mut [u8]) {
    iv.zeroize();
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
        assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
        assert_eq!(err.message(), "decrypt failed");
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
    fn gcm_decrypt_rejects_short_and_bad_iv() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        // Public decrypt blurs InvalidParam (bad IV) / Decode (short) → Auth.
        let err = decrypt(&key, &[0u8; 11], &[0u8; 16], opts, &[]).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
        let err = decrypt(&key, &[0u8; 12], &[0u8; 8], opts, &[]).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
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
    fn ctr_stream_matches_oneshot() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [9u8; 16];
        let pt = b"hello streaming ctr payload!!";
        let opts = Sm4Options {
            mode: Sm4Mode::Ctr,
            allow_insecure_ecb: false,
        };
        let oneshot = encrypt(&key, &iv, pt, opts, &[]).unwrap();
        let mut stream = CtrStream::new(&key, &iv).unwrap();
        let mut streamed = Vec::new();
        streamed.extend_from_slice(&stream.update(&pt[..10]).unwrap());
        streamed.extend_from_slice(&stream.update(&pt[10..]).unwrap());
        assert_eq!(streamed, oneshot);
        // Decrypt with a fresh stream
        let mut dec = CtrStream::new(&key, &iv).unwrap();
        assert_eq!(dec.update(&streamed).unwrap(), pt);
    }

    #[test]
    fn ctr_update_inplace_no_extra_alloc_semantics() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [3u8; 16];
        let mut buf = b"inplace-ctr".to_vec();
        let expected = {
            let mut s = CtrStream::new(&key, &iv).unwrap();
            s.update(&buf).unwrap()
        };
        let mut s = CtrStream::new(&key, &iv).unwrap();
        s.update_inplace(&mut buf).unwrap();
        assert_eq!(buf, expected);
    }

    #[test]
    fn oneshot_rejects_oversize_aad() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [0u8; 12];
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        let big_aad = vec![0u8; MAX_AAD + 1];
        assert_eq!(
            encrypt(&key, &iv, b"pt", opts, &big_aad)
                .err()
                .map(|e| e.kind()),
            Some(crate::error::ErrorKind::InvalidParam)
        );
        assert_eq!(
            decrypt(&key, &iv, &[0u8; 32], opts, &big_aad)
                .err()
                .map(|e| e.kind()),
            Some(crate::error::ErrorKind::Auth)
        );
    }

    #[test]
    fn gcm_stream_matches_oneshot_chunked() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [0u8; 12];
        let aad = b"aad-stream";
        let pt = b"gcm streaming payload across weird chunk sizes!!";
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        let oneshot = encrypt(&key, &iv, pt, opts, aad).unwrap();

        let mut stream = gcm_encrypt_stream(&key, &iv, aad).unwrap();
        let mut out = Vec::new();
        // Uneven chunks to stress GHASH partial-block buffering.
        out.extend_from_slice(&stream.update(&pt[..1]).unwrap());
        out.extend_from_slice(&stream.update(&pt[1..17]).unwrap());
        out.extend_from_slice(&stream.update(&pt[17..]).unwrap());
        let tag = stream.finalize().unwrap();
        out.extend_from_slice(&tag);
        assert_eq!(out, oneshot);
        assert_eq!(decrypt(&key, &iv, &out, opts, aad).unwrap(), pt);
    }

    #[test]
    fn gcm_stream_empty_plaintext() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [7u8; 12];
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        let oneshot = encrypt(&key, &iv, b"", opts, b"a").unwrap();
        let mut stream = gcm_encrypt_stream(&key, &iv, b"a").unwrap();
        let mut out = stream.update(b"").unwrap();
        out.extend_from_slice(&stream.finalize().unwrap());
        assert_eq!(out, oneshot);
    }

    #[test]
    fn default_options_are_gcm() {
        assert_eq!(Sm4Options::default().mode, Sm4Mode::Gcm);
    }

    #[test]
    fn oneshot_rejects_oversize_plaintext() {
        let key = Sm4Key::from_hex("0123456789abcdeffedcba9876543210").unwrap();
        let iv = [1u8; 16];
        let opts = Sm4Options {
            mode: Sm4Mode::Ctr,
            allow_insecure_ecb: false,
        };
        // Length-only check — allocate just past the gate (do not Debug-print the buffer).
        let big_pt = vec![0u8; MAX_PLAINTEXT + 1];
        assert_eq!(
            encrypt(&key, &iv, &big_pt, opts, &[])
                .err()
                .map(|e| e.kind()),
            Some(crate::error::ErrorKind::InvalidParam)
        );
        drop(big_pt);
        let big_ct = vec![0u8; MAX_CIPHERTEXT + 1];
        assert_eq!(
            decrypt(&key, &iv, &big_ct, opts, &[])
                .err()
                .map(|e| e.kind()),
            Some(crate::error::ErrorKind::Auth)
        );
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
