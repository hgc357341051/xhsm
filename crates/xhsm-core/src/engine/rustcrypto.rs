//! RustCrypto (`sm2` crate) SM2 backend — feature `engine-rustcrypto` (default-off).
//!
//! Wire contracts match xhsm via shared [`crate::sm2::wire`]:
//! - Signatures: DER / RAW via [`crate::asn1`]; LowS by re-roll (SM2 `n−s` is not valid).
//! - PKE: canonical **64-byte** C1 (`X‖Y`, no `04`); RustCrypto SEC1 C1 is converted
//!   at the boundary. ASN.1 / GmSSL dual-try / size caps share the libsm helpers.

use sm2_rc::dsa::{
    signature::{RandomizedSigner, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use sm2_rc::elliptic_curve::{
    common::getrandom::{rand_core::UnwrapErr, SysRng},
    Generate,
};
use sm2_rc::pke::{DecryptingKey, EncryptingKey, Mode as RcMode};
use sm2_rc::{PublicKey as RcPublicKey, SecretKey as RcSecretKey};

use crate::asn1;
use crate::error::{Error, Result};
use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};
use crate::sm2::wire::{
    asn1_to_c1c3c2, c1c3c2_to_asn1, may_retry_gmssl_c1_prefix, reject_oversize_ciphertext,
    with_uncompressed_c1_prefix, C1_LEN, C3_LEN, MAX_CIPHERTEXT, MAX_PLAINTEXT, MIN_CIPHER_LEN,
};
use crate::sm2::KeyPair;

use super::opts::{Sm2EncryptOpts, Sm2SignOpts};
use super::Sm2Engine;

/// floor(n/2) for SM2 order n (GB/T 32918.1), big-endian.
const SM2_N_HALF: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xB9, 0x01, 0xEF, 0xB5, 0x90, 0xE3, 0x02, 0x95, 0xA9, 0xDD, 0xFA, 0x04, 0x9C, 0xEA, 0xA0, 0x91,
];

/// Alternate SM2 engine backed by RustCrypto `sm2` 0.14.
#[derive(Debug, Default, Clone, Copy)]
pub struct RustCryptoSm2Engine;

impl Sm2Engine for RustCryptoSm2Engine {
    fn generate_keypair(&self) -> Result<KeyPair> {
        let sk = RcSecretKey::generate();
        let sk_bytes = sk.to_bytes();
        let pk_sec1 = sk.public_key().to_sec1_bytes();
        Ok(KeyPair {
            private_key: Sm2PrivateKey::from_bytes(sk_bytes.as_slice())?,
            public_key: Sm2PublicKey::from_uncompressed(pk_sec1.as_ref())?,
        })
    }

    fn sign_with_opts(
        &self,
        sk: &Sm2PrivateKey,
        data: &[u8],
        opts: Sm2SignOpts<'_>,
    ) -> Result<Vec<u8>> {
        require_user_id(opts.user_id)?;
        if data.len() > crate::sm2::MAX_SIGN_MESSAGE {
            return Err(Error::invalid_param("SM2 message exceeds MAX_SIGN_MESSAGE"));
        }
        let secret = load_secret(sk)?;
        let signing = SigningKey::new(opts.user_id, &secret)
            .map_err(|_| Error::invalid_key("invalid SM2 private key"))?;
        let sig = sign_with_policy(&signing, data, opts.policy)?;
        encode_sig(&sig, opts.encoding)
    }

    fn verify_with_opts(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        signature: &[u8],
        opts: Sm2SignOpts<'_>,
    ) -> Result<bool> {
        require_user_id(opts.user_id)?;
        let public = load_public(pk)?;
        let verifying = VerifyingKey::new(opts.user_id, public)
            .map_err(|_| Error::invalid_key("invalid SM2 public key"))?;
        if data.len() > crate::sm2::MAX_SIGN_MESSAGE {
            return Err(Error::invalid_param("SM2 message exceeds MAX_SIGN_MESSAGE"));
        }
        let sig = decode_sig(signature, opts.encoding)?;
        // Always verify before LowS gate (no fast high-s timing oracle).
        let crypto_ok = verifying.verify(data, &sig).is_ok();
        let low_s_ok = opts.policy != Sm2SigPolicy::LowS || !signature_is_high_s(&sig);
        Ok(crypto_ok && low_s_ok)
    }

    fn encrypt_with_opts(
        &self,
        pk: &Sm2PublicKey,
        data: &[u8],
        opts: Sm2EncryptOpts,
    ) -> Result<Vec<u8>> {
        if data.len() > MAX_PLAINTEXT {
            return Err(Error::invalid_param("SM2 plaintext exceeds MAX_PLAINTEXT"));
        }
        let public = load_public(pk)?;
        let mode = to_rc_mode(opts.mode)?;
        let ek = EncryptingKey::new_with_mode(public, mode);
        let mut rng = UnwrapErr(SysRng);
        let sec1_ct = ek
            .encrypt(&mut rng, data)
            .map_err(|_| Error::internal("SM2 encrypt failed"))?;
        let mut ct = sec1_to_xhsm(&sec1_ct, opts.mode)?;
        if opts.mode == Sm2CipherMode::Asn1 {
            ct = c1c3c2_to_asn1(&ct)?;
        }
        if opts.uncompressed_c1_prefix {
            with_uncompressed_c1_prefix(&ct, opts.mode)
        } else {
            Ok(ct)
        }
    }

    fn decrypt_with_opts(
        &self,
        sk: &Sm2PrivateKey,
        ct: &[u8],
        opts: Sm2EncryptOpts,
    ) -> Result<Vec<u8>> {
        if ct.len() > MAX_CIPHERTEXT {
            return Err(Error::auth("decrypt failed"));
        }
        let mode = opts.mode;
        let secret = load_secret(sk)?;
        let rc_mode = to_rc_mode(mode)?;
        let dk = DecryptingKey::new_with_mode(secret.to_nonzero_scalar(), rc_mode);

        // Match libsm public decrypt: blur Decode/Auth/format oracles on the way out.
        // ASN.1: fixed-C1 only (libsm 1.2.4) — never re-enter GmSSL dual-try on packed wire.
        let result = match mode {
            Sm2CipherMode::Asn1 => {
                reject_oversize_ciphertext(ct)?;
                asn1_to_c1c3c2(ct).and_then(|packed| try_decrypt_once(&dk, &packed))
            }
            Sm2CipherMode::C1C3C2 | Sm2CipherMode::C1C2C3 => decrypt_xhsm(&dk, ct, mode),
        };
        result.map_err(Error::blur_decrypt)
    }
}

fn require_user_id(user_id: &str) -> Result<()> {
    if user_id.is_empty() {
        Err(Error::invalid_param("SM2 user id must be non-empty"))
    } else {
        Ok(())
    }
}

fn load_secret(sk: &Sm2PrivateKey) -> Result<RcSecretKey> {
    RcSecretKey::from_slice(sk.as_bytes())
        .map_err(|_| Error::invalid_key("invalid SM2 private key"))
}

fn load_public(pk: &Sm2PublicKey) -> Result<RcPublicKey> {
    RcPublicKey::from_sec1_bytes(pk.as_uncompressed())
        .map_err(|_| Error::invalid_key("invalid SM2 public key"))
}

fn sign_with_policy(signing: &SigningKey, data: &[u8], policy: Sm2SigPolicy) -> Result<Signature> {
    const MAX_LOW_S_RETRIES: usize = 128;
    let mut rng = UnwrapErr(SysRng);
    for _ in 0..MAX_LOW_S_RETRIES {
        // Randomized: SM2 `n−s` is not a valid alternate, so LowS must re-roll.
        let sig: Signature = signing.sign_with_rng(&mut rng, data);
        if policy == Sm2SigPolicy::Permissive || !signature_is_high_s(&sig) {
            return Ok(sig);
        }
    }
    Err(Error::internal(
        "SM2 sign could not produce low-s signature",
    ))
}

fn signature_is_high_s(sig: &Signature) -> bool {
    sig.s_bytes().as_slice() > SM2_N_HALF.as_slice()
}

fn encode_sig(sig: &Signature, encoding: SigEncoding) -> Result<Vec<u8>> {
    let raw = sig.to_bytes();
    match encoding {
        SigEncoding::Raw => Ok(raw.to_vec()),
        SigEncoding::Der => asn1::raw_to_der(raw.as_slice()),
    }
}

fn decode_sig(signature: &[u8], encoding: SigEncoding) -> Result<Signature> {
    if signature.is_empty() {
        return Err(Error::decode("empty SM2 signature"));
    }
    let raw = match encoding {
        SigEncoding::Raw => {
            if signature.len() != 64 {
                return Err(Error::decode("RAW signature must be 64 bytes"));
            }
            signature.to_vec()
        }
        SigEncoding::Der => asn1::der_to_raw(signature)?,
    };
    Signature::from_slice(&raw).map_err(|_| Error::decode("invalid SM2 signature scalars"))
}

fn to_rc_mode(mode: Sm2CipherMode) -> Result<RcMode> {
    match mode {
        Sm2CipherMode::C1C3C2 => Ok(RcMode::C1C3C2),
        Sm2CipherMode::C1C2C3 => Ok(RcMode::C1C2C3),
        // ASN.1 is handled by packing to/from C1C3C2 around the RustCrypto cipher.
        Sm2CipherMode::Asn1 => Ok(RcMode::C1C3C2),
    }
}

/// RustCrypto SEC1 CT (`04‖X‖Y‖…`) → xhsm canonical (`X‖Y‖…`).
fn sec1_to_xhsm(sec1: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    let min = match mode {
        Sm2CipherMode::Asn1 => 1 + C1_LEN + C3_LEN,
        Sm2CipherMode::C1C3C2 | Sm2CipherMode::C1C2C3 => 1 + C1_LEN + C3_LEN,
    };
    if sec1.len() < min || sec1[0] != 0x04 {
        return Err(Error::internal("unexpected SM2 SEC1 ciphertext layout"));
    }
    Ok(sec1[1..].to_vec())
}

/// Interpret `ct` as xhsm wire (64-byte C1 without `04`) and build SEC1 for RustCrypto.
fn xhsm_to_sec1(xhsm: &[u8]) -> Result<Vec<u8>> {
    if xhsm.len() < MIN_CIPHER_LEN {
        return Err(Error::decode("SM2 ciphertext too short"));
    }
    let mut sec1 = Vec::with_capacity(1 + xhsm.len());
    sec1.push(0x04);
    sec1.extend_from_slice(xhsm);
    Ok(sec1)
}

fn decrypt_xhsm(dk: &DecryptingKey, ct: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    // Dual-try mirrors libsm: canonical 64B C1 first; if CT looks like GmSSL
    // (`04` + 64B XY) and the first attempt fails, strip and retry.
    match try_decrypt_once(dk, ct) {
        Ok(pt) => Ok(pt),
        Err(err) if may_retry_gmssl_c1_prefix(ct, mode, &err) => {
            try_decrypt_once(dk, &ct[1..]).or(Err(err))
        }
        Err(err) => Err(err),
    }
}

fn try_decrypt_once(dk: &DecryptingKey, ct: &[u8]) -> Result<Vec<u8>> {
    let sec1 = xhsm_to_sec1(ct)?;
    dk.decrypt(&sec1)
        .map_err(|_| Error::auth("SM2 decrypt failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::SigEncoding;
    use crate::sm2::wire::c1c3c2_parts_to_asn1;
    use crate::sm2::DEFAULT_SIGN_POLICY;

    #[test]
    fn rustcrypto_sign_verify_roundtrip() {
        let eng = RustCryptoSm2Engine;
        let kp = eng.generate_keypair().unwrap();
        let msg = b"xhsm-r14-rc";
        let sig = eng
            .sign_with_opts(
                &kp.private_key,
                msg,
                Sm2SignOpts {
                    encoding: SigEncoding::Raw,
                    policy: DEFAULT_SIGN_POLICY,
                    ..Sm2SignOpts::sign_defaults()
                },
            )
            .unwrap();
        assert_eq!(sig.len(), 64);
        assert!(eng
            .verify_with_opts(
                &kp.public_key,
                msg,
                &sig,
                Sm2SignOpts {
                    encoding: SigEncoding::Raw,
                    policy: DEFAULT_SIGN_POLICY,
                    ..Sm2SignOpts::verify_defaults()
                },
            )
            .unwrap());
    }

    #[test]
    fn rustcrypto_pke_roundtrip_c1c3c2() {
        let eng = RustCryptoSm2Engine;
        let kp = eng.generate_keypair().unwrap();
        let pt = b"payload";
        let ct = eng
            .encrypt_with_opts(&kp.public_key, pt, Sm2EncryptOpts::default())
            .unwrap();
        assert_ne!(ct.first(), Some(&0x04));
        assert!(ct.len() >= C1_LEN + C3_LEN);
        let out = eng
            .decrypt_with_opts(
                &kp.private_key,
                &ct,
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::C1C3C2,
                    uncompressed_c1_prefix: false,
                },
            )
            .unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn rustcrypto_decrypt_short_blurs_to_auth() {
        let eng = RustCryptoSm2Engine;
        let kp = eng.generate_keypair().unwrap();
        let err = eng
            .decrypt_with_opts(
                &kp.private_key,
                &[0u8; 10],
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::C1C3C2,
                    uncompressed_c1_prefix: false,
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::Auth);
        let asn1 = eng
            .decrypt_with_opts(
                &kp.private_key,
                &[0u8; 8],
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::Asn1,
                    uncompressed_c1_prefix: false,
                },
            )
            .unwrap_err();
        assert_eq!(asn1.kind(), crate::ErrorKind::Auth);
    }

    #[test]
    fn rustcrypto_asn1_decrypt_roundtrip_and_blur() {
        // Mirror libsm ASN.1 tests: roundtrip + garbage/tamper → Auth (no format oracle).
        let eng = RustCryptoSm2Engine;
        let kp = eng.generate_keypair().unwrap();
        let msg = b"asn1-rc";
        let ct = eng
            .encrypt_with_opts(
                &kp.public_key,
                msg,
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::Asn1,
                    ..Sm2EncryptOpts::default()
                },
            )
            .unwrap();
        assert_eq!(
            eng.decrypt_with_opts(
                &kp.private_key,
                &ct,
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::Asn1,
                    uncompressed_c1_prefix: false
                }
            )
            .unwrap(),
            msg
        );
        let garbage = eng
            .decrypt_with_opts(
                &kp.private_key,
                b"\x30\x00",
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::Asn1,
                    uncompressed_c1_prefix: false,
                },
            )
            .unwrap_err();
        assert_eq!(garbage.kind(), crate::ErrorKind::Auth);
        let mut bad = ct;
        *bad.last_mut().unwrap() ^= 1;
        let tamper = eng
            .decrypt_with_opts(
                &kp.private_key,
                &bad,
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::Asn1,
                    uncompressed_c1_prefix: false,
                },
            )
            .unwrap_err();
        assert_eq!(tamper.kind(), crate::ErrorKind::Auth);
    }

    #[test]
    fn rustcrypto_asn1_mode_disables_gmssl_retry_predicate() {
        // Control-flow lock: packed wire with X[0]==0x04 would dual-try under C1C3C2,
        // but Asn1 must never (matches libsm decrypt_fixed_c1 after pack).
        let mut fake = vec![0x04u8; C1_LEN + C3_LEN + 8];
        fake[0] = 0x04;
        let auth = Error::auth("SM2 decrypt failed");
        assert!(may_retry_gmssl_c1_prefix(
            &fake,
            Sm2CipherMode::C1C3C2,
            &auth
        ));
        assert!(!may_retry_gmssl_c1_prefix(
            &fake,
            Sm2CipherMode::Asn1,
            &auth
        ));
    }

    #[test]
    fn rustcrypto_asn1_oversize_c2_blurs_to_auth() {
        // Shared wire helper rejects C2 > MAX_PLAINTEXT before decrypt work.
        let eng = RustCryptoSm2Engine;
        let kp = eng.generate_keypair().unwrap();
        let huge_c2 = vec![0u8; MAX_PLAINTEXT + 1];
        let ct = c1c3c2_parts_to_asn1(&[0u8; C1_LEN], &[0u8; C3_LEN], &huge_c2).unwrap();
        let err = eng
            .decrypt_with_opts(
                &kp.private_key,
                &ct,
                Sm2EncryptOpts {
                    mode: Sm2CipherMode::Asn1,
                    uncompressed_c1_prefix: false,
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::Auth);
    }
}
