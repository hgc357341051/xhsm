//! SM2 keygen / sign / verify / PKE.
//!
//! Encrypt/decrypt are implemented here (byte-wise XOR + C3 check) on top of
//! libsm's ECC, fixing smcrypto Critical bugs: short-ct panic, missing C3,
//! BigUint leading-zero plaintext loss, and unvalidated keys.

use libsm::sm2::ecc::EccCtx;
use libsm::sm2::signature::{SigCtx, Signature};
use libsm::sm3::hash::Sm3Hash;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use subtle::ConstantTimeEq;

use crate::asn1;
use crate::error::{Error, Result};
use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};

/// Default SM2 user id (GM/T interoperable default).
pub const DEFAULT_USER_ID: &str = "1234567812345678";

const C1_LEN: usize = 64;
const C3_LEN: usize = 32;
const MIN_CIPHER_LEN: usize = C1_LEN + C3_LEN;

#[derive(Clone)]
pub struct KeyPair {
    pub private_key: Sm2PrivateKey,
    pub public_key: Sm2PublicKey,
}

/// Generate an SM2 key pair. Public key is uncompressed `04||X||Y`.
pub fn generate_keypair() -> Result<KeyPair> {
    let ctx = SigCtx::new();
    let (pk, sk) = ctx
        .new_keypair()
        .map_err(|_| Error::internal("SM2 key generation failed"))?;
    let sk_bytes = ctx
        .serialize_seckey(&sk)
        .map_err(|_| Error::internal("SM2 private key serialize failed"))?;
    let pk_bytes = ctx
        .serialize_pubkey(&pk, false)
        .map_err(|_| Error::internal("SM2 public key serialize failed"))?;
    Ok(KeyPair {
        private_key: Sm2PrivateKey::from_bytes(&sk_bytes)?,
        public_key: Sm2PublicKey::from_uncompressed(&pk_bytes)?,
    })
}

fn load_sk(sk: &Sm2PrivateKey) -> Result<BigUint> {
    let ctx = SigCtx::new();
    let n = ctx
        .load_seckey(sk.as_bytes())
        .map_err(|_| Error::invalid_key("invalid SM2 private key"))?;
    if n.is_zero() {
        return Err(Error::invalid_key("invalid SM2 private key"));
    }
    // Ensure sk < n (load_seckey only checks > n).
    let curve = EccCtx::new();
    if n >= *curve.get_n() {
        return Err(Error::invalid_key("invalid SM2 private key"));
    }
    Ok(n)
}

fn load_pk(pk: &Sm2PublicKey) -> Result<libsm::sm2::ecc::Point> {
    let ctx = SigCtx::new();
    ctx.load_pubkey(pk.as_uncompressed())
        .map_err(|_| Error::invalid_key("invalid SM2 public key"))
}

/// Default policy for new signatures: emit low-s to reduce malleability.
pub const DEFAULT_SIGN_POLICY: Sm2SigPolicy = Sm2SigPolicy::LowS;
/// Default verify policy: permissive (0.2 interop; peers may send high-s).
pub const DEFAULT_VERIFY_POLICY: Sm2SigPolicy = Sm2SigPolicy::Permissive;

/// Sign `data` with default user id. Returns DER or RAW bytes.
pub fn sign(sk: &Sm2PrivateKey, data: &[u8], encoding: SigEncoding) -> Result<Vec<u8>> {
    sign_with_policy(sk, data, encoding, DEFAULT_SIGN_POLICY)
}

pub fn sign_with_policy(
    sk: &Sm2PrivateKey,
    data: &[u8],
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<Vec<u8>> {
    sign_with_id_and_policy(sk, data, DEFAULT_USER_ID, encoding, policy)
}

/// Sign with an explicit user id (must be non-empty UTF-8 / byte string).
pub fn sign_with_id(
    sk: &Sm2PrivateKey,
    data: &[u8],
    user_id: &str,
    encoding: SigEncoding,
) -> Result<Vec<u8>> {
    sign_with_id_and_policy(sk, data, user_id, encoding, DEFAULT_SIGN_POLICY)
}

pub fn sign_with_id_and_policy(
    sk: &Sm2PrivateKey,
    data: &[u8],
    user_id: &str,
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<Vec<u8>> {
    let ctx = SigCtx::new();
    let sk_n = load_sk(sk)?;
    let pk = ctx
        .pk_from_sk(&sk_n)
        .map_err(|_| Error::invalid_key("invalid SM2 private key"))?;
    let digest = ctx
        .hash(user_id, &pk, data)
        .map_err(|_| Error::invalid_param("SM2 user id / hash failed"))?;
    let sig = sign_raw_with_policy(&ctx, &digest, &sk_n, policy)?;
    encode_signature(&sig, encoding)
}

/// Verify signature. Returns `Ok(true/false)` for cryptographically decided
/// results; `Err` only for unparseable input / bad keys.
pub fn verify(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    encoding: SigEncoding,
) -> Result<bool> {
    verify_with_policy(pk, data, signature, encoding, DEFAULT_VERIFY_POLICY)
}

pub fn verify_with_policy(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<bool> {
    verify_with_id_and_policy(pk, data, signature, DEFAULT_USER_ID, encoding, policy)
}

pub fn verify_with_id(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    user_id: &str,
    encoding: SigEncoding,
) -> Result<bool> {
    verify_with_id_and_policy(
        pk,
        data,
        signature,
        user_id,
        encoding,
        DEFAULT_VERIFY_POLICY,
    )
}

pub fn verify_with_id_and_policy(
    pk: &Sm2PublicKey,
    data: &[u8],
    signature: &[u8],
    user_id: &str,
    encoding: SigEncoding,
    policy: Sm2SigPolicy,
) -> Result<bool> {
    let ctx = SigCtx::new();
    let point = load_pk(pk)?;
    let sig = decode_signature(signature, encoding)?;
    if policy == Sm2SigPolicy::LowS && signature_is_high_s(&sig) {
        return Ok(false);
    }
    let digest = ctx
        .hash(user_id, &point, data)
        .map_err(|_| Error::invalid_param("SM2 user id / hash failed"))?;
    // Cryptographic reject → Ok(false). Only unparseable input / bad keys are Err
    // (B-59: callers must distinguish format errors from invalid signatures).
    match ctx.verify_raw(&digest, &point, &sig) {
        Ok(true) => Ok(true),
        Ok(false) => Ok(false),
        Err(_) => Ok(false),
    }
}

fn signature_is_high_s(sig: &Signature) -> bool {
    let curve = EccCtx::new();
    let n = curve.get_n();
    sig.get_s() > &(n >> 1)
}

fn sign_raw_with_policy(
    ctx: &SigCtx,
    digest: &[u8],
    sk_n: &BigUint,
    policy: Sm2SigPolicy,
) -> Result<Signature> {
    const MAX_LOW_S_RETRIES: usize = 128;
    for attempt in 0..MAX_LOW_S_RETRIES {
        let sig = ctx
            .sign_raw(digest, sk_n)
            .map_err(|_| Error::internal("SM2 sign produced empty signature"))?;
        if policy == Sm2SigPolicy::Permissive || !signature_is_high_s(&sig) {
            return Ok(sig);
        }
        if attempt + 1 == MAX_LOW_S_RETRIES {
            return Err(Error::internal(
                "SM2 sign could not produce low-s signature",
            ));
        }
    }
    Err(Error::internal(
        "SM2 sign could not produce low-s signature",
    ))
}

fn encode_signature(sig: &Signature, encoding: SigEncoding) -> Result<Vec<u8>> {
    match encoding {
        SigEncoding::Der => {
            let der = sig.der_encode();
            if der.is_empty() {
                return Err(Error::internal("SM2 sign produced empty signature"));
            }
            Ok(der)
        }
        SigEncoding::Raw => {
            let der = sig.der_encode();
            if der.is_empty() {
                return Err(Error::internal("SM2 sign produced empty signature"));
            }
            asn1::der_to_raw(&der)
        }
    }
}

fn decode_signature(signature: &[u8], encoding: SigEncoding) -> Result<Signature> {
    if signature.is_empty() {
        return Err(Error::decode("empty SM2 signature"));
    }
    match encoding {
        SigEncoding::Der => {
            Signature::der_decode(signature).map_err(|_| Error::decode("invalid SM2 DER signature"))
        }
        SigEncoding::Raw => {
            let der = asn1::raw_to_der(signature)?;
            Signature::der_decode(&der).map_err(|_| Error::decode("invalid SM2 RAW signature"))
        }
    }
}

/// SM2-PKE encrypt. Ciphertext wire:
/// - `C1C3C2` (default): C1(64) || C3(32) || C2(n) — C1 has **no** `04` prefix
/// - `C1C2C3`: C1(64) || C2(n) || C3(32)
/// - `Asn1`: DER SEQUENCE { x, y, hash, cipher }
pub fn encrypt(pk: &Sm2PublicKey, plaintext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    let curve = EccCtx::new();
    let point = load_pk(pk)?;

    // Retry bound avoids pathological all-zero KDF loops.
    for _ in 0..64 {
        let k = curve.random_uint();
        let c1_point = curve
            .g_mul(&k)
            .map_err(|_| Error::internal("SM2 encrypt C1 failed"))?;
        let h = BigUint::one();
        let s_point = curve
            .mul(&h, &point)
            .map_err(|_| Error::invalid_key("invalid SM2 public key"))?;
        if s_point.is_zero() {
            return Err(Error::invalid_key("invalid SM2 public key"));
        }

        let shared = curve
            .mul(&k, &point)
            .map_err(|_| Error::internal("SM2 encrypt ECDH failed"))?;
        let (x2, y2) = curve
            .to_affine(&shared)
            .map_err(|_| Error::internal("SM2 encrypt affine failed"))?;
        let x2_bytes = x2.to_bytes();
        let y2_bytes = y2.to_bytes();

        let mut z = Vec::with_capacity(64);
        z.extend_from_slice(&x2_bytes);
        z.extend_from_slice(&y2_bytes);
        let t = kdf(&z, plaintext.len());
        if !t.is_empty() && t.iter().all(|&b| b == 0) {
            continue;
        }

        let mut c2 = plaintext.to_vec();
        for (b, kbyte) in c2.iter_mut().zip(t.iter()) {
            *b ^= *kbyte;
        }

        let mut c3_input = Vec::with_capacity(64 + plaintext.len());
        c3_input.extend_from_slice(&x2_bytes);
        c3_input.extend_from_slice(plaintext);
        c3_input.extend_from_slice(&y2_bytes);
        let c3 = Sm3Hash::new(&c3_input).get_hash();

        let c1_full = curve
            .point_to_bytes(&c1_point, false)
            .map_err(|_| Error::internal("SM2 encrypt C1 encode failed"))?;
        if c1_full.len() != 65 || c1_full[0] != 0x04 {
            return Err(Error::internal("unexpected C1 encoding"));
        }
        let c1 = &c1_full[1..]; // 64-byte X||Y

        return arrange_cipher(mode, c1, &c3, &c2);
    }
    Err(Error::internal("SM2 encrypt failed to find valid KDF"))
}

/// SM2-PKE decrypt with C3 integrity check and leading-zero-preserving XOR.
pub fn decrypt(sk: &Sm2PrivateKey, ciphertext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    let (c1, c3, c2) = split_cipher(ciphertext, mode)?;
    let curve = EccCtx::new();
    let sk_n = load_sk(sk)?;

    let mut c1_full = Vec::with_capacity(65);
    c1_full.push(0x04);
    c1_full.extend_from_slice(c1);
    let c1_point = curve
        .bytes_to_point(&c1_full)
        .map_err(|_| Error::decode("invalid SM2 ciphertext C1"))?;
    if !curve
        .check_point(&c1_point)
        .map_err(|_| Error::decode("invalid SM2 ciphertext C1"))?
    {
        return Err(Error::decode("invalid SM2 ciphertext C1"));
    }

    let shared = curve
        .mul(&sk_n, &c1_point)
        .map_err(|_| Error::auth("SM2 decrypt failed"))?;
    let (x2, y2) = curve
        .to_affine(&shared)
        .map_err(|_| Error::auth("SM2 decrypt failed"))?;
    let x2_bytes = x2.to_bytes();
    let y2_bytes = y2.to_bytes();

    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2_bytes);
    z.extend_from_slice(&y2_bytes);
    let t = kdf(&z, c2.len());
    if !t.is_empty() && t.iter().all(|&b| b == 0) {
        return Err(Error::auth("SM2 decrypt failed"));
    }

    // Byte-wise XOR preserves leading 0x00 in plaintext (B-23).
    let mut plain = c2.to_vec();
    for (b, kbyte) in plain.iter_mut().zip(t.iter()) {
        *b ^= *kbyte;
    }

    let mut c3_input = Vec::with_capacity(64 + plain.len());
    c3_input.extend_from_slice(&x2_bytes);
    c3_input.extend_from_slice(&plain);
    c3_input.extend_from_slice(&y2_bytes);
    let expected = Sm3Hash::new(&c3_input).get_hash();
    if !bool::from(expected.as_slice().ct_eq(c3)) {
        return Err(Error::auth("SM2 decrypt failed"));
    }
    Ok(plain)
}

fn arrange_cipher(mode: Sm2CipherMode, c1: &[u8], c3: &[u8], c2: &[u8]) -> Result<Vec<u8>> {
    match mode {
        Sm2CipherMode::C1C3C2 => {
            let mut out = Vec::with_capacity(c1.len() + c3.len() + c2.len());
            out.extend_from_slice(c1);
            out.extend_from_slice(c3);
            out.extend_from_slice(c2);
            Ok(out)
        }
        Sm2CipherMode::C1C2C3 => {
            let mut out = Vec::with_capacity(c1.len() + c2.len() + c3.len());
            out.extend_from_slice(c1);
            out.extend_from_slice(c2);
            out.extend_from_slice(c3);
            Ok(out)
        }
        Sm2CipherMode::Asn1 => {
            let x = BigUint::from_bytes_be(&c1[..32]);
            let y = BigUint::from_bytes_be(&c1[32..]);
            Ok(yasna::construct_der(|writer| {
                writer.write_sequence(|writer| {
                    writer.next().write_biguint(&x);
                    writer.next().write_biguint(&y);
                    writer.next().write_bytes(c3);
                    writer.next().write_bytes(c2);
                });
            }))
        }
    }
}

fn split_cipher(ciphertext: &[u8], mode: Sm2CipherMode) -> Result<(&[u8], &[u8], &[u8])> {
    match mode {
        Sm2CipherMode::C1C3C2 => {
            if ciphertext.len() < MIN_CIPHER_LEN {
                return Err(Error::decode("SM2 ciphertext too short"));
            }
            let c1 = &ciphertext[..C1_LEN];
            let c3 = &ciphertext[C1_LEN..C1_LEN + C3_LEN];
            let c2 = &ciphertext[C1_LEN + C3_LEN..];
            Ok((c1, c3, c2))
        }
        Sm2CipherMode::C1C2C3 => {
            if ciphertext.len() < MIN_CIPHER_LEN {
                return Err(Error::decode("SM2 ciphertext too short"));
            }
            let c1 = &ciphertext[..C1_LEN];
            let c3 = &ciphertext[ciphertext.len() - C3_LEN..];
            let c2 = &ciphertext[C1_LEN..ciphertext.len() - C3_LEN];
            Ok((c1, c3, c2))
        }
        Sm2CipherMode::Asn1 => Err(Error::internal("ASN.1 cipher uses decrypt_asn1")),
    }
}

fn decrypt_asn1(sk: &Sm2PrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let (x, y, c3, c2) = yasna::parse_der(ciphertext, |reader| {
        reader.read_sequence(|reader| {
            let x = reader.next().read_biguint()?;
            let y = reader.next().read_biguint()?;
            let c3 = reader.next().read_bytes()?;
            let c2 = reader.next().read_bytes()?;
            Ok((x, y, c3, c2))
        })
    })
    .map_err(|_| Error::decode("invalid SM2 ASN.1 ciphertext"))?;

    if c3.len() != C3_LEN {
        return Err(Error::decode("invalid SM2 ASN.1 C3 length"));
    }
    let mut c1 = vec![0u8; 64];
    let xb = x.to_bytes_be();
    let yb = y.to_bytes_be();
    if xb.len() > 32 || yb.len() > 32 {
        return Err(Error::decode("invalid SM2 ASN.1 coordinates"));
    }
    c1[32 - xb.len()..32].copy_from_slice(&xb);
    c1[64 - yb.len()..64].copy_from_slice(&yb);

    let mut packed = Vec::with_capacity(MIN_CIPHER_LEN + c2.len());
    packed.extend_from_slice(&c1);
    packed.extend_from_slice(&c3);
    packed.extend_from_slice(&c2);
    decrypt(sk, &packed, Sm2CipherMode::C1C3C2)
}

/// Public decrypt entry that routes ASN.1 safely (no upstream unwrap panic).
pub fn decrypt_auto(sk: &Sm2PrivateKey, ciphertext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    match mode {
        Sm2CipherMode::Asn1 => decrypt_asn1(sk, ciphertext),
        other => decrypt(sk, ciphertext, other),
    }
}

/// GM/T KDF based on SM3. `klen == 0` returns empty (no phantom 32 bytes).
fn kdf(z: &[u8], klen: usize) -> Vec<u8> {
    if klen == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(klen);
    let mut ct = 1u32;
    while out.len() < klen {
        let mut buf = Vec::with_capacity(z.len() + 4);
        buf.extend_from_slice(z);
        buf.extend_from_slice(&ct.to_be_bytes());
        let hash = Sm3Hash::new(&buf).get_hash();
        let need = klen - out.len();
        if need >= 32 {
            out.extend_from_slice(&hash);
        } else {
            out.extend_from_slice(&hash[..need]);
        }
        ct = ct.wrapping_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_sign_verify_der_raw() {
        let kp = generate_keypair().unwrap();
        let msg = b"xhsm-0.2";
        let der = sign(&kp.private_key, msg, SigEncoding::Der).unwrap();
        assert!(!der.is_empty());
        assert!(verify(&kp.public_key, msg, &der, SigEncoding::Der).unwrap());

        let raw = sign(&kp.private_key, msg, SigEncoding::Raw).unwrap();
        assert_eq!(raw.len(), 64);
        assert!(verify(&kp.public_key, msg, &raw, SigEncoding::Raw).unwrap());
        assert!(!verify(&kp.public_key, b"other", &raw, SigEncoding::Raw).unwrap());
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_modes() {
        let kp = generate_keypair().unwrap();
        let msg = b"\x00leading-zero-binary\xff";
        for mode in [
            Sm2CipherMode::C1C3C2,
            Sm2CipherMode::C1C2C3,
            Sm2CipherMode::Asn1,
        ] {
            let ct = encrypt(&kp.public_key, msg, mode).unwrap();
            let pt = decrypt_auto(&kp.private_key, &ct, mode).unwrap();
            assert_eq!(pt, msg, "mode {:?}", mode);
        }
    }

    #[test]
    fn empty_plaintext_allowed() {
        let kp = generate_keypair().unwrap();
        let ct = encrypt(&kp.public_key, b"", Sm2CipherMode::C1C3C2).unwrap();
        assert_eq!(ct.len(), MIN_CIPHER_LEN);
        let pt = decrypt_auto(&kp.private_key, &ct, Sm2CipherMode::C1C3C2).unwrap();
        assert!(pt.is_empty());
    }

    #[test]
    fn short_ciphertext_errors_not_panic() {
        let kp = generate_keypair().unwrap();
        let err = decrypt_auto(&kp.private_key, &[0u8; 10], Sm2CipherMode::C1C3C2).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Decode);
    }

    #[test]
    fn c3_tamper_fails_auth() {
        let kp = generate_keypair().unwrap();
        let mut ct = encrypt(&kp.public_key, b"secret", Sm2CipherMode::C1C3C2).unwrap();
        ct[70] ^= 0x01; // flip a C3 byte
        let err = decrypt_auto(&kp.private_key, &ct, Sm2CipherMode::C1C3C2).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
    }

    #[test]
    fn c2_tamper_fails_auth() {
        let kp = generate_keypair().unwrap();
        let mut ct = encrypt(&kp.public_key, b"secret", Sm2CipherMode::C1C3C2).unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        let err = decrypt_auto(&kp.private_key, &ct, Sm2CipherMode::C1C3C2).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
    }

    #[test]
    fn rejects_compressed_pubkey() {
        match Sm2PublicKey::from_hex(
            "02a0b1c2d3e4f5060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ) {
            Err(err) => assert_eq!(err.kind(), crate::error::ErrorKind::InvalidKey),
            Ok(_) => panic!("expected invalid compressed key"),
        }
    }

    #[test]
    fn rejects_short_private_key() {
        match Sm2PrivateKey::from_hex("ab") {
            Err(err) => assert_eq!(err.kind(), crate::error::ErrorKind::InvalidKey),
            Ok(_) => panic!("expected invalid short key"),
        }
    }

    #[test]
    fn custom_user_id_roundtrip() {
        let kp = generate_keypair().unwrap();
        let msg = b"uid-test";
        let sig = sign_with_id(&kp.private_key, msg, "Alice", SigEncoding::Der).unwrap();
        assert!(verify_with_id(&kp.public_key, msg, &sig, "Alice", SigEncoding::Der).unwrap());
        assert!(!verify_with_id(&kp.public_key, msg, &sig, "Bob", SigEncoding::Der).unwrap());
    }

    #[test]
    fn verify_bad_sig_is_false_not_err() {
        let kp = generate_keypair().unwrap();
        let mut sig = sign(&kp.private_key, b"msg", SigEncoding::Raw).unwrap();
        sig[0] ^= 0xff;
        // Still parseable RAW → Ok(false), not Err(Decode).
        assert!(!verify(&kp.public_key, b"msg", &sig, SigEncoding::Raw).unwrap());
    }

    #[test]
    fn verify_unparseable_der_is_err() {
        let kp = generate_keypair().unwrap();
        let err = verify(&kp.public_key, b"msg", b"\x30\x01", SigEncoding::Der).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Decode);
    }

    #[test]
    fn default_sign_emits_low_s() {
        let kp = generate_keypair().unwrap();
        for _ in 0..8 {
            let raw = sign(&kp.private_key, b"low-s", SigEncoding::Raw).unwrap();
            let der = asn1::raw_to_der(&raw).unwrap();
            let sig = Signature::der_decode(&der).unwrap();
            assert!(!signature_is_high_s(&sig));
        }
    }

    #[test]
    fn low_s_verify_policy_rejects_high_s_component() {
        let kp = generate_keypair().unwrap();
        let msg = b"policy";
        let ctx = SigCtx::new();
        let sk_n = load_sk(&kp.private_key).unwrap();
        let pk_pt = load_pk(&kp.public_key).unwrap();
        let digest = ctx.hash(DEFAULT_USER_ID, &pk_pt, msg).unwrap();
        let mut high_raw: Option<Vec<u8>> = None;
        for _ in 0..256 {
            let sig = ctx.sign_raw(&digest, &sk_n).unwrap();
            if signature_is_high_s(&sig) {
                high_raw = Some(asn1::der_to_raw(&sig.der_encode()).unwrap());
                break;
            }
        }
        let high_raw = high_raw.expect("expected high-s signature within 256 sign_raw attempts");
        assert!(verify_with_policy(
            &kp.public_key,
            msg,
            &high_raw,
            SigEncoding::Raw,
            Sm2SigPolicy::Permissive,
        )
        .unwrap());
        assert!(!verify_with_policy(
            &kp.public_key,
            msg,
            &high_raw,
            SigEncoding::Raw,
            Sm2SigPolicy::LowS,
        )
        .unwrap());
    }

    #[test]
    fn sm2_n_minus_s_malleability_check() {
        let kp = generate_keypair().unwrap();
        let msg = b"check";
        let ctx = SigCtx::new();
        let sk_n = load_sk(&kp.private_key).unwrap();
        let pk_pt = load_pk(&kp.public_key).unwrap();
        let digest = ctx.hash(DEFAULT_USER_ID, &pk_pt, msg).unwrap();
        let sig = ctx.sign_raw(&digest, &sk_n).unwrap();
        assert!(ctx.verify_raw(&digest, &pk_pt, &sig).unwrap());
        let curve = EccCtx::new();
        let n = curve.get_n();
        let alt_s = n - sig.get_s();
        let alt = Signature::new(sig.get_r().to_bytes_be().as_slice(), &alt_s.to_bytes_be());
        assert!(!ctx.verify_raw(&digest, &pk_pt, &alt).unwrap());
    }
}
