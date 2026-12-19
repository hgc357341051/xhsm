//! SM2 public-key encryption (PKE).

use libsm::sm2::ecc::EccCtx;
use num_bigint::BigUint;
use num_traits::One;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::keygen::{load_pk, load_sk};
use super::opts::Sm2EncryptOpts;
use crate::error::{Error, ErrorKind, Result};
use crate::format::Sm2CipherMode;
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};
use crate::sm3;

pub(crate) const C1_LEN: usize = 64;
pub(crate) const C3_LEN: usize = 32;
pub(crate) const MIN_CIPHER_LEN: usize = C1_LEN + C3_LEN;

/// Max plaintext / C2 length for SM2-PKE (DoS bound; asymmetric encrypt of huge
/// bodies is already a misuse). Checked before KDF / large allocs.
pub const MAX_PLAINTEXT: usize = 1 << 20; // 1 MiB

/// Max ciphertext length (prefix + C1 + C3 + C2, or ASN.1 overhead).
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + MIN_CIPHER_LEN + 128;

/// SM2-PKE encrypt. Ciphertext wire:
/// - `C1C3C2` (default): C1(64) || C3(32) || C2(n) — C1 has **no** `04` prefix
/// - `C1C2C3`: C1(64) || C2(n) || C3(32)
/// - `Asn1`: DER SEQUENCE { x, y, hash, cipher }
pub fn encrypt(pk: &Sm2PublicKey, plaintext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    encrypt_with_opts(
        pk,
        plaintext,
        Sm2EncryptOpts {
            mode,
            uncompressed_c1_prefix: false,
        },
    )
}

/// Encrypt with [`Sm2EncryptOpts`] (optional GmSSL-style C1 `0x04` prefix).
pub fn encrypt_with_opts(
    pk: &Sm2PublicKey,
    plaintext: &[u8],
    opts: Sm2EncryptOpts,
) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::invalid_param("SM2 plaintext exceeds MAX_PLAINTEXT"));
    }
    let ct = encrypt_inner(pk, plaintext, opts.mode)?;
    if opts.uncompressed_c1_prefix {
        with_uncompressed_c1_prefix(&ct, opts.mode)
    } else {
        Ok(ct)
    }
}

fn encrypt_inner(pk: &Sm2PublicKey, plaintext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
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
        let mut x2_bytes = x2.to_bytes();
        let mut y2_bytes = y2.to_bytes();

        let mut z = Vec::with_capacity(64);
        z.extend_from_slice(&x2_bytes);
        z.extend_from_slice(&y2_bytes);
        let mut t = kdf(&z, plaintext.len());
        if !t.is_empty() && t.iter().all(|&b| b == 0) {
            z.zeroize();
            t.zeroize();
            x2_bytes.zeroize();
            y2_bytes.zeroize();
            continue;
        }

        let mut c2 = plaintext.to_vec();
        for (b, kbyte) in c2.iter_mut().zip(t.iter()) {
            *b ^= *kbyte;
        }
        t.zeroize();
        z.zeroize();

        let mut c3_input = Vec::with_capacity(64 + plaintext.len());
        c3_input.extend_from_slice(&x2_bytes);
        c3_input.extend_from_slice(plaintext);
        c3_input.extend_from_slice(&y2_bytes);
        let c3 = sm3::hash(&c3_input);
        c3_input.zeroize();
        x2_bytes.zeroize();
        y2_bytes.zeroize();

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
///
/// Routes **all** modes including [`Sm2CipherMode::Asn1`]. Accepts canonical
/// **64-byte** C1 (`X||Y`) and GmSSL/Tongsuo-style **65-byte** C1 (`04||X||Y`)
/// on C1C3C2 / C1C2C3 (dual-try). Oversize CT / C2 is rejected before KDF.
pub fn decrypt(sk: &Sm2PrivateKey, ciphertext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    match mode {
        Sm2CipherMode::Asn1 => decrypt_asn1(sk, ciphertext),
        Sm2CipherMode::C1C3C2 | Sm2CipherMode::C1C2C3 => decrypt_fixed_modes(sk, ciphertext, mode),
    }
}

/// Alias of [`decrypt`] (Asn1 is routed). Prefer [`decrypt`].
#[deprecated(note = "use sm2::decrypt; Asn1 is routed since 1.4.0")]
pub fn decrypt_auto(sk: &Sm2PrivateKey, ciphertext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    decrypt(sk, ciphertext, mode)
}

fn decrypt_fixed_modes(
    sk: &Sm2PrivateKey,
    ciphertext: &[u8],
    mode: Sm2CipherMode,
) -> Result<Vec<u8>> {
    // Dual-try sees precise Decode/Auth from fixed_c1; blur only on the way out.
    let result = match decrypt_fixed_c1(sk, ciphertext, mode) {
        Ok(pt) => Ok(pt),
        Err(err) if may_retry_gmssl_c1_prefix(ciphertext, mode, &err) => {
            decrypt_fixed_c1(sk, &ciphertext[1..], mode)
        }
        Err(err) => Err(err),
    };
    result.map_err(Error::blur_decrypt)
}

/// True when `ciphertext` looks like GmSSL 65B C1 (`04` + 64B XY) and the first
/// decrypt attempt failed with a recoverable kind (so dual-try is worthwhile).
fn may_retry_gmssl_c1_prefix(ciphertext: &[u8], mode: Sm2CipherMode, err: &Error) -> bool {
    match mode {
        Sm2CipherMode::C1C3C2 | Sm2CipherMode::C1C2C3 => {}
        Sm2CipherMode::Asn1 => return false,
    }
    if ciphertext.first() != Some(&0x04) || ciphertext.len() <= MIN_CIPHER_LEN {
        return false;
    }
    matches!(err.kind(), ErrorKind::Decode | ErrorKind::Auth)
}

fn decrypt_fixed_c1(sk: &Sm2PrivateKey, ciphertext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    if ciphertext.len() > MAX_CIPHERTEXT {
        return Err(Error::decode("SM2 ciphertext too long"));
    }
    let (c1, c3, c2) = split_cipher(ciphertext, mode)?;
    if c2.len() > MAX_PLAINTEXT {
        return Err(Error::decode("SM2 ciphertext C2 too long"));
    }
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
    let mut x2_bytes = x2.to_bytes();
    let mut y2_bytes = y2.to_bytes();

    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2_bytes);
    z.extend_from_slice(&y2_bytes);
    let mut t = kdf(&z, c2.len());
    if !t.is_empty() && t.iter().all(|&b| b == 0) {
        z.zeroize();
        t.zeroize();
        x2_bytes.zeroize();
        y2_bytes.zeroize();
        return Err(Error::auth("SM2 decrypt failed"));
    }

    // Byte-wise XOR preserves leading 0x00 in plaintext (B-23).
    let mut plain = c2.to_vec();
    for (b, kbyte) in plain.iter_mut().zip(t.iter()) {
        *b ^= *kbyte;
    }
    t.zeroize();
    z.zeroize();

    let mut c3_input = Vec::with_capacity(64 + plain.len());
    c3_input.extend_from_slice(&x2_bytes);
    c3_input.extend_from_slice(&plain);
    c3_input.extend_from_slice(&y2_bytes);
    let expected = sm3::hash(&c3_input);
    c3_input.zeroize();
    x2_bytes.zeroize();
    y2_bytes.zeroize();
    if !bool::from(expected.as_slice().ct_eq(c3)) {
        plain.zeroize();
        return Err(Error::auth("SM2 decrypt failed"));
    }
    Ok(plain)
}

/// Prepend `0x04` to a **canonical** (64-byte C1) C1C3C2 / C1C2C3 ciphertext
/// when encrypting *to* GmSSL / Tongsuo peers. Caller must pass xhsm wire CT
/// (not already prefixed). ASN.1 is rejected.
pub fn with_uncompressed_c1_prefix(ciphertext: &[u8], mode: Sm2CipherMode) -> Result<Vec<u8>> {
    match mode {
        Sm2CipherMode::Asn1 => Err(Error::invalid_param(
            "ASN.1 ciphertext already encodes C1 as integers; no 04 prefix",
        )),
        Sm2CipherMode::C1C3C2 | Sm2CipherMode::C1C2C3 => {
            if ciphertext.len() < MIN_CIPHER_LEN {
                return Err(Error::decode("SM2 ciphertext too short"));
            }
            // Caller must pass canonical 64B-C1 wire (not already prefixed).
            // Cannot detect double-prefix via leading 0x04 — X may start with 0x04.
            let mut out = Vec::with_capacity(1 + ciphertext.len());
            out.push(0x04);
            out.extend_from_slice(ciphertext);
            Ok(out)
        }
    }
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
    // Blur parse/length Decode and crypto Auth together — no ASN.1 format oracle.
    decrypt_asn1_inner(sk, ciphertext).map_err(Error::blur_decrypt)
}

fn decrypt_asn1_inner(sk: &Sm2PrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() > MAX_CIPHERTEXT {
        return Err(Error::decode("SM2 ciphertext too long"));
    }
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
    if c2.len() > MAX_PLAINTEXT {
        return Err(Error::decode("SM2 ciphertext C2 too long"));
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
    // Fixed C1 only — do not re-enter GmSSL dual-try on reconstructed wire.
    decrypt_fixed_c1(sk, &packed, Sm2CipherMode::C1C3C2)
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
        let hash = sm3::hash(&buf);
        buf.zeroize();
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
