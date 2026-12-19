//! Shared SM2-PKE wire layout (C1/C2/C3 arrange/split, ASN.1 pack, GmSSL prefix).
//!
//! Both the libsm free-function path and [`crate::engine::RustCryptoSm2Engine`]
//! must use these helpers so layout / size / dual-try stay one truth.

use num_bigint::BigUint;

use crate::error::{Error, ErrorKind, Result};
use crate::format::Sm2CipherMode;

pub(crate) const C1_LEN: usize = 64;
pub(crate) const C3_LEN: usize = 32;
pub(crate) const MIN_CIPHER_LEN: usize = C1_LEN + C3_LEN;

/// Max plaintext / C2 length for SM2-PKE (DoS bound). Checked before KDF / large allocs.
pub const MAX_PLAINTEXT: usize = 1 << 20; // 1 MiB

/// Max ciphertext length (prefix + C1 + C3 + C2, or ASN.1 overhead).
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + MIN_CIPHER_LEN + 128;

/// Arrange C1/C3/C2 into the wire mode (including ASN.1 SEQUENCE).
/// Used by the libsm PKE free-function path (`engine-libsm`).
#[cfg(feature = "engine-libsm")]
pub(crate) fn arrange_cipher(
    mode: Sm2CipherMode,
    c1: &[u8],
    c3: &[u8],
    c2: &[u8],
) -> Result<Vec<u8>> {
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
        Sm2CipherMode::Asn1 => c1c3c2_parts_to_asn1(c1, c3, c2),
    }
}

/// Split fixed-C1 wire into `(c1, c3, c2)`. ASN.1 must use [`asn1_to_c1c3c2`].
/// Used by the libsm PKE free-function path (`engine-libsm`).
#[cfg(feature = "engine-libsm")]
pub(crate) fn split_cipher(
    ciphertext: &[u8],
    mode: Sm2CipherMode,
) -> Result<(&[u8], &[u8], &[u8])> {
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
        Sm2CipherMode::Asn1 => Err(Error::internal("ASN.1 cipher uses asn1_to_c1c3c2")),
    }
}

/// Reject oversize outer CT before parse / KDF.
pub(crate) fn reject_oversize_ciphertext(ciphertext: &[u8]) -> Result<()> {
    if ciphertext.len() > MAX_CIPHERTEXT {
        Err(Error::decode("SM2 ciphertext too long"))
    } else {
        Ok(())
    }
}

/// Reject oversize C2 (plaintext bound) before KDF.
pub(crate) fn reject_oversize_c2(c2_len: usize) -> Result<()> {
    if c2_len > MAX_PLAINTEXT {
        Err(Error::decode("SM2 ciphertext C2 too long"))
    } else {
        Ok(())
    }
}

/// True when `ciphertext` looks like GmSSL 65B C1 (`04` + 64B XY) and the first
/// decrypt attempt failed with a recoverable kind (so dual-try is worthwhile).
pub(crate) fn may_retry_gmssl_c1_prefix(
    ciphertext: &[u8],
    mode: Sm2CipherMode,
    err: &Error,
) -> bool {
    match mode {
        Sm2CipherMode::C1C3C2 | Sm2CipherMode::C1C2C3 => {}
        Sm2CipherMode::Asn1 => return false,
    }
    if ciphertext.first() != Some(&0x04) || ciphertext.len() <= MIN_CIPHER_LEN {
        return false;
    }
    matches!(err.kind(), ErrorKind::Decode | ErrorKind::Auth)
}

/// Prepend `0x04` to a **canonical** (64-byte C1) C1C3C2 / C1C2C3 ciphertext
/// when encrypting *to* GmSSL / Tongsuo peers. Caller must pass xhsm wire CT
/// (not already prefixed). ASN.1 is rejected.
///
/// Prefer [`crate::sm2::Sm2EncryptOpts::uncompressed_c1_prefix`] on encrypt;
/// this helper stays for tests / peer CT construction.
pub(crate) fn with_uncompressed_c1_prefix(
    ciphertext: &[u8],
    mode: Sm2CipherMode,
) -> Result<Vec<u8>> {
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

/// Pack canonical C1C3C2 parts into ASN.1 SEQUENCE { x, y, hash, cipher }.
pub(crate) fn c1c3c2_parts_to_asn1(c1: &[u8], c3: &[u8], c2: &[u8]) -> Result<Vec<u8>> {
    if c1.len() != C1_LEN {
        return Err(Error::internal("SM2 C1 must be 64 bytes for ASN.1"));
    }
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

/// Pack a canonical C1C2C3/C1C3C2 blob into ASN.1 (RustCrypto encrypt path).
#[cfg(feature = "engine-rustcrypto")]
pub(crate) fn c1c3c2_to_asn1(c1c3c2: &[u8]) -> Result<Vec<u8>> {
    if c1c3c2.len() < MIN_CIPHER_LEN {
        return Err(Error::internal("SM2 ciphertext too short for ASN.1"));
    }
    let c1 = &c1c3c2[..C1_LEN];
    let c3 = &c1c3c2[C1_LEN..C1_LEN + C3_LEN];
    let c2 = &c1c3c2[C1_LEN + C3_LEN..];
    c1c3c2_parts_to_asn1(c1, c3, c2)
}

/// Parse ASN.1 SEQUENCE into packed canonical C1C3C2 (fixed C1; no GmSSL dual-try).
pub(crate) fn asn1_to_c1c3c2(ciphertext: &[u8]) -> Result<Vec<u8>> {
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
    reject_oversize_c2(c2.len())?;
    let mut c1 = vec![0u8; C1_LEN];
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
    Ok(packed)
}
