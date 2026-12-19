//! SM3 hash and HMAC-SM3 (RustCrypto).

use hmac::{Hmac, Mac};
use sm3::{Digest, Sm3 as Sm3Digest};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::codec;
use crate::error::{Error, Result};

type HmacSm3 = Hmac<Sm3Digest>;

/// Max cumulative input for SM3 one-shot / incremental hasher (DoS bound).
pub const MAX_HASH_INPUT: usize = 256 << 20; // 256 MiB

/// Incremental SM3 hasher (one-shot `hash` is equivalent to `update` + `finalize`).
#[derive(Debug)]
pub struct Hasher {
    inner: Sm3Digest,
    finalized: bool,
    processed: usize,
}

impl Hasher {
    pub fn new() -> Self {
        Self {
            inner: Sm3Digest::new(),
            finalized: false,
            processed: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        if self.finalized {
            return Err(Error::invalid_param(
                "SM3 hasher already finalized; create a new Hasher",
            ));
        }
        let new_len = self
            .processed
            .checked_add(data.len())
            .ok_or_else(|| Error::invalid_param("SM3 input too large"))?;
        if new_len > MAX_HASH_INPUT {
            return Err(Error::invalid_param("SM3 input exceeds MAX_HASH_INPUT"));
        }
        self.inner.update(data);
        self.processed = new_len;
        Ok(())
    }

    pub fn finalize(mut self) -> Result<[u8; 32]> {
        if self.finalized {
            return Err(Error::invalid_param("SM3 hasher already finalized"));
        }
        self.finalized = true;
        let result = self.inner.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        Ok(out)
    }

    pub fn finalize_hex(self) -> Result<String> {
        Ok(codec::hex_encode(&self.finalize()?))
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn require_hash_input_len(data: &[u8]) -> Result<()> {
    if data.len() > MAX_HASH_INPUT {
        Err(Error::invalid_param("SM3 input exceeds MAX_HASH_INPUT"))
    } else {
        Ok(())
    }
}

/// SM3 digest → 32 raw bytes (uncapped; prefer [`hash_checked`] at API boundaries).
pub fn hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sm3Digest::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// SM3 digest with [`MAX_HASH_INPUT`] DoS gate (Engine / PHP entry).
pub fn hash_checked(data: &[u8]) -> Result<[u8; 32]> {
    require_hash_input_len(data)?;
    Ok(hash(data))
}

/// SM3 digest as lowercase hex (64 chars).
pub fn hash_hex(data: &[u8]) -> String {
    codec::hex_encode(&hash(data))
}

/// HMAC-SM3 → 32 raw bytes.
///
/// Key material is copied into a [`Zeroizing`] buffer for the duration of the
/// MAC so the working copy is wiped when this function returns.
pub fn hmac(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    require_hash_input_len(data)?;
    let key = Zeroizing::new(key.to_vec());
    let mut mac = HmacSm3::new_from_slice(key.as_ref())
        .map_err(|_| Error::invalid_key("HMAC-SM3 key initialization failed"))?;
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(out)
}

/// HMAC-SM3 as lowercase hex.
pub fn hmac_hex(key: &[u8], data: &[u8]) -> Result<String> {
    Ok(codec::hex_encode(&hmac(key, data)?))
}

/// Constant-time HMAC-SM3 verify. Wrong length → `Ok(false)` (no oracle on tag size).
///
/// Always runs a full-width CT compare (pads/truncates the attacker tag view) so
/// length mismatch is not a trivial early-return timing signal.
pub fn hmac_verify(key: &[u8], data: &[u8], tag: &[u8]) -> Result<bool> {
    let expected = hmac(key, data)?;
    let mut cmp = [0u8; 32];
    let n = tag.len().min(expected.len());
    cmp[..n].copy_from_slice(&tag[..n]);
    // Length mismatch forces inequality even if the prefix matches.
    let len_ok = tag.len() == expected.len();
    let body_ok = bool::from(expected.as_slice().ct_eq(cmp.as_slice()));
    Ok(len_ok && body_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    // GM/T 0004 / common empty-string SM3 vector.
    #[test]
    fn sm3_empty() {
        let h = hash_hex(b"");
        assert_eq!(
            h,
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"
        );
    }

    #[test]
    fn sm3_abc() {
        let h = hash_hex(b"abc");
        assert_eq!(
            h,
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn hmac_sm3_deterministic() {
        let a = hmac(b"key", b"data").unwrap();
        let b = hmac(b"key", b"data").unwrap();
        assert_eq!(a, b);
        assert_ne!(
            hmac(b"key", b"data").unwrap(),
            hmac(b"key", b"other").unwrap()
        );
    }

    /// Regression lock (HMAC-SM3). Not an external standard vector; locked for CI.
    #[test]
    fn hmac_sm3_known_answer() {
        assert_eq!(
            hmac_hex(b"key", b"The quick brown fox").unwrap(),
            "8d54716c0553990422ad09e63a7237386696a8952f64e546a4dee3b89a931a35"
        );
    }

    #[test]
    fn hmac_verify_accepts_and_rejects() {
        let tag = hmac(b"key", b"data").unwrap();
        assert!(hmac_verify(b"key", b"data", &tag).unwrap());
        assert!(!hmac_verify(b"key", b"data", &tag[..31]).unwrap());
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(!hmac_verify(b"key", b"data", &bad).unwrap());
    }

    #[test]
    fn hasher_incremental_matches_one_shot() {
        let mut h = Hasher::new();
        h.update(b"").unwrap();
        assert_eq!(h.finalize_hex().unwrap(), hash_hex(b""));

        let mut h = Hasher::new();
        h.update(b"ab").unwrap();
        h.update(b"c").unwrap();
        assert_eq!(h.finalize_hex().unwrap(), hash_hex(b"abc"));
    }

    #[test]
    fn hasher_empty_without_update() {
        assert_eq!(Hasher::new().finalize_hex().unwrap(), hash_hex(b""));
    }

    #[test]
    fn hasher_rejects_oversize_update() {
        let mut h = Hasher::new();
        let huge = vec![0u8; MAX_HASH_INPUT + 1];
        assert_eq!(
            h.update(&huge).unwrap_err().kind(),
            crate::error::ErrorKind::InvalidParam
        );
    }

    #[test]
    fn hmac_verify_wrong_length_is_false() {
        let tag = hmac(b"key", b"data").unwrap();
        assert!(!hmac_verify(b"key", b"data", &[]).unwrap());
        assert!(!hmac_verify(b"key", b"data", &tag[..16]).unwrap());
        let mut long = tag.to_vec();
        long.push(0);
        assert!(!hmac_verify(b"key", b"data", &long).unwrap());
    }

    #[test]
    fn hash_checked_rejects_oversize() {
        let huge = vec![0u8; MAX_HASH_INPUT + 1];
        assert_eq!(
            hash_checked(&huge).unwrap_err().kind(),
            crate::error::ErrorKind::InvalidParam
        );
    }
}
