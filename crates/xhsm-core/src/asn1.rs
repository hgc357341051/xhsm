//! Unique SM2 signature DER ↔ RAW converter (strict; no usize underflow).

use crate::error::{Error, Result};

const RAW_LEN: usize = 64;
const COORD_LEN: usize = 32;

/// DER `SEQUENCE { INTEGER r, INTEGER s }` → RAW `r||s` (32+32, big-endian).
pub fn der_to_raw(der: &[u8]) -> Result<Vec<u8>> {
    if der.len() < 8 {
        return Err(Error::decode("DER signature too short"));
    }
    let mut pos = 0usize;

    if der[pos] != 0x30 {
        return Err(Error::decode("expected DER SEQUENCE"));
    }
    pos += 1;
    let seq_len = read_der_length(der, &mut pos)?;
    let seq_content_start = pos;
    if seq_content_start + seq_len != der.len() {
        // Reject trailing garbage and length mismatch.
        return Err(Error::decode("DER SEQUENCE length mismatch"));
    }

    let r_bytes = read_der_integer(der, &mut pos)?;
    let s_bytes = read_der_integer(der, &mut pos)?;
    if pos != der.len() {
        return Err(Error::decode("DER trailing data"));
    }

    let r_clean = strip_leading_zeros(r_bytes);
    let s_clean = strip_leading_zeros(s_bytes);
    if r_clean.len() > COORD_LEN || s_clean.len() > COORD_LEN {
        return Err(Error::decode("DER INTEGER exceeds 32 bytes"));
    }

    let mut raw = vec![0u8; RAW_LEN];
    raw[COORD_LEN - r_clean.len()..COORD_LEN].copy_from_slice(r_clean);
    raw[RAW_LEN - s_clean.len()..].copy_from_slice(s_clean);
    Ok(raw)
}

/// RAW `r||s` (64 bytes) → DER SEQUENCE.
pub fn raw_to_der(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() != RAW_LEN {
        return Err(Error::decode("RAW signature must be 64 bytes"));
    }
    let r_enc = encode_der_integer(&raw[..COORD_LEN]);
    let s_enc = encode_der_integer(&raw[COORD_LEN..]);
    let inner_len = r_enc.len() + s_enc.len();
    if inner_len >= 128 {
        return Err(Error::internal("DER inner length overflow"));
    }
    let mut der = Vec::with_capacity(2 + inner_len);
    der.push(0x30);
    der.push(inner_len as u8);
    der.extend_from_slice(&r_enc);
    der.extend_from_slice(&s_enc);
    Ok(der)
}

fn read_der_integer<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos >= data.len() || data[*pos] != 0x02 {
        return Err(Error::decode("expected DER INTEGER"));
    }
    *pos += 1;
    let len = read_der_length(data, pos)?;
    if *pos + len > data.len() {
        return Err(Error::decode("DER INTEGER out of range"));
    }
    // Reject non-shortest INTEGER encodings (leading 0x00 when high bit clear).
    let bytes = &data[*pos..*pos + len];
    *pos += len;
    if bytes.is_empty() {
        return Err(Error::decode("empty DER INTEGER"));
    }
    if bytes.len() > 1 && bytes[0] == 0x00 && bytes[1] & 0x80 == 0 {
        return Err(Error::decode("non-shortest DER INTEGER encoding"));
    }
    Ok(bytes)
}

fn read_der_length(data: &[u8], pos: &mut usize) -> Result<usize> {
    if *pos >= data.len() {
        return Err(Error::decode("DER length out of range"));
    }
    let len_byte = data[*pos];
    *pos += 1;
    if len_byte & 0x80 != 0 {
        return Err(Error::decode("long-form DER length not supported"));
    }
    Ok(len_byte as usize)
}

fn encode_der_integer(value: &[u8]) -> Vec<u8> {
    let stripped = strip_leading_zeros(value);
    let bytes: Vec<u8> = if stripped.is_empty() {
        vec![0u8]
    } else if stripped[0] & 0x80 != 0 {
        let mut v = Vec::with_capacity(stripped.len() + 1);
        v.push(0x00);
        v.extend_from_slice(stripped);
        v
    } else {
        stripped.to_vec()
    };
    let mut result = Vec::with_capacity(2 + bytes.len());
    result.push(0x02);
    result.push(bytes.len() as u8);
    result.extend_from_slice(&bytes);
    result
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_der_roundtrip() {
        let mut raw = vec![0u8; 64];
        raw[31] = 1;
        raw[63] = 2;
        let der = raw_to_der(&raw).unwrap();
        let back = der_to_raw(&der).unwrap();
        assert_eq!(back, raw);
    }

    #[test]
    fn rejects_oversized_integer() {
        // INTEGER with 33 significant bytes (>32) must fail (prevents usize underflow).
        let mut der = vec![0x30, 0x00, 0x02, 0x21];
        der.extend(std::iter::repeat(0xff).take(33));
        der.extend_from_slice(&[0x02, 0x01, 0x01]);
        der[1] = (der.len() - 2) as u8;
        assert!(der_to_raw(&der).is_err());
    }

    #[test]
    fn rejects_trailing_garbage() {
        let mut raw = vec![0u8; 64];
        raw[31] = 7;
        raw[63] = 8;
        let mut der = raw_to_der(&raw).unwrap();
        der.push(0x00);
        // Adjust would fail length check either way
        assert!(der_to_raw(&der).is_err());
    }

    #[test]
    fn rejects_wrong_raw_len() {
        assert!(raw_to_der(&[0u8; 63]).is_err());
    }
}
