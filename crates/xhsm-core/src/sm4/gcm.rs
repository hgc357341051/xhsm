//! SM4-GCM (CTR + GHASH). Hand-rolled AEAD locked to GB/T 36624-2018 §C.5 and RFC 8998 §A.1 (`kat::sm4_gcm` tests).
//!
//! One-shot [`encrypt`] / [`decrypt`] plus incremental [`GcmEncryptStream`] (R5 parity with CTR stream).
//! Decrypt stays one-shot: tag is at the end of the wire blob.

use cipher::generic_array::GenericArray;
use cipher::{BlockEncrypt, KeyInit};
use ghash::universal_hash::UniversalHash;
use ghash::GHash;
use sm4::Sm4 as Sm4Cipher;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::{Error, Result};

use super::{MAX_AAD, MAX_PLAINTEXT, MAX_STREAM_PLAINTEXT};

const TAG_LEN: usize = 16;

pub fn encrypt(key: &[u8], iv: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut stream = GcmEncryptStream::new(key, iv, aad)?;
    let mut out = stream.update(plaintext)?;
    let tag = stream.finalize()?;
    out.extend_from_slice(&tag);
    Ok(out)
}

pub fn decrypt(key: &[u8], iv: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 12 {
        return Err(Error::invalid_param("GCM nonce must be 12 bytes"));
    }
    if data.len() < TAG_LEN {
        return Err(Error::decode("GCM ciphertext too short"));
    }
    if aad.len() > MAX_AAD {
        return Err(Error::invalid_param("GCM AAD too large"));
    }

    let ct_len = data.len() - TAG_LEN;
    if ct_len > MAX_PLAINTEXT {
        return Err(Error::invalid_param("GCM ciphertext too large"));
    }
    let ciphertext = &data[..ct_len];
    let received_tag = &data[ct_len..];

    let cipher = Sm4Cipher::new(GenericArray::from_slice(key));

    let mut h = GenericArray::from([0u8; 16]);
    cipher.encrypt_block(&mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;

    let mut ghash = GHash::new(&h);
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    ghash.update(std::slice::from_ref(&GenericArray::from(len_block)));
    let ghash_tag = ghash.finalize();

    let mut j0_enc = j0;
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut j0_enc));
    let mut expected_tag = [0u8; TAG_LEN];
    expected_tag.copy_from_slice(ghash_tag.as_slice());
    for i in 0..TAG_LEN {
        expected_tag[i] ^= j0_enc[i];
    }
    j0_enc.zeroize();

    if !bool::from(expected_tag.as_slice().ct_eq(received_tag)) {
        expected_tag.zeroize();
        j0.zeroize();
        h.zeroize();
        return Err(Error::auth("SM4-GCM authentication failed"));
    }
    expected_tag.zeroize();

    let mut plaintext = ciphertext.to_vec();
    let mut counter = j0;
    j0.zeroize();
    for chunk in plaintext.chunks_mut(16) {
        inc32(&mut counter);
        let mut keystream = counter;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut keystream));
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
        keystream.zeroize();
    }
    counter.zeroize();
    h.zeroize();
    Ok(plaintext)
}

/// Incremental SM4-GCM encrypt. Call [`update`] / [`update_inplace`] for plaintext
/// chunks, then [`finalize`] for the 16-byte tag. Wire blob = concat(CT chunks) ‖ tag.
///
/// Decrypt remains one-shot ([`decrypt`]) because the tag is trailing.
pub struct GcmEncryptStream {
    cipher: Sm4Cipher,
    j0: [u8; 16],
    counter: [u8; 16],
    /// Current keystream block; `ks_off == 16` means the next byte needs a fresh block.
    ks_block: [u8; 16],
    ks_off: usize,
    /// Taken on [`finalize`] so Drop can coexist with GHASH consume.
    ghash: Option<GHash>,
    /// Incomplete GHASH block (0..15 bytes of ciphertext).
    ghash_partial: Vec<u8>,
    aad_len: usize,
    ct_len: usize,
    finished: bool,
}

impl GcmEncryptStream {
    pub fn new(key: &[u8], iv: &[u8], aad: &[u8]) -> Result<Self> {
        if iv.len() != 12 {
            return Err(Error::invalid_param("GCM nonce must be 12 bytes"));
        }
        if aad.len() > MAX_AAD {
            return Err(Error::invalid_param("GCM AAD too large"));
        }
        if key.len() != 16 {
            return Err(Error::invalid_key("SM4 key must be 16 bytes"));
        }

        let cipher = Sm4Cipher::new(GenericArray::from_slice(key));
        let mut h = GenericArray::from([0u8; 16]);
        cipher.encrypt_block(&mut h);

        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;

        let mut ghash = GHash::new(&h);
        // AAD absorbed once up front (same as one-shot).
        ghash.update_padded(aad);

        Ok(Self {
            cipher,
            j0,
            counter: j0,
            ks_block: [0u8; 16],
            ks_off: 16,
            ghash: Some(ghash),
            ghash_partial: Vec::with_capacity(16),
            aad_len: aad.len(),
            ct_len: 0,
            finished: false,
        })
    }

    /// Encrypt a plaintext chunk; returns ciphertext bytes (same length).
    pub fn update(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = plaintext.to_vec();
        self.update_inplace(&mut buf)?;
        Ok(buf)
    }

    /// Encrypt in place (XOR keystream); updates GHASH over the resulting CT.
    pub fn update_inplace(&mut self, buf: &mut [u8]) -> Result<()> {
        if self.finished {
            return Err(Error::invalid_param("GCM stream already finalized"));
        }
        let new_len = self
            .ct_len
            .checked_add(buf.len())
            .ok_or_else(|| Error::invalid_param("GCM plaintext too large"))?;
        if new_len > MAX_STREAM_PLAINTEXT {
            return Err(Error::invalid_param(
                "GCM stream plaintext exceeds MAX_STREAM_PLAINTEXT",
            ));
        }

        // Keystream must stay contiguous across update boundaries (not one
        // counter step per arbitrary chunk length).
        for b in buf.iter_mut() {
            if self.ks_off >= 16 {
                inc32(&mut self.counter);
                self.ks_block = self.counter;
                self.cipher
                    .encrypt_block(GenericArray::from_mut_slice(&mut self.ks_block));
                self.ks_off = 0;
            }
            *b ^= self.ks_block[self.ks_off];
            self.ks_off += 1;
        }
        self.absorb_ciphertext(buf);
        self.ct_len = new_len;
        Ok(())
    }

    /// Finish GHASH and return the 16-byte authentication tag.
    pub fn finalize(mut self) -> Result<[u8; TAG_LEN]> {
        if self.finished {
            return Err(Error::invalid_param("GCM stream already finalized"));
        }
        self.finished = true;
        let mut ghash = self
            .ghash
            .take()
            .ok_or_else(|| Error::invalid_param("GCM stream already finalized"))?;

        // Pad final partial CT block with zeros (GCM GHASH rule).
        if !self.ghash_partial.is_empty() {
            self.ghash_partial.resize(16, 0);
            let block = GenericArray::clone_from_slice(&self.ghash_partial);
            ghash.update(std::slice::from_ref(&block));
            self.ghash_partial.clear();
        }

        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&((self.aad_len as u64) * 8).to_be_bytes());
        len_block[8..].copy_from_slice(&((self.ct_len as u64) * 8).to_be_bytes());
        ghash.update(std::slice::from_ref(&GenericArray::from(len_block)));
        let ghash_tag = ghash.finalize();

        let mut j0_enc = self.j0;
        self.cipher
            .encrypt_block(GenericArray::from_mut_slice(&mut j0_enc));
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(ghash_tag.as_slice());
        for i in 0..TAG_LEN {
            tag[i] ^= j0_enc[i];
        }
        Ok(tag)
    }

    fn absorb_ciphertext(&mut self, ct: &[u8]) {
        if ct.is_empty() {
            return;
        }
        let ghash = self.ghash.as_mut().expect("GCM stream not finalized");
        let mut pos = 0usize;
        if !self.ghash_partial.is_empty() {
            let space = 16 - self.ghash_partial.len();
            let n = space.min(ct.len());
            self.ghash_partial.extend_from_slice(&ct[..n]);
            pos = n;
            if self.ghash_partial.len() == 16 {
                let block = GenericArray::clone_from_slice(&self.ghash_partial);
                ghash.update(std::slice::from_ref(&block));
                self.ghash_partial.clear();
            }
        }
        let rest = &ct[pos..];
        let nblocks = rest.len() / 16;
        for i in 0..nblocks {
            let start = i * 16;
            let block = GenericArray::clone_from_slice(&rest[start..start + 16]);
            ghash.update(std::slice::from_ref(&block));
        }
        let leftover = &rest[nblocks * 16..];
        self.ghash_partial.extend_from_slice(leftover);
    }
}

impl Drop for GcmEncryptStream {
    fn drop(&mut self) {
        self.j0.zeroize();
        self.counter.zeroize();
        self.ks_block.zeroize();
        self.ks_off = 0;
        self.ghash_partial.zeroize();
        self.aad_len = 0;
        self.ct_len = 0;
    }
}

fn inc32(counter: &mut [u8; 16]) {
    let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let n = n.wrapping_add(1);
    counter[12..16].copy_from_slice(&n.to_be_bytes());
}
