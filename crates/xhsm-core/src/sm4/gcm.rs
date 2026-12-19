//! SM4-GCM (CTR + GHASH). Hand-rolled AEAD locked to GB/T 36624-2018 §C.5 and RFC 8998 §A.1 (`kat::sm4_gcm` tests).

use cipher::generic_array::GenericArray;
use cipher::{BlockEncrypt, KeyInit};
use ghash::universal_hash::UniversalHash;
use ghash::GHash;
use sm4::Sm4 as Sm4Cipher;
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};

const TAG_LEN: usize = 16;
const MAX_PLAINTEXT: usize = ((1usize << 32) - 2) * 16;
/// Same order as plaintext bound — reject pathological AAD before GHASH.
const MAX_AAD: usize = MAX_PLAINTEXT;

pub fn encrypt(key: &[u8], iv: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 12 {
        return Err(Error::invalid_param("GCM nonce must be 12 bytes"));
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::invalid_param("GCM plaintext too large"));
    }
    if aad.len() > MAX_AAD {
        return Err(Error::invalid_param("GCM AAD too large"));
    }

    let cipher = Sm4Cipher::new(GenericArray::from_slice(key));

    let mut h = GenericArray::from([0u8; 16]);
    cipher.encrypt_block(&mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;

    let mut ciphertext = plaintext.to_vec();
    let mut counter = j0;
    for chunk in ciphertext.chunks_mut(16) {
        inc32(&mut counter);
        let mut keystream = counter;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut keystream));
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
    }

    let mut ghash = GHash::new(&h);
    ghash.update_padded(aad);
    ghash.update_padded(&ciphertext);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    ghash.update(std::slice::from_ref(&GenericArray::from(len_block)));
    let ghash_tag = ghash.finalize();

    let mut j0_enc = j0;
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut j0_enc));
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(ghash_tag.as_slice());
    for i in 0..TAG_LEN {
        tag[i] ^= j0_enc[i];
    }

    ciphertext.extend_from_slice(&tag);
    Ok(ciphertext)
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

    if !bool::from(expected_tag.as_slice().ct_eq(received_tag)) {
        return Err(Error::auth("SM4-GCM authentication failed"));
    }

    let mut plaintext = ciphertext.to_vec();
    let mut counter = j0;
    for chunk in plaintext.chunks_mut(16) {
        inc32(&mut counter);
        let mut keystream = counter;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut keystream));
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
    }
    Ok(plaintext)
}

fn inc32(counter: &mut [u8; 16]) {
    let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let n = n.wrapping_add(1);
    counter[12..16].copy_from_slice(&n.to_be_bytes());
}
