//! SM4-GCM (CTR + GHASH). Hand-rolled AEAD locked to GB/T 36624-2018 §C.5 and RFC 8998 §A.1 (`sm4::gcm::kat` tests).

use cipher::generic_array::GenericArray;
use cipher::{BlockEncrypt, KeyInit};
use ghash::universal_hash::UniversalHash;
use ghash::GHash;
use sm4::Sm4 as Sm4Cipher;
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};

const TAG_LEN: usize = 16;
const MAX_PLAINTEXT: usize = ((1usize << 32) - 2) * 16;

pub fn encrypt(key: &[u8], iv: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 12 {
        return Err(Error::invalid_param("GCM nonce must be 12 bytes"));
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::invalid_param("GCM plaintext too large"));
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

    let ct_len = data.len() - TAG_LEN;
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

#[cfg(test)]
mod kat {
    //! Standard SM4-GCM known-answer tests (GB/T 36624-2018 §C.5, RFC 8998 §A.1).

    use super::*;
    use crate::format::Sm4Mode;
    use crate::keys::Sm4Key;
    use crate::sm4::{decrypt, encrypt, Sm4Options};

    fn run_encrypt(key: &[u8; 16], iv: &[u8; 12], pt: &[u8], aad: &[u8]) -> Vec<u8> {
        let sk = Sm4Key::from_bytes(key).unwrap();
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        encrypt(&sk, iv, pt, opts, aad).unwrap()
    }

    fn split_ct_tag(out: &[u8]) -> (&[u8], &[u8]) {
        let n = out.len();
        assert!(n >= TAG_LEN);
        (&out[..n - TAG_LEN], &out[n - TAG_LEN..])
    }

    #[test]
    fn gbt_36624_c5_v1_empty_pt_aad() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let out = run_encrypt(&key, &iv, b"", b"");
        let (ct, tag) = split_ct_tag(&out);
        assert!(ct.is_empty());
        let expected_tag = hex::decode("232f0cfe308b49ea6fc88229b5dc858d").unwrap();
        assert_eq!(tag, expected_tag.as_slice());
    }

    #[test]
    fn gbt_36624_c5_v2_zero_block_pt() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let out = run_encrypt(&key, &iv, &[0u8; 16], b"");
        let (ct, tag) = split_ct_tag(&out);
        assert_eq!(
            hex::encode(ct),
            "7de2aa7f1110188218063be1bfeb6d89"
        );
        assert_eq!(
            hex::encode(tag),
            "b851b5f39493752be508f1bb4482c557"
        );
    }

    #[test]
    fn rfc_8998_a1_sm4_gcm() {
        let key_bytes = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let key: [u8; 16] = key_bytes.try_into().unwrap();
        let iv: [u8; 12] = hex::decode("00001234567800000000abcd")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let pt = hex::decode(concat!(
            "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb",
            "ccccccccccccccccdddddddddddddddd",
            "eeeeeeeeeeeeeeeeffffffffffffffff",
            "eeeeeeeeeeeeeeeeaaaaaaaaaaaaaaaa"
        ))
        .unwrap();

        let out = run_encrypt(&key, &iv, &pt, &aad);
        let (ct, tag) = split_ct_tag(&out);
        assert_eq!(
            hex::encode(ct),
            concat!(
                "17f399f08c67d5ee19d0dc9969c4bb7d",
                "5fd46fd3756489069157b282bb200735",
                "d82710ca5c22f0ccfa7cbf93d496ac15",
                "a56834cbcf98c397b4024a2691233b8d"
            )
        );
        assert_eq!(
            hex::encode(tag),
            "83de3541e4c2b58177e065a9bf7b62ec"
        );

        let sk = Sm4Key::from_bytes(&key).unwrap();
        let opts = Sm4Options {
            mode: Sm4Mode::Gcm,
            allow_insecure_ecb: false,
        };
        assert_eq!(decrypt(&sk, &iv, &out, opts, &aad).unwrap(), pt);
    }
}
