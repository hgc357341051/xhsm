//! Standard SM4-GCM known-answer tests (GB/T 36624-2018 §C.5, RFC 8998 §A.1).

use crate::format::Sm4Mode;
use crate::keys::Sm4Key;
use crate::sm4::{decrypt, encrypt, Sm4Options};

const TAG_LEN: usize = 16;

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
    assert_eq!(hex::encode(ct), "7de2aa7f1110188218063be1bfeb6d89");
    assert_eq!(hex::encode(tag), "b851b5f39493752be508f1bb4482c557");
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
    assert_eq!(hex::encode(tag), "83de3541e4c2b58177e065a9bf7b62ec");

    let sk = Sm4Key::from_bytes(&key).unwrap();
    let opts = Sm4Options {
        mode: Sm4Mode::Gcm,
        allow_insecure_ecb: false,
    };
    assert_eq!(decrypt(&sk, &iv, &out, opts, &aad).unwrap(), pt);
}
