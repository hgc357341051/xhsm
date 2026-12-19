use super::*;
use crate::error::ErrorKind;

#[test]
fn sign_verify_roundtrip() {
    let kp = generate_sign_master_keypair();
    let id = b"alice@example.com";
    let usk = extract_sign_user_key(&kp.private_key, id).unwrap();
    let msg = b"hello SM9";
    let sig = sign(&usk, &kp.public_key, msg).unwrap();
    assert_eq!(sig.len(), SIGNATURE_LEN);
    assert!(verify(&kp.public_key, id, msg, &sig).unwrap());
    assert!(!verify(&kp.public_key, id, b"tampered", &sig).unwrap());
    assert!(!verify(&kp.public_key, b"bob@example.com", msg, &sig).unwrap());
}

#[test]
fn encrypt_decrypt_roundtrip() {
    let kp = generate_enc_master_keypair();
    let id = b"bob@example.com";
    let usk = extract_enc_user_key(&kp.private_key, id).unwrap();
    let pt = b"payload\0with-nul";
    let ct = encrypt(&kp.public_key, id, pt).unwrap();
    let out = decrypt(&usk, id, &ct).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn decrypt_tamper_auth() {
    let kp = generate_enc_master_keypair();
    let id = b"bob";
    let usk = extract_enc_user_key(&kp.private_key, id).unwrap();
    let mut ct = encrypt(&kp.public_key, id, b"secret").unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 0x01;
    let err = decrypt(&usk, id, &ct).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Auth);
}

#[test]
fn decrypt_short_and_bad_c1_blur_to_auth() {
    let kp = generate_enc_master_keypair();
    let id = b"bob";
    let usk = extract_enc_user_key(&kp.private_key, id).unwrap();
    // Short CT and off-curve/all-zero C1 must not oracle InvalidParam / InvalidKey.
    let short = decrypt(&usk, id, &[0u8; 10]).unwrap_err();
    assert_eq!(short.kind(), ErrorKind::Auth);
    let bad_c1 = decrypt(&usk, id, &[0u8; 160]).unwrap_err();
    assert_eq!(bad_c1.kind(), ErrorKind::Auth);
}

#[test]
fn empty_id_rejected() {
    let kp = generate_sign_master_keypair();
    match extract_sign_user_key(&kp.private_key, b"") {
        Err(e) => assert_eq!(e.kind(), ErrorKind::InvalidParam),
        Ok(_) => panic!("expected empty id reject"),
    }
    let enc = generate_enc_master_keypair();
    match encrypt(&enc.public_key, b"", b"x") {
        Err(e) => assert_eq!(e.kind(), ErrorKind::InvalidParam),
        Ok(_) => panic!("expected empty id reject"),
    }
}

#[test]
fn key_import_export_hex() {
    let kp = generate_sign_master_keypair();
    let hex = kp.private_key.to_hex();
    let again = Sm9MasterPrivateKey::from_hex(&hex).unwrap();
    assert_eq!(again.as_bytes(), kp.private_key.as_bytes());

    let pk_hex = kp.public_key.to_hex();
    let pk2 = Sm9SignMasterPublicKey::from_hex(&pk_hex).unwrap();
    assert_eq!(pk2.as_bytes(), kp.public_key.as_bytes());
}

#[test]
fn bad_signature_length() {
    let kp = generate_sign_master_keypair();
    let err = verify(&kp.public_key, b"id", b"m", &[0u8; 10]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidFormat);
}
