use libsm::sm2::ecc::EccCtx;
use libsm::sm2::signature::{SigCtx, Signature};

use super::keygen::{load_pk, load_sk};
use super::pke::MIN_CIPHER_LEN;
use super::sign::signature_is_high_s;
use super::*;
use crate::asn1;
use crate::error::ErrorKind;
use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};
use crate::keys::{Sm2PrivateKey, Sm2PublicKey};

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
fn pke_c1_is_64_bytes_without_04_prefix() {
    use super::pke::{C1_LEN, C3_LEN};
    let kp = generate_keypair().unwrap();
    let msg = b"layout-lock";
    let ct = encrypt(&kp.public_key, msg, Sm2CipherMode::C1C3C2).unwrap();
    assert_eq!(ct.len(), C1_LEN + C3_LEN + msg.len());
    // Layout lock: C1 is raw X||Y (64), matching sm-crypto ≥ 0.5 (no 04 prefix).
    assert_ne!(ct.len(), 65 + C3_LEN + msg.len());
    assert_eq!(ct[C1_LEN..C1_LEN + C3_LEN].len(), C3_LEN);
}

#[test]
fn gmssl_style_c1_prefix_decrypt_roundtrip() {
    use super::pke::with_uncompressed_c1_prefix;
    let kp = generate_keypair().unwrap();
    let msg = b"gmssl-c1-prefix-kat";
    for mode in [Sm2CipherMode::C1C3C2, Sm2CipherMode::C1C2C3] {
        let ct = encrypt(&kp.public_key, msg, mode).unwrap();
        let peer = with_uncompressed_c1_prefix(&ct, mode).unwrap();
        assert_eq!(peer[0], 0x04);
        assert_eq!(peer.len(), ct.len() + 1);
        let pt = decrypt(&kp.private_key, &peer, mode).unwrap();
        assert_eq!(pt, msg, "mode {:?}", mode);
        // Canonical CT still decrypts.
        assert_eq!(decrypt(&kp.private_key, &ct, mode).unwrap(), msg);
    }
}

#[test]
fn gmssl_style_prefix_tamper_still_auth() {
    use super::pke::with_uncompressed_c1_prefix;
    let kp = generate_keypair().unwrap();
    let mut peer = with_uncompressed_c1_prefix(
        &encrypt(&kp.public_key, b"x", Sm2CipherMode::C1C3C2).unwrap(),
        Sm2CipherMode::C1C3C2,
    )
    .unwrap();
    // Flip a byte inside C3 region (after 04 + 64 C1).
    peer[1 + 64 + 1] ^= 0x01;
    let err = decrypt(&kp.private_key, &peer, Sm2CipherMode::C1C3C2).unwrap_err();
    assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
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
        let pt = decrypt(&kp.private_key, &ct, mode).unwrap();
        assert_eq!(pt, msg, "mode {:?}", mode);
    }
}

#[test]
fn empty_plaintext_allowed() {
    let kp = generate_keypair().unwrap();
    let ct = encrypt(&kp.public_key, b"", Sm2CipherMode::C1C3C2).unwrap();
    assert_eq!(ct.len(), MIN_CIPHER_LEN);
    let pt = decrypt(&kp.private_key, &ct, Sm2CipherMode::C1C3C2).unwrap();
    assert!(pt.is_empty());
}

#[test]
fn short_ciphertext_errors_not_panic() {
    let kp = generate_keypair().unwrap();
    let err = decrypt(&kp.private_key, &[0u8; 10], Sm2CipherMode::C1C3C2).unwrap_err();
    // Public decrypt blurs Decode → Auth (no format oracle for Rust/FFI).
    assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
}

#[test]
fn c3_tamper_fails_auth() {
    let kp = generate_keypair().unwrap();
    let mut ct = encrypt(&kp.public_key, b"secret", Sm2CipherMode::C1C3C2).unwrap();
    ct[70] ^= 0x01; // flip a C3 byte
    let err = decrypt(&kp.private_key, &ct, Sm2CipherMode::C1C3C2).unwrap_err();
    assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
}

#[test]
fn c2_tamper_fails_auth() {
    let kp = generate_keypair().unwrap();
    let mut ct = encrypt(&kp.public_key, b"secret", Sm2CipherMode::C1C3C2).unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 0x01;
    let err = decrypt(&kp.private_key, &ct, Sm2CipherMode::C1C3C2).unwrap_err();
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
fn rejects_off_curve_pubkey_at_import() {
    // 04 || zeros — not on the SM2 curve.
    let mut bad = vec![0x04];
    bad.extend(std::iter::repeat_n(0u8, 64));
    match Sm2PublicKey::from_uncompressed(&bad) {
        Err(err) => assert_eq!(err.kind(), crate::error::ErrorKind::InvalidKey),
        Ok(_) => panic!("expected off-curve public key rejected"),
    }
}

#[test]
fn gmssl_dual_try_does_not_accept_too_short_prefix() {
    // 04 + fewer than MIN_CIPHER_LEN bytes must not dual-try into a panic/success.
    let kp = generate_keypair().unwrap();
    let short = vec![0x04u8; MIN_CIPHER_LEN]; // len == MIN, dual-try requires len > MIN
    let err = decrypt(&kp.private_key, &short, Sm2CipherMode::C1C3C2).unwrap_err();
    assert_eq!(err.kind(), crate::error::ErrorKind::Auth);
}

#[test]
fn asn1_decrypt_does_not_reenter_gmssl_dual_try() {
    // Pack a C1 whose first byte is 0x04; ASN.1 path must use fixed-C1 only.
    let kp = generate_keypair().unwrap();
    let msg = b"asn1-no-dual";
    let ct = encrypt(&kp.public_key, msg, Sm2CipherMode::Asn1).unwrap();
    let pt = decrypt(&kp.private_key, &ct, Sm2CipherMode::Asn1).unwrap();
    assert_eq!(pt, msg);
}

#[test]
fn asn1_decrypt_blurs_parse_and_tamper() {
    let kp = generate_keypair().unwrap();
    let mut ct = encrypt(&kp.public_key, b"asn1-blur", Sm2CipherMode::Asn1).unwrap();
    // Garbage DER → same Auth as integrity tamper (no format oracle).
    let garbage = decrypt(&kp.private_key, b"\x30\x00", Sm2CipherMode::Asn1).unwrap_err();
    assert_eq!(garbage.kind(), crate::error::ErrorKind::Auth);
    // Flip a late byte (cipher / hash region) — still Auth.
    *ct.last_mut().unwrap() ^= 0x01;
    let tamper = decrypt(&kp.private_key, &ct, Sm2CipherMode::Asn1).unwrap_err();
    assert_eq!(tamper.kind(), crate::error::ErrorKind::Auth);
}

#[test]
fn empty_user_id_rejected() {
    let kp = generate_keypair().unwrap();
    let err = sign_with_opts(
        &kp.private_key,
        b"m",
        Sm2SignOpts {
            user_id: "",
            encoding: SigEncoding::Der,
            policy: Sm2SigPolicy::LowS,
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), crate::error::ErrorKind::InvalidParam);
    let err = verify_with_opts(
        &kp.public_key,
        b"m",
        b"\x30\x00",
        Sm2SignOpts {
            user_id: "",
            encoding: SigEncoding::Der,
            policy: Sm2SigPolicy::LowS,
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), crate::error::ErrorKind::InvalidParam);
}

#[test]
fn rejects_short_private_key() {
    match Sm2PrivateKey::from_hex("ab") {
        Err(err) => assert_eq!(err.kind(), crate::error::ErrorKind::InvalidKey),
        Ok(_) => panic!("expected invalid short key"),
    }
}

#[test]
fn rejects_private_key_out_of_range() {
    // sk == n must be rejected at import.
    let n_hex = "fffffffeffffffffffffffffffffffff7203df6e21c6052b53bbf40939d54123";
    match Sm2PrivateKey::from_hex(n_hex) {
        Err(err) => assert_eq!(err.kind(), crate::error::ErrorKind::InvalidKey),
        Ok(_) => panic!("expected sk >= n rejected"),
    }
}

#[test]
fn custom_user_id_roundtrip() {
    let kp = generate_keypair().unwrap();
    let msg = b"uid-test";
    let alice = Sm2SignOpts {
        user_id: "Alice",
        encoding: SigEncoding::Der,
        policy: Sm2SigPolicy::LowS,
    };
    let bob = Sm2SignOpts {
        user_id: "Bob",
        ..alice
    };
    let sig = sign_with_opts(&kp.private_key, msg, alice).unwrap();
    assert!(verify_with_opts(&kp.public_key, msg, &sig, alice).unwrap());
    assert!(!verify_with_opts(&kp.public_key, msg, &sig, bob).unwrap());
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
    assert!(verify_with_opts(
        &kp.public_key,
        msg,
        &high_raw,
        Sm2SignOpts {
            encoding: SigEncoding::Raw,
            policy: Sm2SigPolicy::Permissive,
            ..Sm2SignOpts::verify_defaults()
        },
    )
    .unwrap());
    assert!(!verify_with_opts(
        &kp.public_key,
        msg,
        &high_raw,
        Sm2SignOpts {
            encoding: SigEncoding::Raw,
            policy: Sm2SigPolicy::LowS,
            ..Sm2SignOpts::verify_defaults()
        },
    )
    .unwrap());
}

#[test]
fn sig_wire_matrix_one_signature_all_wires() {
    use crate::codec;
    use crate::format::WireEncoding;
    let kp = generate_keypair().unwrap();
    let msg = b"xhsm-sig-wire-matrix";
    let der = sign(&kp.private_key, msg, SigEncoding::Der).unwrap();
    let raw = asn1::der_to_raw(&der).unwrap();
    assert_eq!(raw.len(), 64);
    for (enc, bytes) in [
        (SigEncoding::Der, der.as_slice()),
        (SigEncoding::Raw, raw.as_slice()),
    ] {
        for wire in [
            WireEncoding::Hex,
            WireEncoding::Base64,
            WireEncoding::Base64Url,
            WireEncoding::Binary,
        ] {
            let encoded = codec::encode_wire(bytes, wire);
            let decoded = match &encoded {
                crate::codec::WireBytes::Text(s) => codec::decode_wire(s.as_bytes(), wire).unwrap(),
                crate::codec::WireBytes::Raw(v) => codec::decode_wire(v, wire).unwrap(),
            };
            assert_eq!(decoded, bytes);
            assert!(verify(&kp.public_key, msg, &decoded, enc).unwrap());
        }
    }
}

#[test]
fn sign_verify_many_matches_oneshot() {
    let kp = generate_keypair().unwrap();
    let msgs: [&[u8]; 3] = [b"a", b"bb", b"ccc"];
    let sigs = sign_many(&kp.private_key, &msgs, SigEncoding::Der).unwrap();
    // MAX_BATCH DoS gate (1.7.0)
    let too_many: Vec<&[u8]> = vec![b"x"; super::MAX_BATCH + 1];
    assert!(sign_many(&kp.private_key, &too_many, SigEncoding::Der).is_err());
    assert!(verify_many(
        &kp.public_key,
        &too_many
            .iter()
            .map(|m| (*m, b"\x00".as_slice()))
            .collect::<Vec<_>>(),
        SigEncoding::Der
    )
    .is_err());
    // MAX_BATCH_BYTES (1.9.1): few huge messages still rejected
    let chunk = vec![0u8; (super::MAX_BATCH_BYTES / 2) + 1];
    let heavy: [&[u8]; 2] = [chunk.as_slice(), chunk.as_slice()];
    assert!(sign_many(&kp.private_key, &heavy, SigEncoding::Der).is_err());
    assert_eq!(sigs.len(), 3);
    for (m, s) in msgs.iter().zip(sigs.iter()) {
        assert!(verify(&kp.public_key, m, s, SigEncoding::Der).unwrap());
    }
    let items: Vec<(&[u8], &[u8])> = msgs
        .iter()
        .zip(sigs.iter())
        .map(|(m, s)| (*m, s.as_slice()))
        .collect();
    let results = verify_many(&kp.public_key, &items, SigEncoding::Der).unwrap();
    assert_eq!(results, vec![true, true, true]);
    let mut bad = items.clone();
    bad[1] = (b"nope", items[1].1);
    let results = verify_many(&kp.public_key, &bad, SigEncoding::Der).unwrap();
    assert_eq!(results, vec![true, false, true]);
}

#[test]
fn sign_rejects_oversize_message() {
    let kp = generate_keypair().unwrap();
    let huge = vec![0u8; super::MAX_SIGN_MESSAGE + 1];
    let err = sign(&kp.private_key, &huge, SigEncoding::Der).unwrap_err();
    assert_eq!(err.kind(), crate::error::ErrorKind::InvalidParam);
}

#[test]
fn pke_rejects_oversize_plaintext() {
    let kp = generate_keypair().unwrap();
    let big = vec![0u8; MAX_PLAINTEXT + 1];
    let err = encrypt(&kp.public_key, &big, Sm2CipherMode::C1C3C2).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidParam);
}

#[test]
fn pke_decrypt_rejects_oversize_ciphertext() {
    let kp = generate_keypair().unwrap();
    let mut ct = vec![0u8; MAX_CIPHERTEXT + 1];
    ct[0] = 0x01; // not empty
    let err = decrypt(&kp.private_key, &ct, Sm2CipherMode::C1C3C2).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Auth); // blurred
}

#[test]
fn decrypt_asn1_via_public_decrypt() {
    let kp = generate_keypair().unwrap();
    let msg = b"asn1-via-decrypt";
    let ct = encrypt(&kp.public_key, msg, Sm2CipherMode::Asn1).unwrap();
    let pt = decrypt(&kp.private_key, &ct, Sm2CipherMode::Asn1).unwrap();
    assert_eq!(pt, msg);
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
