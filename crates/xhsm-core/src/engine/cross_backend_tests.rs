//! Cross-checks between Default (libsm) and RustCrypto SM2 engines.
#![cfg(all(test, feature = "engine-rustcrypto"))]

use crate::engine::{
    DefaultSm2Engine, RustCryptoSm2Engine, Sm2EncryptOpts, Sm2Engine, Sm2SignOpts,
};
use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};

#[test]
fn libsm_sig_verifies_on_rustcrypto() {
    let lib = DefaultSm2Engine;
    let rc = RustCryptoSm2Engine;
    let kp = lib.generate_keypair().unwrap();
    let msg = b"cross-backend-sign";
    let opts = Sm2SignOpts {
        encoding: SigEncoding::Der,
        policy: Sm2SigPolicy::LowS,
        ..Sm2SignOpts::sign_defaults()
    };
    let sig = lib.sign_with_opts(&kp.private_key, msg, opts).unwrap();
    assert!(rc
        .verify_with_opts(&kp.public_key, msg, &sig, opts)
        .unwrap());
}

#[test]
fn rustcrypto_sig_verifies_on_libsm() {
    let lib = DefaultSm2Engine;
    let rc = RustCryptoSm2Engine;
    let kp = rc.generate_keypair().unwrap();
    let msg = b"cross-backend-sign-rc";
    let opts = Sm2SignOpts {
        encoding: SigEncoding::Raw,
        policy: Sm2SigPolicy::LowS,
        ..Sm2SignOpts::sign_defaults()
    };
    let sig = rc.sign_with_opts(&kp.private_key, msg, opts).unwrap();
    assert_eq!(sig.len(), 64);
    assert!(lib
        .verify_with_opts(&kp.public_key, msg, &sig, opts)
        .unwrap());
}

#[test]
fn rustcrypto_pke_decrypt_on_libsm_wire() {
    let lib = DefaultSm2Engine;
    let rc = RustCryptoSm2Engine;
    let kp = lib.generate_keypair().unwrap();
    let pt = b"cross-pke";
    let ct = rc
        .encrypt_with_opts(
            &kp.public_key,
            pt,
            Sm2EncryptOpts {
                mode: Sm2CipherMode::C1C3C2,
                uncompressed_c1_prefix: false,
            },
        )
        .unwrap();
    assert_ne!(ct.first(), Some(&0x04));
    let out = lib
        .decrypt_with_opts(
            &kp.private_key,
            &ct,
            Sm2EncryptOpts {
                mode: Sm2CipherMode::C1C3C2,
                uncompressed_c1_prefix: false,
            },
        )
        .unwrap();
    assert_eq!(out, pt);
}

#[test]
fn libsm_pke_decrypt_on_rustcrypto() {
    let lib = DefaultSm2Engine;
    let rc = RustCryptoSm2Engine;
    let kp = rc.generate_keypair().unwrap();
    let pt = b"cross-pke-lib";
    let ct = lib
        .encrypt_with_opts(&kp.public_key, pt, Sm2EncryptOpts::default())
        .unwrap();
    let out = rc
        .decrypt_with_opts(
            &kp.private_key,
            &ct,
            Sm2EncryptOpts {
                mode: Sm2CipherMode::C1C3C2,
                uncompressed_c1_prefix: false,
            },
        )
        .unwrap();
    assert_eq!(out, pt);
}

#[test]
fn cross_pke_c1c2c3_both_directions() {
    let lib = DefaultSm2Engine;
    let rc = RustCryptoSm2Engine;
    let opts = Sm2EncryptOpts {
        mode: Sm2CipherMode::C1C2C3,
        uncompressed_c1_prefix: false,
    };
    let pt = b"cross-c1c2c3";
    let kp_lib = lib.generate_keypair().unwrap();
    let ct = rc.encrypt_with_opts(&kp_lib.public_key, pt, opts).unwrap();
    assert_eq!(
        lib.decrypt_with_opts(&kp_lib.private_key, &ct, opts)
            .unwrap(),
        pt
    );
    let kp_rc = rc.generate_keypair().unwrap();
    let ct = lib.encrypt_with_opts(&kp_rc.public_key, pt, opts).unwrap();
    assert_eq!(
        rc.decrypt_with_opts(&kp_rc.private_key, &ct, opts).unwrap(),
        pt
    );
}

#[test]
fn cross_pke_asn1_both_directions() {
    let lib = DefaultSm2Engine;
    let rc = RustCryptoSm2Engine;
    let opts = Sm2EncryptOpts {
        mode: Sm2CipherMode::Asn1,
        uncompressed_c1_prefix: false,
    };
    let pt = b"cross-asn1";
    let kp_lib = lib.generate_keypair().unwrap();
    let ct = rc.encrypt_with_opts(&kp_lib.public_key, pt, opts).unwrap();
    assert_eq!(
        lib.decrypt_with_opts(&kp_lib.private_key, &ct, opts)
            .unwrap(),
        pt
    );
    let kp_rc = rc.generate_keypair().unwrap();
    let ct = lib.encrypt_with_opts(&kp_rc.public_key, pt, opts).unwrap();
    assert_eq!(
        rc.decrypt_with_opts(&kp_rc.private_key, &ct, opts).unwrap(),
        pt
    );
}

#[test]
fn cross_pke_gmssl_c1_prefix_both_directions() {
    let lib = DefaultSm2Engine;
    let rc = RustCryptoSm2Engine;
    let opts = Sm2EncryptOpts {
        mode: Sm2CipherMode::C1C3C2,
        uncompressed_c1_prefix: true,
    };
    let pt = b"cross-gmssl-04";
    let kp_lib = lib.generate_keypair().unwrap();
    let ct = rc.encrypt_with_opts(&kp_lib.public_key, pt, opts).unwrap();
    assert_eq!(ct.first(), Some(&0x04));
    assert_eq!(
        lib.decrypt_with_opts(&kp_lib.private_key, &ct, opts)
            .unwrap(),
        pt
    );
    let kp_rc = rc.generate_keypair().unwrap();
    let ct = lib.encrypt_with_opts(&kp_rc.public_key, pt, opts).unwrap();
    assert_eq!(ct.first(), Some(&0x04));
    assert_eq!(
        rc.decrypt_with_opts(&kp_rc.private_key, &ct, opts).unwrap(),
        pt
    );
}
