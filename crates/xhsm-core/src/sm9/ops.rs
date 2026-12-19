//! SM9 keygen / extract / sign / verify / encrypt / decrypt.

use rand_core::OsRng;

use crate::error::{Error, Result};
use crate::sm9::keys::{
    Sm9EncMasterPublicKey, Sm9MasterPrivateKey, Sm9SignMasterPublicKey, Sm9UserEncPrivateKey,
    Sm9UserSignPrivateKey,
};
use crate::sm9::{map_libsmx, map_libsmx_decrypt, require_nonempty_id};

/// Encoded signature length: `h` (32) || `S` (65).
pub const SIGNATURE_LEN: usize = 32 + 65;

/// Sign-role master key pair from KGC.
pub struct SignMasterKeyPair {
    pub private_key: Sm9MasterPrivateKey,
    pub public_key: Sm9SignMasterPublicKey,
}

/// Encryption-role master key pair from KGC.
pub struct EncMasterKeyPair {
    pub private_key: Sm9MasterPrivateKey,
    pub public_key: Sm9EncMasterPublicKey,
}

/// Generate SM9 signature master key pair (in-memory).
pub fn generate_sign_master_keypair() -> SignMasterKeyPair {
    let (sk, pk) = libsmx::sm9::generate_sign_master_keypair(&mut OsRng);
    SignMasterKeyPair {
        private_key: Sm9MasterPrivateKey::from_libsmx(&sk),
        public_key: Sm9SignMasterPublicKey::from_libsmx(&pk),
    }
}

/// Generate SM9 encryption master key pair (in-memory).
pub fn generate_enc_master_keypair() -> EncMasterKeyPair {
    let (sk, pk) = libsmx::sm9::generate_enc_master_keypair(&mut OsRng);
    EncMasterKeyPair {
        private_key: Sm9MasterPrivateKey::from_libsmx(&sk),
        public_key: Sm9EncMasterPublicKey::from_libsmx(&pk),
    }
}

/// Extract user signing private key for `id`.
pub fn extract_sign_user_key(
    master: &Sm9MasterPrivateKey,
    id: &[u8],
) -> Result<Sm9UserSignPrivateKey> {
    require_nonempty_id(id)?;
    let msk = master.to_libsmx()?;
    let usk = libsmx::sm9::generate_sign_user_key(&msk, id).map_err(map_libsmx)?;
    Ok(Sm9UserSignPrivateKey::from_libsmx(&usk))
}

/// Extract user encryption private key for `id`.
pub fn extract_enc_user_key(
    master: &Sm9MasterPrivateKey,
    id: &[u8],
) -> Result<Sm9UserEncPrivateKey> {
    require_nonempty_id(id)?;
    let msk = master.to_libsmx()?;
    let usk = libsmx::sm9::generate_enc_user_key(&msk, id).map_err(map_libsmx)?;
    Ok(Sm9UserEncPrivateKey::from_libsmx(&usk))
}

/// Sign `msg` with user signing key + sign master public key.
///
/// Returns raw `h||S` (97 bytes).
pub fn sign(
    user_sk: &Sm9UserSignPrivateKey,
    master_pk: &Sm9SignMasterPublicKey,
    msg: &[u8],
) -> Result<Vec<u8>> {
    let da = user_sk.to_libsmx()?;
    let mpk = master_pk.to_libsmx()?;
    let (h, s) = libsmx::sm9::sm9_sign(msg, &da, &mpk, &mut OsRng).map_err(map_libsmx)?;
    let mut out = Vec::with_capacity(SIGNATURE_LEN);
    out.extend_from_slice(&h);
    out.extend_from_slice(&s);
    Ok(out)
}

/// Verify SM9 signature for identity `id`.
///
/// Invalid / mismatched signature → `Ok(false)`. Malformed length → error.
pub fn verify(
    master_pk: &Sm9SignMasterPublicKey,
    id: &[u8],
    msg: &[u8],
    signature: &[u8],
) -> Result<bool> {
    require_nonempty_id(id)?;
    if signature.len() != SIGNATURE_LEN {
        return Err(crate::error::Error::invalid_format(
            "SM9 signature must be 97 bytes",
        ));
    }
    let mut h = [0u8; 32];
    let mut s = [0u8; 65];
    h.copy_from_slice(&signature[..32]);
    s.copy_from_slice(&signature[32..]);
    let mpk = master_pk.to_libsmx()?;
    match libsmx::sm9::sm9_verify(msg, &h, &s, id, &mpk) {
        Ok(()) => Ok(true),
        Err(libsmx::error::Error::Sm9VerifyFailed)
        | Err(libsmx::error::Error::InvalidSignature)
        | Err(libsmx::error::Error::VerifyFailed) => Ok(false),
        Err(e) => Err(map_libsmx(e)),
    }
}

/// Max plaintext / C2 for SM9-PKE (same DoS bound as SM2-PKE).
pub const MAX_PLAINTEXT: usize = 1 << 20; // 1 MiB
/// Max ciphertext (C1 128 + C3 32 + C2 + slack).
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 128 + 32 + 64;

/// Encrypt `plaintext` to identity `id` under encryption master public key.
///
/// Ciphertext layout: `C1(128) || C3(32) || C2(*)`.
pub fn encrypt(master_pk: &Sm9EncMasterPublicKey, id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    require_nonempty_id(id)?;
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::invalid_param("SM9 plaintext exceeds MAX_PLAINTEXT"));
    }
    let mpk = master_pk.to_libsmx()?;
    libsmx::sm9::sm9_encrypt(id, plaintext, &mpk, &mut OsRng).map_err(map_libsmx)
}

/// Decrypt SM9 ciphertext for identity `id`.
///
/// Attacker-influenced failures (short CT, off-curve C1, MAC) blur to [`ErrorKind::Auth`]
/// via [`crate::error::Error::blur_decrypt`] (same contract as SM2-PKE / SM4).
/// Empty `id` and unusable user key remain precise `InvalidParam` / `InvalidKey`.
pub fn decrypt(user_sk: &Sm9UserEncPrivateKey, id: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    require_nonempty_id(id)?;
    if ciphertext.len() > MAX_CIPHERTEXT {
        return Err(Error::auth("decrypt failed"));
    }
    let de = user_sk.to_libsmx()?;
    libsmx::sm9::sm9_decrypt(id, ciphertext, &de)
        .map_err(map_libsmx_decrypt)
        .map_err(Error::blur_decrypt)
}
