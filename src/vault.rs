//! Key scheme for the stored Garmin token: a random data key (DEK) seals the
//! blob; the DEK is wrapped under a KEK derived from the passkey PRF output.

use crate::model::Id;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type Prf = Zeroizing<[u8; 32]>;

/// Data encryption key. Deliberately no Debug/Display/Clone.
pub struct Dek(Zeroizing<[u8; 32]>);

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Sealed {
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
}

const PRF_LABEL: &[u8] = b"archery-journal garmin v1";
const KEK_INFO: &[u8] = b"aj garmin kek v1";
const BLOB_AAD: &[u8] = b"aj garmin blob v1";
const WRAP_AAD: &[u8] = b"aj garmin wrap v1";

pub fn prf_input() -> [u8; 32] {
    Sha256::digest(PRF_LABEL).into()
}

pub fn new_dek() -> Dek {
    Dek(Zeroizing::new(rand::random()))
}

fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Sealed {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let nonce: [u8; 12] = rand::random();
    let ct = cipher
        .encrypt(&Nonce::from(nonce), Payload { msg: plain, aad })
        .expect("AES-GCM encryption of in-memory data cannot fail");
    Sealed { nonce, ct }
}

fn open(key: &[u8; 32], aad: &[u8], s: &Sealed) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    cipher
        .decrypt(&Nonce::from(s.nonce), Payload { msg: &s.ct, aad })
        .ok()
        .map(Zeroizing::new)
}

fn aad(label: &[u8], user: Id, extra: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(label.len() + 16 + extra.len());
    v.extend_from_slice(label);
    v.extend_from_slice(&user.to_be_bytes());
    v.extend_from_slice(extra);
    v
}

fn kek(prf: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, prf)
        .expand(KEK_INFO, &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

pub fn seal_blob(dek: &Dek, user: Id, plain: &[u8]) -> Sealed {
    seal(&dek.0, &aad(BLOB_AAD, user, &[]), plain)
}

pub fn open_blob(dek: &Dek, user: Id, s: &Sealed) -> Option<Zeroizing<Vec<u8>>> {
    open(&dek.0, &aad(BLOB_AAD, user, &[]), s)
}

pub fn wrap_dek(prf: &[u8; 32], user: Id, cred_id: &[u8], dek: &Dek) -> Sealed {
    seal(&kek(prf), &aad(WRAP_AAD, user, cred_id), &*dek.0)
}

pub fn unwrap_dek(prf: &[u8; 32], user: Id, cred_id: &[u8], s: &Sealed) -> Option<Dek> {
    let plain = open(&kek(prf), &aad(WRAP_AAD, user, cred_id), s)?;
    let arr: [u8; 32] = plain.as_slice().try_into().ok()?;
    Some(Dek(Zeroizing::new(arr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_input_is_sha256_of_label() {
        let want: [u8; 32] = Sha256::digest(b"archery-journal garmin v1").into();
        assert_eq!(prf_input(), want);
    }

    #[test]
    fn blob_roundtrip() {
        let d = new_dek();
        let s = seal_blob(&d, 7, b"x");
        assert_eq!(
            open_blob(&d, 7, &s).as_deref().map(|v| v.as_slice()),
            Some(&b"x"[..])
        );
    }

    #[test]
    fn blob_bound_to_user() {
        let d = new_dek();
        assert!(open_blob(&d, 8, &seal_blob(&d, 7, b"x")).is_none());
    }

    #[test]
    fn wrap_roundtrip_and_bindings() {
        let d = new_dek();
        let blob = seal_blob(&d, 7, b"secret");
        let prf = [1u8; 32];
        let w = wrap_dek(&prf, 7, b"cred", &d);
        let d2 = unwrap_dek(&prf, 7, b"cred", &w).unwrap();
        assert_eq!(open_blob(&d2, 7, &blob).unwrap().as_slice(), b"secret");
        assert!(unwrap_dek(&[2u8; 32], 7, b"cred", &w).is_none());
        assert!(unwrap_dek(&prf, 8, b"cred", &w).is_none());
        assert!(unwrap_dek(&prf, 7, b"other", &w).is_none());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let d = new_dek();
        let mut s = seal_blob(&d, 7, b"x");
        s.ct[0] ^= 1;
        assert!(open_blob(&d, 7, &s).is_none());
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Known answers pinning the on-disk format: AAD = label || user (u128
    /// big-endian) || cred_id, and KEK = HKDF-SHA256(salt none, ikm PRF,
    /// info "aj garmin kek v1"). Values computed independently (Python
    /// hmac/hashlib), not from this code.
    #[test]
    fn known_answers() {
        let mut blob = b"aj garmin blob v1".to_vec();
        blob.extend_from_slice(&[0u8; 15]);
        blob.push(1);
        assert_eq!(aad(BLOB_AAD, 1, &[]), blob);
        assert_eq!(
            hex(&aad(BLOB_AAD, 1, &[])),
            "616a206761726d696e20626c6f6220763100000000000000000000000000000001"
        );
        let mut wrap = b"aj garmin wrap v1".to_vec();
        wrap.extend_from_slice(&[0u8; 15]);
        wrap.push(1);
        wrap.push(b'c');
        assert_eq!(aad(WRAP_AAD, 1, b"c"), wrap);
        assert_eq!(
            hex(&aad(WRAP_AAD, 1, b"c")),
            "616a206761726d696e20777261702076310000000000000000000000000000000163"
        );
        assert_eq!(
            hex(&*kek(&[0x11; 32])),
            "f409731042b5227cbd58cfca87c75304f923ebc147ec4414ee858f93b92189bc"
        );
    }

    #[test]
    fn nonces_differ() {
        let d = new_dek();
        assert_ne!(seal_blob(&d, 7, b"x").nonce, seal_blob(&d, 7, b"x").nonce);
    }
}
