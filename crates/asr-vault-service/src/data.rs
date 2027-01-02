// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Data sealed under a key that never leaves the vault, format version 2 (version 1 had the
//! same layout under the earlier name in `label`; it is refused, not read):
//!
//! ```text
//! magic        4   "ASRD"
//! version      1   2
//! kdf          2   0x0103 HKDF-SHA-384 (asr_crypto::AlgorithmId), big-endian
//! aead         2   0x0002 AES-256-GCM-SIV
//! salt         32  random
//! tag          16  the AES-256-GCM-SIV tag
//! data         n   encrypted
//! ```
//!
//! ```text
//! okm   = HKDF-SHA-384(ikm = the key, salt = salt, info = label("vault-data/v1", [header, purpose]), 44 bytes)
//! key   = okm[0..32], nonce = okm[32..44]
//! aad   = label("vault-data/v1/aad", [header, salt, purpose, the caller's label])
//! ```
//!
//! It is the construction of `asr_crypto::key_wrap`, for data. Each message has an AES key
//! of its own, so how many one vault key seals has no limit that matters.

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::{AlgorithmId, aead, kdf, random};
use asr_vault_protocol::frame::SEAL_OVERHEAD;
use zeroize::Zeroizing;

pub(crate) const KEY_LEN: usize = 32;
const HEADER_LEN: usize = 9;
const SALT_LEN: usize = 32;
/// What comes before the encrypted data.
pub(crate) type Head = [u8; SEAL_OVERHEAD];

const fn header() -> [u8; HEADER_LEN] {
    let [f0, f1] = AlgorithmId::HkdfSha384.code().to_be_bytes();
    let [a0, a1] = AlgorithmId::Aes256GcmSiv.code().to_be_bytes();
    [b'A', b'S', b'R', b'D', 2, f0, f1, a0, a1]
}

struct Derived {
    key: Zeroizing<[u8; aead::KEY_LEN]>,
    nonce: aead::Nonce,
    aad: Vec<u8>,
}

fn derive(
    key: &[u8; KEY_LEN],
    purpose: &[u8],
    label: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Derived> {
    let failed = || Error::new(ErrorKind::CryptoFailure, "vault data key");
    let header = header();
    let info = kdf::label("vault-data/v1", &[&header, purpose])?;
    let mut okm = Zeroizing::new([0u8; aead::KEY_LEN + aead::NONCE_LEN]);
    kdf::hkdf_sha384(key, salt, &info, okm.as_mut_slice())?;
    let (k, n) = okm.split_at(aead::KEY_LEN);
    let mut key = Zeroizing::new([0u8; aead::KEY_LEN]);
    key.copy_from_slice(k);
    Ok(Derived {
        key,
        nonce: aead::Nonce::from_bytes(n.try_into().map_err(|_| failed())?),
        aad: kdf::label("vault-data/v1/aad", &[&header, salt, purpose, label])?,
    })
}

/// Seal `data`: the head, then the encrypted data.
pub(crate) fn seal(
    key: &[u8; KEY_LEN],
    purpose: &[u8],
    label: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    seal_with(key, purpose, label, data, &random::array()?)
}

fn seal_with(
    key: &[u8; KEY_LEN],
    purpose: &[u8],
    label: &[u8],
    data: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Vec<u8>> {
    let derived = derive(key, purpose, label, salt)?;
    let mut body = vec![0; data.len()];
    let tag = aead::seal_into(&derived.key, &derived.nonce, &derived.aad, data, &mut body)?;
    Ok([&header()[..], salt, &tag, &body].concat())
}

/// Open `data` where it stands: a secret buffer. On an error nothing of it is left.
pub(crate) fn open(
    key: &[u8; KEY_LEN],
    purpose: &[u8],
    label: &[u8],
    head: &Head,
    data: &mut [u8],
) -> Result<()> {
    let form = || Error::new(ErrorKind::UnsupportedFormat, "sealed data format");
    let rest = head.strip_prefix(&header()).ok_or_else(form)?;
    let (salt, rest) = rest.split_first_chunk().ok_or_else(form)?;
    let tag = rest.try_into().map_err(|_| form())?;
    let derived = derive(key, purpose, label, salt)?;
    aead::open_in_place(&derived.key, &derived.nonce, &derived.aad, data, tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [0x11; KEY_LEN];

    fn opened(key: &[u8; 32], purpose: &[u8], label: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let (head, data) = sealed.split_first_chunk().unwrap();
        let mut data = data.to_vec();
        let result = open(key, purpose, label, head, &mut data);
        result.map(|()| data)
    }

    /// The bytes of format version 2, made once by an independent implementation of the module's text
    /// (`vectors/data_v2.py`): a change of the format is a new version, never an edit here.
    #[test]
    fn format_version_2_does_not_change() {
        let expected = vector(include_str!("vectors/data_v2.txt"));
        let data: Vec<u8> = (0..54).collect();
        let made = seal_with(&KEY, b"example/data/v1", b"row 7", &data, &[0x22; 32]).unwrap();
        assert_eq!(made, expected);
        let opened = opened(&KEY, b"example/data/v1", b"row 7", &expected).unwrap();
        assert_eq!(opened, data);
    }

    fn vector(file: &str) -> Vec<u8> {
        let digits: String = file.lines().filter(|l| !l.starts_with('#')).collect();
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn format_version_1_is_refused_on_purpose() {
        let mut old = vector(include_str!("vectors/data_v1.txt"));
        assert_eq!(old[4], 1);
        assert!(opened(&KEY, b"example/data/v1", b"row 7", &old).is_err());
        // Called version 2, it still does not open: its key came from another label.
        old[4] = 2;
        assert!(opened(&KEY, b"example/data/v1", b"row 7", &old).is_err());
    }

    #[test]
    fn a_changed_byte_key_purpose_or_label_does_not_open_it() {
        let sealed = seal(&KEY, b"p", b"l", b"some data").unwrap();
        assert_eq!(sealed.len(), 9 + SEAL_OVERHEAD);
        assert_eq!(opened(&KEY, b"p", b"l", &sealed).unwrap(), b"some data");
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(opened(&KEY, b"p", b"l", &changed).is_err(), "{at}");
        }
        assert!(opened(&[0x12; 32], b"p", b"l", &sealed).is_err());
        assert!(opened(&KEY, b"q", b"l", &sealed).is_err());
        assert!(opened(&KEY, b"p", b"m", &sealed).is_err());
        // The same bytes, divided in another way.
        assert!(opened(&KEY, b"pl", b"", &sealed).is_err());
        let again = seal(&KEY, b"p", b"l", b"some data").unwrap();
        assert_ne!(sealed[9..41], again[9..41], "a new salt each time");
    }
}
