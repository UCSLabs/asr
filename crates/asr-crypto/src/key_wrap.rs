// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A key sealed under a 256-bit symmetric wrapping key that the caller holds elsewhere: the operating system's key store, or a credential of the host.
//!
//! ASR does not ask the key store. The product does, and gives the 32 bytes here. This module holds
//! the format, so that no product writes its own.
//!
//! - Every wrap draws a fresh 32-byte salt, and HKDF-SHA-384 makes from it, the wrapping key, the
//!   header and the [`WrapContext`] an AES-256 key and a nonce that seal one message. So the
//!   wrapping key is only ever input to the key derivation, and no nonce repeats under a key.
//! - AES-256-GCM-SIV seals the key. The header, the salt, the context and the caller's associated
//!   data are authenticated.
//! - An unwrap that fails says only that it failed: not whether the wrapping key, the context, the
//!   associated data or the bytes were wrong.
//!
//! What it does not do: it does not say how the wrapping key is kept, and whoever has that key and
//! the wrapped bytes has the key inside. It counts nothing and remembers nothing, so an older
//! wrapped key put back in place of a newer one still opens.
//!
//! Format version 2, byte by byte:
//!
//! ```text
//! magic        4   "ASRK"
//! version      1   2
//! kdf          2   0x0103 HKDF-SHA-384 (asr_crypto::AlgorithmId), big-endian
//! aead         2   0x0002 AES-256-GCM-SIV
//! salt         32  random
//! tag          16  the AES-256-GCM-SIV tag
//! sealed key   n   the key, encrypted: 16 to 8192 bytes
//! ```
//!
//! ```text
//! okm   = HKDF-SHA-384(ikm = wrapping key, salt = salt,
//!                      info = label("symmetric-key-wrap/v1", [header, context]), 44 bytes)
//! key   = okm[0..32], nonce = okm[32..44]
//! aad   = label("symmetric-key-wrap/v1/aad", [header, salt, context, the caller's associated data])
//! ```
//!
//! `header` is the first 9 bytes and `label` is [`crate::kdf::label`]. Version 1 had the same layout under
//! the earlier name in `label`. It is refused, not read.

use asr_core::{Error, ErrorKind, Result};
use zeroize::{Zeroize, Zeroizing};

use crate::AlgorithmId;
pub use crate::wrap_context::WrapContext;
use crate::{aead, kdf, random};

/// Length of a wrapping key.
pub const WRAPPING_KEY_LEN: usize = 32;
/// The version of the format this module writes and the only one it reads.
pub const FORMAT_VERSION: u8 = 2;
/// The magic bytes a wrapped key starts with.
pub const MAGIC: [u8; 4] = *b"ASRK";
/// The shortest key [`wrap`] seals. Nothing shorter is a key.
pub const MIN_KEY_LEN: usize = 16;
/// The longest key [`wrap`] seals: an ML-DSA-87 private key as PKCS#8, seed and expanded, is under
/// 5 KiB. The bound keeps what an unwrap reads from outside small.
pub const MAX_KEY_LEN: usize = 8192;
/// The longest associated data: one [`kdf::label`] part.
pub const MAX_AAD_LEN: usize = 65_535;

const SALT_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + 2 + 2;
/// What a wrapped key adds to the key it seals.
pub const OVERHEAD: usize = HEADER_LEN + SALT_LEN + aead::TAG_LEN;

const KDF_PURPOSE: &str = "symmetric-key-wrap/v1";
const AAD_PURPOSE: &str = "symmetric-key-wrap/v1/aad";

const fn header() -> [u8; HEADER_LEN] {
    let [m0, m1, m2, m3] = MAGIC;
    let [f0, f1] = AlgorithmId::HkdfSha384.code().to_be_bytes();
    let [a0, a1] = AlgorithmId::Aes256GcmSiv.code().to_be_bytes();
    [m0, m1, m2, m3, FORMAT_VERSION, f0, f1, a0, a1]
}

/// Seal `key` under `wrapping_key`, for `context`, binding `aad`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if `wrapping_key` is all zero, which is a placeholder and never a
/// key, `key` is shorter than [`MIN_KEY_LEN`] or longer than [`MAX_KEY_LEN`], or `aad` is longer
/// than [`MAX_AAD_LEN`]; [`ErrorKind::Platform`] if the OS random source fails.
pub fn wrap(
    wrapping_key: &[u8; WRAPPING_KEY_LEN],
    context: WrapContext,
    aad: &[u8],
    key: &[u8],
) -> Result<Vec<u8>> {
    let salt = random::array()?;
    wrap_with(wrapping_key, context, aad, key, &salt)
}

/// [`wrap`] with a given salt: the regression test of the format.
fn wrap_with(
    wrapping_key: &[u8; WRAPPING_KEY_LEN],
    context: WrapContext,
    aad: &[u8],
    key: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Vec<u8>> {
    if !(MIN_KEY_LEN..=MAX_KEY_LEN).contains(&key.len()) {
        return Err(length());
    }
    let header = header();
    let aead_aad = associated_data(&header, salt, context, aad)?;
    let (aead_key, nonce) = derive(wrapping_key, &header, salt, context)?;
    // Only ciphertext is ever written here: `seal_into` reads the key where it stands.
    let mut body = vec![0u8; key.len()];
    let tag = aead::seal_into(&aead_key, &nonce, &aead_aad, key, &mut body)?;
    Ok([&header[..], salt, &tag, &body].concat())
}

/// The length of the key `wrapped` holds, read from its form alone: what the buffer given to
/// [`unwrap_into`] must hold. Nothing is authenticated yet.
///
/// # Errors
///
/// As [`unwrap_into`] for a wrapped key of the wrong form.
pub fn unwrapped_len(wrapped: &[u8]) -> Result<usize> {
    split(wrapped).map(|parts| parts.body.len())
}

/// Open `wrapped` with `wrapping_key`, for `context` and `aad`, into `out`, which must be exactly
/// [`unwrapped_len`] bytes: normally a secret buffer.
///
/// # Errors
///
/// - [`ErrorKind::UnsupportedFormat`] if it does not start with the header of this format.
/// - [`ErrorKind::InvalidArgument`] if it is too short or too long to hold a key of [`MIN_KEY_LEN`]
///   to [`MAX_KEY_LEN`] bytes, `out` is not the length of the key it holds, `wrapping_key` is all
///   zero, or `aad` is longer than [`MAX_AAD_LEN`].
/// - [`ErrorKind::IntegrityFailure`] if it was not wrapped under this key, for this context and with
///   this associated data, or was changed.
///
/// On any error `out` is zeroised.
pub fn unwrap_into(
    wrapping_key: &[u8; WRAPPING_KEY_LEN],
    context: WrapContext,
    aad: &[u8],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let result = unwrap_checked(wrapping_key, context, aad, wrapped, out);
    if result.is_err() {
        out.zeroize();
    }
    result
}

fn unwrap_checked(
    wrapping_key: &[u8; WRAPPING_KEY_LEN],
    context: WrapContext,
    aad: &[u8],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let Parts { salt, tag, body } = split(wrapped)?;
    if out.len() != body.len() {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "unwrap output length",
        ));
    }
    let header = header();
    let aead_aad = associated_data(&header, salt, context, aad)?;
    let (aead_key, nonce) = derive(wrapping_key, &header, salt, context)?;
    out.copy_from_slice(body);
    aead::open_in_place(&aead_key, &nonce, &aead_aad, out, tag)
}

/// What follows the header, which [`split`] has compared.
struct Parts<'a> {
    salt: &'a [u8; SALT_LEN],
    tag: &'a [u8; aead::TAG_LEN],
    body: &'a [u8],
}

fn split(wrapped: &[u8]) -> Result<Parts<'_>> {
    let rest = wrapped
        .strip_prefix(&header())
        .ok_or_else(|| Error::new(ErrorKind::UnsupportedFormat, "wrapped key format"))?;
    let (salt, rest) = rest.split_first_chunk().ok_or_else(length)?;
    let (tag, body) = rest.split_first_chunk().ok_or_else(length)?;
    if !(MIN_KEY_LEN..=MAX_KEY_LEN).contains(&body.len()) {
        return Err(length());
    }
    Ok(Parts { salt, tag, body })
}

fn length() -> Error {
    Error::new(ErrorKind::InvalidArgument, "wrapped key length")
}

fn associated_data(
    header: &[u8],
    salt: &[u8],
    context: WrapContext,
    aad: &[u8],
) -> Result<Vec<u8>> {
    kdf::label(AAD_PURPOSE, &[header, salt, context.as_bytes(), aad])
}

/// The AES-256 key and the nonce of one wrap.
fn derive(
    wrapping_key: &[u8; WRAPPING_KEY_LEN],
    header: &[u8],
    salt: &[u8],
    context: WrapContext,
) -> Result<(Zeroizing<[u8; aead::KEY_LEN]>, aead::Nonce)> {
    if crate::hash::ct_eq(wrapping_key, &[0u8; WRAPPING_KEY_LEN]) {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "wrapping key is all zero",
        ));
    }
    let info = kdf::label(KDF_PURPOSE, &[header, context.as_bytes()])?;
    let mut okm = Zeroizing::new([0u8; aead::KEY_LEN + aead::NONCE_LEN]);
    kdf::hkdf_sha384(wrapping_key, salt, &info, okm.as_mut_slice())?;
    let (k, n) = okm.split_at(aead::KEY_LEN);
    let mut key = Zeroizing::new([0u8; aead::KEY_LEN]);
    key.copy_from_slice(k);
    let nonce = n
        .try_into()
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "wrap nonce"))?;
    Ok((key, aead::Nonce::from_bytes(nonce)))
}

/// A round trip, and a changed tag, another wrapping key, another context and other associated data
/// refused. The primitives have known answers of their own in [`crate::self_test`].
pub(crate) fn self_test() -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let (wrapping, other) = ([0x5a; WRAPPING_KEY_LEN], [0x5b; WRAPPING_KEY_LEN]);
    let key = [0xc3u8; 32];
    let good = WrapContext::SELF_TEST;
    let wrapped = wrap(&wrapping, good, b"self-test", &key)?;
    let mut changed = wrapped.clone();
    *changed.get_mut(HEADER_LEN + SALT_LEN).ok_or_else(fail)? ^= 1;
    let mut out = [0u8; 32];
    unwrap_into(&wrapping, good, b"self-test", &wrapped, &mut out)?;
    if out != key {
        return Err(fail());
    }
    for (wrapping, context, aad, wrapped) in [
        (&wrapping, good, b"self-test", &changed),
        (&other, good, b"self-test", &wrapped),
        (
            &wrapping,
            WrapContext::SELF_TEST_OTHER,
            b"self-test",
            &wrapped,
        ),
        (&wrapping, good, b"self-tesu", &wrapped),
    ] {
        if unwrap_into(wrapping, context, aad, wrapped, &mut out).is_ok() || out != [0u8; 32] {
            return Err(fail());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; WRAPPING_KEY_LEN] = [0x11; WRAPPING_KEY_LEN];

    fn open(wrapping: &[u8; 32], aad: &[u8], wrapped: &[u8], len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0xa5; len];
        let result = unwrap_into(wrapping, WrapContext::TEST, aad, wrapped, &mut out);
        if result.is_err() {
            assert!(out.iter().all(|b| *b == 0), "the output was not wiped");
        }
        result.map(|()| out)
    }

    /// The bytes of format version 2, made once by an independent implementation of the module's
    /// text (Python's `hmac` for HKDF and OpenSSL's AES-256-GCM-SIV): a change of the format is a
    /// new version, never an edit here.
    #[test]
    fn format_version_2_does_not_change() {
        let expected = vector(include_str!("vectors/key_wrap_v2.txt"));
        let key: Vec<u8> = (0..54).collect();
        let salt = [0x22; SALT_LEN];
        let made = wrap_with(&KEY, WrapContext::TEST, b"device-0001", &key, &salt).unwrap();
        assert_eq!(made, expected);
        assert_eq!(open(&KEY, b"device-0001", &expected, 54).unwrap(), key);
    }

    fn vector(file: &str) -> Vec<u8> {
        let digits: String = file.lines().filter(|l| !l.starts_with('#')).collect();
        crate::decode_hex(&digits).unwrap()
    }

    #[test]
    fn format_version_1_is_refused_on_purpose() {
        let mut old = vector(include_str!("vectors/key_wrap_v1.txt"));
        assert_eq!(old[4], 1);
        let refused = |old: &[u8]| open(&KEY, b"device-0001", old, 54).unwrap_err().kind();
        assert_eq!(refused(&old), ErrorKind::UnsupportedFormat);
        // Called version 2, it still does not open: its key came from another label.
        old[4] = FORMAT_VERSION;
        assert_eq!(refused(&old), ErrorKind::IntegrityFailure);
    }

    #[test]
    fn every_changed_byte_is_refused() {
        let wrapped = wrap(&KEY, WrapContext::TEST, b"a", &[7; 32]).unwrap();
        assert_eq!(open(&KEY, b"a", &wrapped, 32).unwrap(), [7; 32]);
        for at in 0..wrapped.len() {
            let mut changed = wrapped.clone();
            changed[at] ^= 1;
            let error = open(&KEY, b"a", &changed, 32).unwrap_err().kind();
            let expected = if at < HEADER_LEN {
                ErrorKind::UnsupportedFormat
            } else {
                ErrorKind::IntegrityFailure
            };
            assert_eq!(error, expected, "byte {at}");
        }
        for len in 0..wrapped.len() {
            assert!(open(&KEY, b"a", &wrapped[..len], 32).is_err(), "{len}");
        }
    }

    #[test]
    fn another_key_context_or_data_does_not_open_it() {
        let wrapped = wrap(&KEY, WrapContext::TEST, b"a", &[7; 32]).unwrap();
        let integrity =
            |r: Result<Vec<u8>>| assert_eq!(r.unwrap_err().kind(), ErrorKind::IntegrityFailure);
        integrity(open(&[0x12; 32], b"a", &wrapped, 32));
        integrity(open(&KEY, b"b", &wrapped, 32));
        let other = wrap(&KEY, WrapContext::SELF_TEST, b"a", &[7; 32]).unwrap();
        integrity(open(&KEY, b"a", &other, 32));
    }

    #[test]
    fn the_lengths_are_bounded_and_a_zero_wrapping_key_is_refused() {
        for (len, good) in [
            (0, false),
            (MIN_KEY_LEN - 1, false),
            (MIN_KEY_LEN, true),
            (MAX_KEY_LEN, true),
            (MAX_KEY_LEN + 1, false),
        ] {
            let made = wrap(&KEY, WrapContext::TEST, b"", &vec![7; len]);
            assert_eq!(made.is_ok(), good, "{len}");
            if let Ok(made) = made {
                assert_eq!(made.len(), len + OVERHEAD);
                assert_eq!(unwrapped_len(&made).unwrap(), len);
                assert!(open(&KEY, b"", &made, len + 1).is_err());
            }
        }
        let long = [
            &header()[..],
            &vec![0; SALT_LEN + aead::TAG_LEN + MAX_KEY_LEN + 1],
        ]
        .concat();
        assert!(unwrapped_len(&long).is_err());
        assert!(wrap(&[0; 32], WrapContext::TEST, b"", &[7; 32]).is_err());
        let wrapped = wrap(&KEY, WrapContext::TEST, b"", &[7; 32]).unwrap();
        assert!(open(&[0; 32], b"", &wrapped, 32).is_err());
    }

    #[test]
    fn two_wraps_of_one_key_share_nothing_after_the_header() {
        let one = wrap(&KEY, WrapContext::TEST, b"", &[7; 32]).unwrap();
        let two = wrap(&KEY, WrapContext::TEST, b"", &[7; 32]).unwrap();
        assert_ne!(one[HEADER_LEN..][..SALT_LEN], two[HEADER_LEN..][..SALT_LEN]);
        assert_ne!(one[OVERHEAD..], two[OVERHEAD..]);
    }

    #[test]
    fn the_self_test_passes() {
        self_test().unwrap();
    }
}
