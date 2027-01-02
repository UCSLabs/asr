// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! AES-256-GCM-SIV (RFC 8452), with detached tags: in place, or from one buffer into another.
//!
//! The plaintext is read where the caller holds it, so it can live in a locked secret buffer, and
//! no function here copies it to the heap. [`seal_into`] writes only ciphertext to its output, so
//! an output in ordinary memory never holds plaintext. The one exception is the
//! primitive's own stack, in either form: `cipher` 0.5.2 copies the last partial 16-byte block of
//! a message to a stack block, and `inout` reads each whole block into stack temporaries as it
//! XORs it. Nothing wipes those (`docs/known-limitations.md`).
//!
//! **Why GCM-SIV.** It is a nonce-misuse-resistant mode. If a nonce
//! repeats under one key, AES-GCM leaks the XOR of the two plaintexts and its authentication key,
//! so messages can be forged under that key; AES-GCM-SIV leaks only that the same plaintext, with
//! the same associated data, was sealed twice (RFC 8452 section 9): the keystream starts from the
//! tag, which depends on the plaintext and the associated data. A vault used without a counter
//! store counts its wraps in memory, and anyone who can write the store can lower the count
//! (`docs/known-limitations.md`), so a mode that survives a repeat is the right one.
//!
//! **Nonces and limits.** ASR uses a fresh random 96-bit nonce for every message
//! ([`Nonce::random`]), as RFC 8452 recommends, and refuses a message longer than
//! [`MAX_MESSAGE_LEN`] or associated data longer than [`MAX_AAD_LEN`] (2^36 bytes each, the RFC's
//! limits). RFC 8452 section 9 also bounds random nonces under one key: up to 2^32 messages of at
//! most 8 GiB each (or 2^64 messages of at most 128 KiB), for an advantage of at most 2^-32. This
//! module does not enforce that bound, because it does not know how many messages a key seals; its
//! callers keep within it. Every stored object has its own data key, used for one message, so no
//! nonce can repeat under it, whatever its size. A vault key seals only 32-byte data keys, and
//! `asr-secrets` bounds its wraps by count; that count is a limit on exposure, not the only guard
//! against a repeat.
//!
//! **No unauthenticated plaintext.** GCM-SIV decrypts first and checks the tag after, so during an
//! open the buffer briefly holds plaintext that has not been authenticated. On a bad tag,
//! `aes-gcm-siv` 0.12.1 encrypts the buffer back to the ciphertext before it returns, and
//! [`open_in_place`] then zeroises it anyway, so a caller never sees that plaintext whatever the
//! primitive does (RFC 8452 section 9: "MUST NOT release unauthenticated plaintext").

use aes_gcm_siv::aead::AeadInOut;
use aes_gcm_siv::aead::inout::InOutBuf;
use aes_gcm_siv::{A_MAX, Aes256GcmSiv, KeyInit, P_MAX};
use asr_core::{Error, ErrorKind, Result};
use zeroize::Zeroize;

/// AES-256 key length.
pub const KEY_LEN: usize = 32;
/// GCM-SIV nonce length.
pub const NONCE_LEN: usize = 12;
/// GCM-SIV tag length.
pub const TAG_LEN: usize = 16;
/// The longest message RFC 8452 allows: 2^36 bytes.
pub const MAX_MESSAGE_LEN: u64 = P_MAX;
/// The longest associated data RFC 8452 allows: 2^36 bytes.
pub const MAX_AAD_LEN: u64 = A_MAX;

/// A 96-bit GCM-SIV nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    /// A fresh random nonce from the OS.
    ///
    /// # Errors
    ///
    /// If the OS random source fails.
    pub fn random() -> Result<Self> {
        crate::random::array().map(Self)
    }

    /// A nonce read from storage.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// The nonce's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

fn cipher(key: &[u8; KEY_LEN]) -> Result<Aes256GcmSiv> {
    // `new_from_slice` copies the key into the cipher's own key schedule, which the `aes` crate
    // zeroises on drop (its `zeroize` feature, switched on in the workspace manifest); no copy is
    // left on our side. That holds only while the `aes` and `polyval` that `aes-gcm-siv` uses are
    // the two the manifest names. A split graph (an `aes-gcm-siv` bump onto another `aes` or
    // `polyval` line) fails `cargo deny check bans`, because `deny.toml` sets
    // `multiple-versions = "deny"` and skips neither crate.
    Aes256GcmSiv::new_from_slice(key)
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "aes-256-gcm-siv key"))
}

/// Refuse a message or associated data longer than RFC 8452 allows, naming which one.
fn check_len(message: usize, aad: usize) -> Result<()> {
    let too_long = |len: usize, max: u64| u64::try_from(len).map_or(true, |l| l > max);
    if too_long(message, MAX_MESSAGE_LEN) {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "aes-256-gcm-siv message too long",
        ));
    }
    if too_long(aad, MAX_AAD_LEN) {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "aes-256-gcm-siv aad too long",
        ));
    }
    Ok(())
}

/// Encrypt `buffer` in place and return the tag. `aad` is authenticated, not encrypted.
///
/// # Errors
///
/// [`ErrorKind::ResourceLimit`] if the message or the associated data is longer than RFC 8452
/// allows.
pub fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    check_len(buffer.len(), aad.len())?;
    let tag = cipher(key)?
        .encrypt_inout_detached(&nonce.0.into(), aad, buffer.into())
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "aes-256-gcm-siv seal"))?;
    Ok(tag.into())
}

/// Encrypt `plaintext` into `out`, which must be as long, and return the tag. `aad` is
/// authenticated, not encrypted. The plaintext is read where it stands and never written to
/// `out`: only ciphertext is. Use it to seal a secret held in locked memory into an output that is
/// not.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if `out` is not as long as `plaintext`;
/// [`ErrorKind::ResourceLimit`] if the message or the associated data is longer than RFC 8452
/// allows. On any error `out` is zeroised.
pub fn seal_into(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    let sealed = seal_into_unwiped(key, nonce, aad, plaintext, out);
    if sealed.is_err() {
        out.zeroize();
    }
    sealed
}

fn seal_into_unwiped(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    check_len(plaintext.len(), aad.len())?;
    let buffer = InOutBuf::new(plaintext, out).map_err(|_| {
        Error::new(
            ErrorKind::InvalidArgument,
            "aes-256-gcm-siv output length differs from the plaintext's",
        )
    })?;
    let tag = cipher(key)?
        .encrypt_inout_detached(&nonce.0.into(), aad, buffer)
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "aes-256-gcm-siv seal"))?;
    Ok(tag.into())
}

/// Check the tag and decrypt `buffer` in place. GCM-SIV decrypts before it can check the tag, so
/// during a failed open the buffer holds plaintext that did not authenticate. The primitive
/// (`aes-gcm-siv` 0.12.1) encrypts it back to the ciphertext before it returns; ASR does not rely
/// on that and zeroises the buffer, so no unauthenticated plaintext can ever be read from it
/// (INV-004). Keep the wipe even for a caller that wants the ciphertext back. A message or
/// associated data over the RFC 8452 limit is refused before any decryption and leaves the buffer
/// as it was (the ciphertext, never plaintext).
///
/// # Errors
///
/// [`ErrorKind::IntegrityFailure`] if the tag, the key, the nonce, the AAD or the ciphertext is
/// wrong (the buffer is zeroised). [`ErrorKind::ResourceLimit`] if the message or the associated
/// data is longer than RFC 8452 allows (the buffer is untouched).
pub fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    check_len(buffer.len(), aad.len())?;
    let result =
        cipher(key)?.decrypt_inout_detached(&nonce.0.into(), aad, buffer.into(), &(*tag).into());
    if result.is_err() {
        buffer.zeroize();
        return Err(Error::new(
            ErrorKind::IntegrityFailure,
            "aes-256-gcm-siv open",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc_8452_vectors_seal_and_open() {
        // Every AES-256 vector of RFC 8452 appendix C.2 (24) and the two counter-wrap tests of
        // C.3 (see the next test). The file is read by the self-test's parser, and its count is
        // the self-test's, so the two cannot drift apart.
        let vectors = crate::rfc8452_vectors(crate::RFC8452_AES256GCMSIV).unwrap();
        assert_eq!(vectors.len(), crate::RFC8452_VECTORS);
        for v in &vectors {
            let mut buffer = v.plaintext.clone();
            let tag = seal_in_place(&v.key, &v.nonce, &v.aad, &mut buffer).unwrap();
            assert_eq!(buffer, v.ciphertext, "{}: ciphertext", v.name);
            assert_eq!(tag, v.tag, "{}: tag", v.name);

            open_in_place(&v.key, &v.nonce, &v.aad, &mut buffer, &tag).unwrap();
            assert_eq!(buffer, v.plaintext, "{}: open", v.name);
        }
    }

    #[test]
    fn the_c3_vectors_wrap_the_block_counter() {
        // The CTR layer's first counter block is the tag with its top bit set, and its first 32
        // bits are a little-endian block counter that wraps at 2^32 (RFC 8452 section 4;
        // `Ctr32LE` in `aes-gcm-siv`). A tag that starts ffffffff starts that counter at
        // 2^32 - 1, so a message longer than one 16-byte block wraps it to 0 at its second
        // block. That is what C.3 tests, without a 64 GiB message.
        //
        // Both vectors share the zero key and nonce, the empty AAD and the tag ffffffff00..00 on
        // purpose. The tag is AES, under the per-nonce encryption key, of POLYVAL over the AAD,
        // the plaintext and their lengths, XOR the nonce, with the top bit of its last byte
        // cleared (RFC 8452 section 4). So AES-decrypting the wanted tag gives the POLYVAL output
        // it needs, and POLYVAL is linear in each plaintext block, so the RFC solved for one
        // block of each plaintext that gives it (the random-looking 4db923dc.. and eb364027..).
        // They are byte for byte the C.3 vectors in `aes-gcm-siv`'s own `tests/ctr_wrap.rs`.
        let vectors = crate::rfc8452_vectors(crate::RFC8452_AES256GCMSIV).unwrap();
        let wraps: Vec<_> = vectors
            .iter()
            .filter(|v| v.name.starts_with("C.3-"))
            .collect();
        assert_eq!(wraps.len(), crate::RFC8452_C3);
        for v in wraps {
            assert_eq!(v.tag[..4], [0xff; 4], "{}: counter start", v.name);
            assert!(v.plaintext.len() > 16, "{}: one block only", v.name);
        }
    }

    #[test]
    fn matches_an_independent_implementation_with_aad() {
        // pyca/cryptography 51.0.1: AESGCMSIV(key).encrypt(nonce, pt, aad).
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = Nonce::from_bytes(core::array::from_fn(|i| 100 + i as u8));
        let aad = b"ucslabs-asr test aad";
        let mut buf = b"The quick brown fox jumps over the lazy dog.".to_vec();
        let tag = seal_in_place(&key, &nonce, aad, &mut buf).unwrap();
        assert_eq!(
            buf,
            hex(
                "190c5422caf2893817871430b3cc08777565845b484200d21c75ee6b076165f696c9745ef658133a093f0aeb"
            )
        );
        assert_eq!(tag.to_vec(), hex("a4fe6aa893cf73f7c54f2ca398d2290a"));
        open_in_place(&key, &nonce, aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, b"The quick brown fox jumps over the lazy dog.");
    }

    #[test]
    fn a_repeated_nonce_reveals_only_that_the_message_repeated() {
        // The point of GCM-SIV (RFC 8452 section 9): two different messages under one key and
        // one nonce give unrelated ciphertexts (so no XOR of the plaintexts), and both still open.
        // Under GCM the first block of the two ciphertexts would XOR to the two plaintexts' XOR.
        let key = [7u8; 32];
        let nonce = Nonce::from_bytes([1u8; 12]);
        let (mut a, mut b) = (*b"attack at dawn!!", *b"attack at dusk!!");
        let tag_a = seal_in_place(&key, &nonce, b"aad", &mut a).unwrap();
        let tag_b = seal_in_place(&key, &nonce, b"aad", &mut b).unwrap();
        let xor_of_plaintexts: Vec<u8> = b"attack at dawn!!"
            .iter()
            .zip(b"attack at dusk!!")
            .map(|(x, y)| x ^ y)
            .collect();
        let xor_of_ciphertexts: Vec<u8> = a.iter().zip(&b).map(|(x, y)| x ^ y).collect();
        assert_ne!(xor_of_ciphertexts, xor_of_plaintexts);
        assert_ne!(tag_a, tag_b);
        open_in_place(&key, &nonce, b"aad", &mut a, &tag_a).unwrap();
        open_in_place(&key, &nonce, b"aad", &mut b, &tag_b).unwrap();
        assert_eq!(&a, b"attack at dawn!!");
        assert_eq!(&b, b"attack at dusk!!");
        // The same message sealed twice with a repeated nonce is the one thing that shows.
        let (mut c, mut d) = (*b"attack at dawn!!", *b"attack at dawn!!");
        let tag_c = seal_in_place(&key, &nonce, b"aad", &mut c).unwrap();
        let tag_d = seal_in_place(&key, &nonce, b"aad", &mut d).unwrap();
        assert_eq!((c, tag_c), (d, tag_d));
        // The same for what a vault key seals: two different 32-byte data keys under one nonce and
        // the same associated data, as two wraps whose random nonces collided would be. Neither
        // ciphertext block XORs to the keys' XOR, so neither key leaks through the other.
        let (k1, k2) = ([0x11u8; 32], [0x22u8; 32]);
        let (mut w1, mut w2) = (k1, k2);
        seal_in_place(&key, &nonce, b"wrap aad", &mut w1).unwrap();
        seal_in_place(&key, &nonce, b"wrap aad", &mut w2).unwrap();
        for block in 0..2 {
            let span = block * 16..block * 16 + 16;
            let xor = |a: &[u8; 32], b: &[u8; 32]| -> Vec<u8> {
                a[span.clone()]
                    .iter()
                    .zip(&b[span.clone()])
                    .map(|(x, y)| x ^ y)
                    .collect()
            };
            assert_ne!(xor(&w1, &w2), xor(&k1, &k2), "block {block}");
        }
    }

    #[test]
    fn any_change_is_an_integrity_failure_and_clears_the_buffer() {
        let key = [9u8; 32];
        let nonce = Nonce::random().unwrap();
        let mut ct = b"secret".to_vec();
        let tag = seal_in_place(&key, &nonce, b"aad", &mut ct).unwrap();
        type Case<'a> = (Vec<u8>, [u8; 32], Nonce, &'a [u8], [u8; 16]);
        let cases: Vec<Case<'_>> = vec![
            (
                {
                    let mut c = ct.clone();
                    c[0] ^= 1;
                    c
                },
                key,
                nonce,
                b"aad",
                tag,
            ),
            (ct.clone(), [8u8; 32], nonce, b"aad", tag),
            (ct.clone(), key, Nonce::from_bytes([0u8; 12]), b"aad", tag),
            (ct.clone(), key, nonce, b"aae", tag),
            (ct.clone(), key, nonce, b"aad", {
                let mut t = tag;
                t[15] ^= 0x80;
                t
            }),
        ];
        for (mut buf, k, n, aad, t) in cases {
            let err = open_in_place(&k, &n, aad, &mut buf, &t).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
            assert!(buf.iter().all(|b| *b == 0), "buffer not cleared");
        }
    }

    #[test]
    fn aes_gcm_ciphertext_does_not_open() {
        // A real AES-256-GCM message that GCM accepts: test case 14 of the GCM specification (zero
        // key, nonce and block). GCM-SIV refuses it, so the primitive is not plain GCM and a
        // change back to GCM would fail this test. It says nothing about which stored formats ASR
        // reads: that is decided by the format and algorithm-id layer, and tested there
        // (`retired_codes_stay_reserved_and_are_refused` in `alg.rs`,
        // `version_1_and_the_retired_gcm_algorithm_are_refused_on_purpose` in `asr-secrets`'s
        // `object.rs`, `versions_1_to_3_and_every_other_version_are_refused_on_purpose` in its
        // `keyring.rs`, and the golden fixtures).
        let mut block = hex("cea7403d4d606b6e074ec5d3baf39d18");
        let tag: [u8; 16] = hex("d0d1c8a799996bf0265b98b5d48ab919").try_into().unwrap();
        let err = open_in_place(
            &[0u8; 32],
            &Nonce::from_bytes([0u8; 12]),
            b"",
            &mut block,
            &tag,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
    }

    #[test]
    fn a_limit_error_names_the_field_that_is_too_long() {
        // The limits are 2^36 bytes, which `usize` holds only on a 64-bit target; on a 32-bit one
        // nothing can exceed them. Only lengths are checked, so nothing that large is allocated.
        assert!(check_len(0, 0).is_ok());
        let Ok(over) = usize::try_from(MAX_MESSAGE_LEN + 1) else {
            return;
        };
        let err = check_len(over, 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceLimit);
        assert_eq!(err.context(), "aes-256-gcm-siv message too long");
        let Ok(over) = usize::try_from(MAX_AAD_LEN + 1) else {
            return;
        };
        let err = check_len(0, over).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceLimit);
        assert_eq!(err.context(), "aes-256-gcm-siv aad too long");
    }

    #[test]
    fn rfc_8452_vectors_seal_into_a_separate_buffer() {
        let vectors = crate::rfc8452_vectors(crate::RFC8452_AES256GCMSIV).unwrap();
        assert_eq!(vectors.len(), crate::RFC8452_VECTORS);
        for v in &vectors {
            // A canary in the output: every byte must be overwritten with ciphertext.
            let mut out = vec![0xa5u8; v.plaintext.len()];
            let tag = seal_into(&v.key, &v.nonce, &v.aad, &v.plaintext, &mut out).unwrap();
            assert_eq!(out, v.ciphertext, "{}: ciphertext", v.name);
            assert_eq!(tag, v.tag, "{}: tag", v.name);
            open_in_place(&v.key, &v.nonce, &v.aad, &mut out, &tag).unwrap();
            assert_eq!(out, v.plaintext, "{}: open", v.name);
        }
    }

    #[test]
    fn seal_into_matches_seal_in_place_at_every_length_around_the_block() {
        // Whole blocks, a partial last block (which the primitive copies to its stack), and none.
        let key: [u8; KEY_LEN] = crate::random::array().unwrap();
        let nonce = Nonce::random().unwrap();
        let aad = b"ucslabs-asr/test/seal-into";
        for len in (0..=49).chain([255, 256, 257, 4096]) {
            let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut in_place = plaintext.clone();
            let tag_in_place = seal_in_place(&key, &nonce, aad, &mut in_place).unwrap();
            let mut into = vec![0u8; len];
            let tag_into = seal_into(&key, &nonce, aad, &plaintext, &mut into).unwrap();
            assert_eq!(into, in_place, "length {len}: ciphertext");
            assert_eq!(tag_into, tag_in_place, "length {len}: tag");
        }
    }

    #[test]
    fn seal_into_refuses_an_output_of_another_length_and_wipes_it() {
        let key = [7u8; KEY_LEN];
        let nonce = Nonce::from_bytes([1u8; NONCE_LEN]);
        let plaintext = [0x42u8; 20];
        for len in [19usize, 21, 0] {
            let mut out = vec![0xa5u8; len];
            let err = seal_into(&key, &nonce, b"", &plaintext, &mut out).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidArgument, "length {len}");
            assert!(out.iter().all(|b| *b == 0), "length {len}: not wiped");
        }
    }

    #[test]
    fn random_nonces_differ() {
        assert_ne!(Nonce::random().unwrap(), Nonce::random().unwrap());
    }
}
