// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! SHA-384 (from `asr-primitives`) and HMAC-SHA-384.

use asr_core::{Error, ErrorKind, Result};
use hmac::{KeyInit, Mac};
use sha2::Sha384 as Sha384Impl;

pub use asr_primitives::hash::{SHA384_LEN, Sha384, sha384};

type HmacSha384 = hmac::Hmac<Sha384Impl>;

fn hmac_with(key: &[u8], parts: &[&[u8]]) -> Result<HmacSha384> {
    // HMAC accepts a key of any length (RFC 2104 hashes a long one), so this does not fail in
    // practice. If it ever did, fail closed rather than fall back to some other key.
    let mut mac = <HmacSha384 as KeyInit>::new_from_slice(key)
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "hmac-sha-384 key"))?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac)
}

/// HMAC-SHA-384 over the concatenation of `parts`. Callers that join several fields must encode
/// them unambiguously (length-prefixed), as [`crate::kdf::label`] does.
///
/// # Errors
///
/// [`ErrorKind::CryptoFailure`] if the primitive refuses the key (it accepts any length).
pub fn hmac_sha384(key: &[u8], parts: &[&[u8]]) -> Result<[u8; SHA384_LEN]> {
    Ok(hmac_with(key, parts)?.finalize().into_bytes().into())
}

/// Check an HMAC-SHA-384 tag in constant time.
///
/// # Errors
///
/// [`ErrorKind::IntegrityFailure`] if the tag does not match (including a wrong length).
pub fn hmac_sha384_verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> Result<()> {
    hmac_with(key, parts)?
        .verify_slice(tag)
        .map_err(|_| Error::new(ErrorKind::IntegrityFailure, "hmac-sha-384 tag"))
}

/// Constant-time equality of two byte strings (false if the lengths differ; the length itself is
/// not secret).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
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

    /// The two parts that HMAC keeps a key in wipe themselves on drop: SHA-384's state and the block
    /// buffer. `hmac` does not mark its own type, which holds nothing else. Without the `zeroize`
    /// features this does not compile, and a key that HMAC or HKDF was given would stay on the stack.
    #[test]
    fn the_hash_state_of_a_key_is_wiped_on_drop() {
        use hmac::digest::{block_api::Buffer, zeroize::ZeroizeOnDrop};

        const fn wiped<T: ZeroizeOnDrop>() {}
        wiped::<Sha384Impl>();
        wiped::<Buffer<hmac::block_api::HmacCore<Sha384Impl>>>();
    }

    #[test]
    fn hmac_sha384_rfc4231_case_1() {
        let tag = hmac_sha384(&[0x0b; 20], &[b"Hi ", b"There"]).unwrap();
        assert_eq!(
            tag.to_vec(),
            hex(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
            )
        );
        assert!(hmac_sha384_verify(&[0x0b; 20], &[b"Hi There"], &tag).is_ok());
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(
            hmac_sha384_verify(&[0x0b; 20], &[b"Hi There"], &bad)
                .unwrap_err()
                .kind(),
            ErrorKind::IntegrityFailure
        );
        assert!(hmac_sha384_verify(&[0x0b; 20], &[b"Hi There"], &tag[..47]).is_err());
    }

    #[test]
    fn ct_eq_behaviour() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
