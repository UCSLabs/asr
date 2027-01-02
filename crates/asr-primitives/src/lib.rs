// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR's primitives that use no key: SHA-384 and the operating system's randomness.
//!
//! For a crate that must not link signing, encryption or key-derivation code but still needs an
//! identifier, a random secret or a digest. `asr-crypto` re-exports both modules' items
//! as `asr_crypto::random` and in `asr_crypto::hash`, so ASR has one implementation of each.
//!
//! | Use | Algorithm | Crate |
//! |---|---|---|
//! | Hashing | SHA-384 | `sha2` 0.11 |
//! | Randomness | the operating system's CSPRNG, no fallback | `getrandom` 0.4 |
//!
//! Nothing here wipes or locks memory: a caller that draws a secret with [`random::fill`] draws it
//! into storage it owns, normally an `asr_memory::SecretBuf`. An unkeyed digest is not a message
//! authentication code; for one, use `asr_crypto::hash::hmac_sha384`.

pub mod hash;
pub mod random;

use asr_core::{Error, ErrorKind, Result};

/// SHA-384 of `abc`, the FIPS 180-4 example.
const SHA384_ABC: [u8; hash::SHA384_LEN] = [
    0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
    0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
    0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
];

/// A start-up self-test: SHA-384 against a known answer, and an OS random source that works and is
/// not stuck. `asr_crypto::self_test` runs it too, so a process that runs that one needs only that.
///
/// # Errors
///
/// [`ErrorKind::CryptoFailure`] if an answer differs or two random draws are equal, and
/// [`ErrorKind::Platform`] if the OS source fails. The process must not go on.
pub fn self_test() -> Result<()> {
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    random::fill(&mut a)?;
    random::fill(&mut b)?;
    check(&hash::sha384(b"abc"), &a, &b)
}

/// The self-test's judgement, apart from its inputs so a test can give it bad ones.
fn check(digest: &[u8; hash::SHA384_LEN], a: &[u8; 32], b: &[u8; 32]) -> Result<()> {
    if digest != &SHA384_ABC || a == b {
        return Err(Error::new(ErrorKind::CryptoFailure, "self-test"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_self_test_passes() {
        assert!(self_test().is_ok());
    }

    #[test]
    fn a_wrong_digest_or_a_stuck_random_source_fails_the_self_test() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!(check(&SHA384_ABC, &a, &b).is_ok());
        let mut wrong = SHA384_ABC;
        wrong[47] ^= 1;
        for bad in [check(&wrong, &a, &b), check(&SHA384_ABC, &a, &a)] {
            assert_eq!(bad.unwrap_err().kind(), ErrorKind::CryptoFailure);
        }
    }
}
