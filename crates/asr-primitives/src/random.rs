// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Randomness from the operating system's CSPRNG only. There is no fallback: if the OS source
//! fails, the operation fails.

use asr_core::{Error, ErrorKind, Result};

/// Fill `out` with random bytes from the operating system.
///
/// # Errors
///
/// [`ErrorKind::Platform`] if the OS source fails.
pub fn fill(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out)
        .map_err(|_| Error::new(ErrorKind::Platform, "operating-system random source"))
}

/// A random array, for public values such as nonces, salts and identifiers. Keys go straight
/// into caller-owned secret buffers with [`fill`] instead.
///
/// # Errors
///
/// As [`fill`].
pub fn array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_values_differ() {
        let a: [u8; 32] = array().unwrap();
        let b: [u8; 32] = array().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
