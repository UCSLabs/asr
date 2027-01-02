// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! SHA-384.

use sha2::{Digest, Sha384 as Sha384Impl};

/// The length of a SHA-384 digest.
pub const SHA384_LEN: usize = 48;

/// SHA-384 of `data`.
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; SHA384_LEN] {
    Sha384Impl::digest(data).into()
}

/// An incremental SHA-384, for data that arrives in pieces (a file, a binary).
#[derive(Clone, Default)]
pub struct Sha384 {
    inner: Sha384Impl,
}

impl core::fmt::Debug for Sha384 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sha384")
    }
}

impl Sha384 {
    /// A new hash.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add data.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// The digest.
    #[must_use]
    pub fn finalize(self) -> [u8; SHA384_LEN] {
        self.inner.finalize().into()
    }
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
    fn sha384_known_answers() {
        // FIPS 180-4 examples; confirmed with Python's hashlib.
        assert_eq!(
            sha384(b"abc").to_vec(),
            hex(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            )
        );
        assert_eq!(
            sha384(b"").to_vec(),
            hex(
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
            )
        );
        let mut inc = Sha384::new();
        inc.update(b"a");
        inc.update(b"bc");
        assert_eq!(inc.finalize(), sha384(b"abc"));
    }
}
