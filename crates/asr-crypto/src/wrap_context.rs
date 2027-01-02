// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The purpose a wrapped key is bound to, for both of ASR's wraps: under ML-KEM-1024 (`crate::kem`) and under a symmetric key (`crate::key_wrap`).

use asr_core::{Error, ErrorKind, Result};

/// What a wrapped key is for: written into the key derivation and the associated data of every
/// wrap, so a key wrapped for one purpose never unwraps for another, and no caller input becomes a
/// purpose. The same rules as [`crate::sign::SignatureContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrapContext(&'static [u8]);

impl WrapContext {
    /// The power-on self-test only. Crate-private, so no consumer wraps a real key under it.
    pub(crate) const SELF_TEST: Self = Self(b"ucslabs-asr/kem-wrap/self-test/v1");
    /// The power-on self-test only: the context that must not open what [`Self::SELF_TEST`] sealed.
    pub(crate) const SELF_TEST_OTHER: Self = Self(b"ucslabs-asr/kem-wrap/self-test/other");
    /// `asr-attest`: the part of a host's wrapping key that a verifier gives out.
    pub const HOST_PART: Self = Self(b"ucslabs-asr/attest/host-part/v1");
    /// Tests only.
    #[cfg(test)]
    pub const TEST: Self = Self(b"ucslabs-asr/kem-wrap/test/v1");

    /// The prefix reserved for ASR's own contexts. [`Self::new`] refuses it.
    pub const RESERVED_PREFIX: &'static [u8] = b"ucslabs-asr/";

    /// A consumer's own context, such as `b"example/export-bundle/v1"`. It must be written in
    /// source (`'static`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is empty, longer than 255 bytes, or starts with
    /// [`Self::RESERVED_PREFIX`] (`ucslabs-asr/`).
    pub fn new(context: &'static [u8]) -> Result<Self> {
        if context.is_empty() || context.len() > 255 {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "wrap context length",
            ));
        }
        if context.starts_with(Self::RESERVED_PREFIX) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "wrap context uses the reserved ucslabs-asr/ prefix",
            ));
        }
        Ok(Self(context))
    }

    /// The context's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.0
    }
}
