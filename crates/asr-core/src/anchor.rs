// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What a store needs from outside itself, so that an old copy of it can be refused.

use crate::Result;

/// The length of an [`StoreAnchor`]'s tag: HMAC-SHA-384.
pub const ANCHOR_TAG_LEN: usize = 48;

/// Something outside a store's folder that authenticates its record and remembers a number: a TPM
/// (`asr-tpm`). One anchor serves one store.
///
/// The store writes a record with the number plus one, and then has the anchor go up by one. So the
/// record that opens is the one whose number the anchor has, and every record before it is refused.
/// A restore has it go up by two, as an unfinished write may have the next number already.
pub trait StoreAnchor: Send + Sync {
    /// The tag over a record.
    ///
    /// # Errors
    ///
    /// The anchor's own.
    fn tag(&self, record: &[u8]) -> Result<[u8; ANCHOR_TAG_LEN]>;

    /// Check a record's tag, in constant time.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::IntegrityFailure`] if it is not this anchor's tag over this record.
    fn verify(&self, record: &[u8], tag: &[u8; ANCHOR_TAG_LEN]) -> Result<()>;

    /// The number now.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::InvalidState`] if the anchor counts nothing.
    fn number(&self) -> Result<u64>;

    /// Whether the number has never gone up since the anchor began to count.
    ///
    /// # Errors
    ///
    /// As [`Self::number`].
    fn unused(&self) -> Result<bool>;

    /// Whether whoever opened this anchor said which one it must be, and it is that one. **`false` if it is
    /// whichever was found:** someone may have put another store's in its place, and a call that ends a store
    /// for good, as a restore does, refuses it.
    fn named(&self) -> bool;

    /// Go from `from` to `from + 1`, and return only once that is done.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::InvalidState`] if the number is not `from`, or the anchor may not move now.
    fn raise(&self, from: u64) -> Result<()>;
}
