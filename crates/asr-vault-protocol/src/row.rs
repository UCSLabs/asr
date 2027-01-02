// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A key row: a key that the vault made, wrapped under the vault's own root, for the product to store.
//!
//! ```text
//! magic    4   "ASRB"
//! version  1   2 (version 1 is refused)
//! kind     2   the kind of key, by its number in the vault's policy
//! root     4   the root that it is wrapped under, by its number
//! wrapped  89  the key, as `asr_crypto::key_wrap` wraps it
//! ```
//!
//! The first 11 bytes are not secret, and are here so that a product can count which rows still name
//! an old root ([`Row::root`]). They are authenticated with the key: a row with another kind or root
//! written into it does not open. The product stores the whole row as it is.

use asr_core::{Error, ErrorKind, Result};

/// The only version of a row.
pub const VERSION: u8 = 2;
const MAGIC: [u8; 4] = *b"ASRB";
/// What comes before the wrapped key.
pub const HEADER_LEN: usize = 11;
/// The length of every key that a row holds.
pub const KEY_LEN: usize = 32;
const WRAPPED_LEN: usize = 57 + KEY_LEN;
/// The length of a row.
pub const ROW_LEN: usize = HEADER_LEN + WRAPPED_LEN;

/// A key row, read but not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row<'a> {
    /// The kind of key.
    pub kind: u16,
    /// The root that it is wrapped under.
    pub root: u32,
    /// The wrapped key.
    pub wrapped: &'a [u8; WRAPPED_LEN],
}

/// The first bytes of a row, which the wrap authenticates.
#[must_use]
pub const fn header(kind: u16, root: u32) -> [u8; HEADER_LEN] {
    let [m0, m1, m2, m3] = MAGIC;
    let [k0, k1] = kind.to_be_bytes();
    let [r0, r1, r2, r3] = root.to_be_bytes();
    [m0, m1, m2, m3, VERSION, k0, k1, r0, r1, r2, r3]
}

impl<'a> Row<'a> {
    /// Read a row's form. What it says is not checked: only the vault can.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] if it is not a row of this version.
    pub fn parse(row: &'a [u8]) -> Result<Self> {
        let malformed = || Error::new(ErrorKind::UnsupportedFormat, "key row");
        let (head, wrapped) = row
            .split_first_chunk::<HEADER_LEN>()
            .ok_or_else(malformed)?;
        let [m0, m1, m2, m3, version, k0, k1, r0, r1, r2, r3] = *head;
        if [m0, m1, m2, m3] != MAGIC || version != VERSION {
            return Err(malformed());
        }
        Ok(Self {
            kind: u16::from_be_bytes([k0, k1]),
            root: u32::from_be_bytes([r0, r1, r2, r3]),
            wrapped: wrapped.try_into().map_err(|_| malformed())?,
        })
    }

    /// Its first bytes.
    #[must_use]
    pub const fn header(&self) -> [u8; HEADER_LEN] {
        header(self.kind, self.root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_reads_back_and_only_at_its_length() {
        let head = header(0x0102, 0x0304_0506);
        assert_eq!(&head, b"ASRB\x02\x01\x02\x03\x04\x05\x06");
        let mut row = head.to_vec();
        row.extend([9; WRAPPED_LEN]);
        assert_eq!(row.len(), ROW_LEN);
        let read = Row::parse(&row).unwrap();
        assert_eq!((read.kind, read.root), (0x0102, 0x0304_0506));
        assert_eq!(read.header(), head);
        assert_eq!(read.wrapped, &[9; WRAPPED_LEN]);
        for len in 0..ROW_LEN {
            assert!(Row::parse(&row[..len]).is_err(), "{len}");
        }
        row.push(0);
        assert!(Row::parse(&row).is_err());
        row.pop();
        for at in 0..5 {
            let mut other = row.clone();
            other[at] ^= 1;
            assert!(Row::parse(&other).is_err(), "{at}");
        }
    }
}
