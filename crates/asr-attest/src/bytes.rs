// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Checked reads. Everything read with it came from another machine.

use asr_core::{Error, ErrorKind, Result};

pub(crate) const fn malformed(what: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, what)
}

pub(crate) struct Reader<'a> {
    rest: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(rest: &'a [u8], what: &'static str) -> Self {
        Self { rest, what }
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or(malformed(self.what))?;
        self.rest = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| malformed(self.what))
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        self.array().map(|[b]| b)
    }

    /// A length in two bytes, big-endian, and that many bytes.
    pub(crate) fn sized(&mut self) -> Result<&'a [u8]> {
        let len = u16::from_be_bytes(self.array()?);
        self.take(len.into())
    }

    /// A length in four bytes, little-endian as the kernel writes it, and that many bytes.
    pub(crate) fn sized_le(&mut self) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(self.array()?);
        self.take(usize::try_from(len).map_err(|_| malformed(self.what))?)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn end(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(malformed(self.what))
        }
    }
}
