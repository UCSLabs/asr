// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Strict binary encoding helpers: big-endian integers, one-byte length prefixes, checked reads
//! that never index out of bounds and refuse trailing data.

use asr_core::{Error, ErrorKind, Identifier, Result};

fn malformed(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

/// Appends fields to a byte vector.
#[derive(Default)]
pub(crate) struct Writer {
    out: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.out.extend_from_slice(b);
        self
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.out.push(v);
        self
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }

    /// An identifier, prefixed with its length as one byte (identifiers are at most 64 bytes).
    pub(crate) fn ident(&mut self, id: &Identifier) -> &mut Self {
        let b = id.as_str().as_bytes();
        self.u8(u8::try_from(b.len()).unwrap_or(u8::MAX)).bytes(b)
    }

    pub(crate) fn len(&self) -> usize {
        self.out.len()
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.out
    }
}

/// Reads fields from a byte slice.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.rest.len() {
            return Err(malformed("truncated"));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.take(N)?;
        b.try_into().map_err(|_| malformed("truncated"))
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        self.array::<1>().map(|[b]| b)
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub(crate) fn ident(&mut self) -> Result<Identifier> {
        let len = usize::from(self.u8()?);
        let raw = self.take(len)?;
        let text = core::str::from_utf8(raw).map_err(|_| malformed("identifier"))?;
        Identifier::new(text).map_err(|_| malformed("identifier"))
    }

    /// How many bytes have not been read.
    pub(crate) fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Fail unless everything has been read.
    pub(crate) fn end(&self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(malformed("trailing data"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_strictness() {
        let id = Identifier::new("vault-1").unwrap();
        let mut w = Writer::new();
        w.u8(1).u16(0x0203).u32(0x0405_0607).ident(&id).bytes(b"xy");
        let buf = w.finish();
        let mut r = Reader::new(&buf);
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 0x0203);
        assert_eq!(r.u32().unwrap(), 0x0405_0607);
        assert_eq!(r.ident().unwrap(), id);
        assert!(r.end().is_err());
        assert_eq!(r.take(2).unwrap(), b"xy");
        assert!(r.end().is_ok());
        assert!(r.u8().is_err());
    }

    #[test]
    fn bad_identifiers_are_refused() {
        for bad in [&[3u8, b'A', b'b', b'c'][..], &[2, b'a'], &[1, b'-'], &[0]] {
            assert!(Reader::new(bad).ident().is_err());
        }
    }
}
