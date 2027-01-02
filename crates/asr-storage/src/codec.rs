// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Strict binary encoding for the storage records: big-endian integers, one-byte length prefixes
//! for identifiers, checked reads that never index out of bounds, and no trailing data.

use asr_core::{Error, ErrorKind, Identifier, Result, TrustDomain};

fn malformed(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

/// Appends fields to a byte vector.
#[derive(Default)]
pub(crate) struct Writer {
    out: Vec<u8>,
    /// An identifier did not fit its length byte; [`Writer::finish`] refuses the record.
    too_long: bool,
}

impl Writer {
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

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }

    /// An identifier, prefixed with its length as one byte. `Identifier` holds at most
    /// `MAX_IDENTIFIER_LEN` bytes, and the build fails if that ever stops fitting in a byte. Were
    /// one longer all the same, nothing is written for it and [`Writer::finish`] refuses the
    /// record: never a length byte that does not match.
    pub(crate) fn ident(&mut self, id: &Identifier) -> &mut Self {
        const _: () = assert!(
            asr_core::scope::MAX_IDENTIFIER_LEN <= 255,
            "an identifier's length must fit in its one-byte prefix"
        );
        let b = id.as_str().as_bytes();
        match u8::try_from(b.len()) {
            Ok(len) => self.u8(len).bytes(b),
            Err(_) => {
                self.too_long = true;
                self
            }
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.out
    }

    /// The record's bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if an identifier did not fit its length byte.
    pub(crate) fn finish(self) -> Result<Vec<u8>> {
        if self.too_long {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "identifier too long for its length byte",
            ));
        }
        Ok(self.out)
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

    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// A flag that must be exactly 0 or 1.
    pub(crate) fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(malformed("flag is not 0 or 1")),
        }
    }

    pub(crate) fn ident(&mut self) -> Result<Identifier> {
        let len = usize::from(self.u8()?);
        let b = self.take(len)?;
        let s = core::str::from_utf8(b).map_err(|_| malformed("identifier"))?;
        Identifier::new(s).map_err(|_| malformed("identifier"))
    }

    pub(crate) fn domain(&mut self) -> Result<TrustDomain> {
        TrustDomain::from_code(self.u8()?).ok_or(malformed("unknown trust domain"))
    }

    pub(crate) fn remaining(&self) -> usize {
        self.rest.len()
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(malformed("trailing data"))
        }
    }
}
