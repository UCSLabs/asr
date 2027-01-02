// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The frames, version 1. Numbers are big-endian.
//!
//! ```text
//! request                          reply
//! magic      4   "ASRV"            magic      4   "ASRR"
//! version    1   1                 version    1   1
//! operation  1                     status     1
//! kind       2   make only         zero       2
//! handle     4                     first      4   length
//! label      4   length            second     4   length
//! body       4   length            then first, then second
//! then label, then body
//! ```
//!
//! | Operation | label | body | first | second |
//! |---|---|---|---|---|
//! | sign | | the message | the signature | |
//! | seal | the label | the data | the sealed data | |
//! | open | the label | the sealed data | the data | |
//! | make | the row's context | | the key row | the public key, if the kind has one |
//! | rewrap | the row's context | the key row | the key row under the present root | |
//! | load | the row's context | the key row | the handle, 4 bytes | |
//! | unload | | | | |
//! | hello | | | | |
//!
//! A field that an operation does not use is zero, or the frame is refused. All lengths are in the
//! header, so the reader knows them, and refuses them, before it takes memory for anything.

use asr_core::{Error, ErrorKind, Result};

/// The only version of the frames.
pub const VERSION: u8 = 1;
const REQUEST_MAGIC: [u8; 4] = *b"ASRV";
const REPLY_MAGIC: [u8; 4] = *b"ASRR";

/// The length of a request's header.
pub const REQUEST_LEN: usize = 20;
/// The length of a reply's header.
pub const REPLY_LEN: usize = 16;
/// The longest label or row context.
pub const MAX_LABEL: usize = 1024;
/// The longest message, or data to seal.
pub const MAX_DATA: usize = 1 << 20;
/// What sealing adds to data: the header, the salt and the tag of `asr-vault-service`'s format.
pub const SEAL_OVERHEAD: usize = 57;
/// The longest body.
pub const MAX_BODY: usize = MAX_DATA + SEAL_OVERHEAD;
/// The longest second part of a reply: a public key.
pub const MAX_SECOND: usize = 8192;

/// What a request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Operation {
    /// Sign a message, in the context that the vault's policy has for the kind of key.
    Sign,
    /// Seal data.
    Seal,
    /// Open sealed data.
    Open,
    /// Make a key, and give back its row.
    Make,
    /// Wrap a key row again, under the vault's present root.
    Rewrap,
    /// Hand over a key row, for a handle.
    Load,
    /// Give a handle back.
    Unload,
    /// Is the vault there?
    Hello,
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 8] = [
        Self::Sign,
        Self::Seal,
        Self::Open,
        Self::Make,
        Self::Rewrap,
        Self::Load,
        Self::Unload,
        Self::Hello,
    ];

    const fn code(self) -> u8 {
        match self {
            Self::Sign => 1,
            Self::Seal => 2,
            Self::Open => 3,
            Self::Make => 4,
            Self::Rewrap => 5,
            Self::Load => 6,
            Self::Unload => 7,
            Self::Hello => 8,
        }
    }

    /// Its name, for a log.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Seal => "seal",
            Self::Open => "open",
            Self::Make => "make",
            Self::Rewrap => "rewrap",
            Self::Load => "load",
            Self::Unload => "unload",
            Self::Hello => "hello",
        }
    }

    const fn takes_kind(self) -> bool {
        matches!(self, Self::Make)
    }

    const fn takes_handle(self) -> bool {
        matches!(self, Self::Sign | Self::Seal | Self::Open | Self::Unload)
    }

    const fn max_label(self) -> usize {
        match self {
            Self::Seal | Self::Open | Self::Make | Self::Rewrap | Self::Load => MAX_LABEL,
            Self::Sign | Self::Unload | Self::Hello => 0,
        }
    }

    const fn max_body(self) -> usize {
        match self {
            Self::Sign | Self::Seal => MAX_DATA,
            Self::Open => MAX_BODY,
            Self::Rewrap | Self::Load => crate::row::ROW_LEN,
            Self::Make | Self::Unload | Self::Hello => 0,
        }
    }
}

/// A request's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// What is asked for.
    pub operation: Operation,
    /// The kind of key to make, by its number in the vault's policy.
    pub kind: u16,
    /// The key, by the number that `load` gave on this connection.
    pub handle: u32,
    /// The length of the label.
    pub label: usize,
    /// The length of the body.
    pub body: usize,
}

const fn malformed(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

const fn too_long() -> Error {
    Error::new(ErrorKind::ResourceLimit, "vault frame length")
}

/// A length that the header can carry. Every bound here is far below `u32::MAX`.
fn length(len: usize, max: usize) -> Result<[u8; 4]> {
    match u32::try_from(len) {
        Ok(n) if len <= max => Ok(n.to_be_bytes()),
        _ => Err(too_long()),
    }
}

fn read_length(bytes: [u8; 4], max: usize) -> Result<usize> {
    match usize::try_from(u32::from_be_bytes(bytes)) {
        Ok(n) if n <= max => Ok(n),
        _ => Err(too_long()),
    }
}

impl Request {
    /// The header's bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] if the label or the body is longer than this operation takes.
    pub fn encode(&self) -> Result<[u8; REQUEST_LEN]> {
        let mut out = [0; REQUEST_LEN];
        let parts: [&[u8]; 7] = [
            &REQUEST_MAGIC,
            &[VERSION],
            &[self.operation.code()],
            &self.kind.to_be_bytes(),
            &self.handle.to_be_bytes(),
            &length(self.label, self.operation.max_label())?,
            &length(self.body, self.operation.max_body())?,
        ];
        for (to, from) in out.iter_mut().zip(parts.into_iter().flatten()) {
            *to = *from;
        }
        Ok(out)
    }

    /// Read a header. Nothing after it has been looked at.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for another magic, version or operation, or a field that the
    /// operation does not use and that is not zero; [`ErrorKind::ResourceLimit`] for a length above
    /// what the operation takes.
    pub fn parse(bytes: &[u8; REQUEST_LEN]) -> Result<Self> {
        let [
            m0,
            m1,
            m2,
            m3,
            version,
            code,
            k0,
            k1,
            h0,
            h1,
            h2,
            h3,
            l0,
            l1,
            l2,
            l3,
            b0,
            b1,
            b2,
            b3,
        ] = *bytes;
        if [m0, m1, m2, m3] != REQUEST_MAGIC || version != VERSION {
            return Err(malformed("vault request version"));
        }
        let operation = Operation::ALL
            .into_iter()
            .find(|o| o.code() == code)
            .ok_or_else(|| malformed("vault operation"))?;
        let request = Self {
            operation,
            kind: u16::from_be_bytes([k0, k1]),
            handle: u32::from_be_bytes([h0, h1, h2, h3]),
            label: read_length([l0, l1, l2, l3], operation.max_label())?,
            body: read_length([b0, b1, b2, b3], operation.max_body())?,
        };
        if (request.kind != 0 && !operation.takes_kind())
            || (request.handle != 0 && !operation.takes_handle())
        {
            return Err(malformed("vault request field that is not used"));
        }
        Ok(request)
    }
}

/// How a request ended. What the vault's log says is more exact: a caller is told no more than it
/// needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// Done.
    Done,
    /// The vault's policy does not allow it: the operation, the kind of key, the length or the form.
    Refused,
    /// Above the rate that the policy allows.
    TooFast,
    /// No such handle on this connection: never given, given back, or idle for too long.
    NoHandle,
    /// A key row or sealed data that does not open.
    Integrity,
    /// The connection holds as many keys as it may.
    Full,
    /// The vault failed.
    Failed,
}

impl Status {
    /// Every status.
    pub const ALL: [Self; 7] = [
        Self::Done,
        Self::Refused,
        Self::TooFast,
        Self::NoHandle,
        Self::Integrity,
        Self::Full,
        Self::Failed,
    ];

    const fn code(self) -> u8 {
        match self {
            Self::Done => 0,
            Self::Refused => 1,
            Self::TooFast => 2,
            Self::NoHandle => 3,
            Self::Integrity => 4,
            Self::Full => 5,
            Self::Failed => 6,
        }
    }

    /// As an error, for the caller. [`Status::Done`] is none.
    ///
    /// # Errors
    ///
    /// One [`ErrorKind`] for each status but [`Status::Done`].
    pub const fn check(self) -> Result<()> {
        Err(match self {
            Self::Done => return Ok(()),
            Self::Refused => Error::new(ErrorKind::PolicyViolation, "refused by the vault"),
            Self::TooFast => Error::new(ErrorKind::ResourceLimit, "above the vault's rate"),
            Self::NoHandle => Error::new(ErrorKind::HandleInvalid, "vault handle"),
            Self::Integrity => Error::new(ErrorKind::IntegrityFailure, "opened by the vault"),
            Self::Full => Error::new(ErrorKind::ResourceLimit, "vault handles"),
            Self::Failed => Error::new(ErrorKind::CryptoFailure, "the vault failed"),
        })
    }
}

/// A reply's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// How the request ended.
    pub status: Status,
    /// The length of the first part.
    pub first: usize,
    /// The length of the second part.
    pub second: usize,
}

impl Reply {
    /// The header's bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] if a part is too long, or there is one and the status is not
    /// [`Status::Done`].
    pub fn encode(&self) -> Result<[u8; REPLY_LEN]> {
        let (first, second) = self.status.max_parts();
        let mut out = [0; REPLY_LEN];
        let parts: [&[u8]; 6] = [
            &REPLY_MAGIC,
            &[VERSION],
            &[self.status.code()],
            &[0, 0],
            &length(self.first, first)?,
            &length(self.second, second)?,
        ];
        for (to, from) in out.iter_mut().zip(parts.into_iter().flatten()) {
            *to = *from;
        }
        Ok(out)
    }

    /// Read a header.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for another magic, version or status, or a zero field that is
    /// not zero; [`ErrorKind::ResourceLimit`] for a length above what the status allows.
    pub fn parse(bytes: &[u8; REPLY_LEN]) -> Result<Self> {
        let [
            m0,
            m1,
            m2,
            m3,
            version,
            code,
            z0,
            z1,
            f0,
            f1,
            f2,
            f3,
            s0,
            s1,
            s2,
            s3,
        ] = *bytes;
        if [m0, m1, m2, m3] != REPLY_MAGIC || version != VERSION || [z0, z1] != [0, 0] {
            return Err(malformed("vault reply version"));
        }
        let status = Status::ALL
            .into_iter()
            .find(|s| s.code() == code)
            .ok_or_else(|| malformed("vault status"))?;
        let (first, second) = status.max_parts();
        Ok(Self {
            status,
            first: read_length([f0, f1, f2, f3], first)?,
            second: read_length([s0, s1, s2, s3], second)?,
        })
    }
}

impl Status {
    const fn max_parts(self) -> (usize, usize) {
        match self {
            Self::Done => (MAX_BODY, MAX_SECOND),
            _ => (0, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAL: Request = Request {
        operation: Operation::Seal,
        kind: 0,
        handle: 0x0102_0304,
        label: 5,
        body: 0x0001_0002,
    };

    #[test]
    fn version_1_does_not_change() {
        let bytes = b"ASRV\x01\x02\x00\x00\x01\x02\x03\x04\x00\x00\x00\x05\x00\x01\x00\x02";
        assert_eq!(&SEAL.encode().unwrap(), bytes);
        assert_eq!(Request::parse(bytes).unwrap(), SEAL);
        let make = Request {
            operation: Operation::Make,
            kind: 0x0a0b,
            handle: 0,
            label: 1,
            body: 0,
        };
        let bytes = b"ASRV\x01\x04\x0a\x0b\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00";
        assert_eq!(&make.encode().unwrap(), bytes);
        let reply = Reply {
            status: Status::Done,
            first: 100,
            second: 2592,
        };
        let bytes = b"ASRR\x01\x00\x00\x00\x00\x00\x00\x64\x00\x00\x0a\x20";
        assert_eq!(&reply.encode().unwrap(), bytes);
        assert_eq!(Reply::parse(bytes).unwrap(), reply);
        let codes: Vec<u8> = Operation::ALL.iter().map(|o| o.code()).collect();
        assert_eq!(codes, [1, 2, 3, 4, 5, 6, 7, 8]);
        let codes: Vec<u8> = Status::ALL.iter().map(|s| s.code()).collect();
        assert_eq!(codes, [0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn every_operation_reads_back_at_its_bounds_and_not_above() {
        for operation in Operation::ALL {
            let mut request = Request {
                operation,
                kind: u16::from(operation.takes_kind()),
                handle: u32::from(operation.takes_handle()),
                label: operation.max_label(),
                body: operation.max_body(),
            };
            let bytes = request.encode().unwrap();
            assert_eq!(Request::parse(&bytes).unwrap(), request);
            let mut longer = bytes;
            let label = u32::try_from(operation.max_label() + 1).unwrap();
            longer[12..16].copy_from_slice(&label.to_be_bytes());
            let error = Request::parse(&longer).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ResourceLimit, "{operation:?}");
            let mut longer = bytes;
            longer[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
            assert!(Request::parse(&longer).is_err());
            request.body += 1;
            assert!(request.encode().is_err());
        }
    }

    #[test]
    fn an_unused_field_that_is_not_zero_is_refused() {
        for operation in Operation::ALL {
            let request = Request {
                operation,
                kind: 7,
                handle: 0,
                label: 0,
                body: 0,
            };
            let parsed = Request::parse(&request.encode().unwrap());
            assert_eq!(parsed.is_ok(), operation.takes_kind(), "{operation:?}");
            let request = Request {
                kind: 0,
                handle: 7,
                ..request
            };
            let parsed = Request::parse(&request.encode().unwrap());
            assert_eq!(parsed.is_ok(), operation.takes_handle(), "{operation:?}");
        }
    }

    #[test]
    fn another_version_operation_or_status_is_refused() {
        let good = SEAL.encode().unwrap();
        for (at, value) in [(0, b'X'), (4, 0), (4, 2), (5, 0), (5, 9), (5, 255)] {
            let mut bytes = good;
            bytes[at] = value;
            assert!(Request::parse(&bytes).is_err(), "{at} {value}");
        }
        let done = Reply {
            status: Status::Done,
            first: 0,
            second: 0,
        };
        let good = done.encode().unwrap();
        for (at, value) in [(3, b'V'), (4, 2), (5, 7), (6, 1), (7, 1)] {
            let mut bytes = good;
            bytes[at] = value;
            assert!(Reply::parse(&bytes).is_err(), "{at} {value}");
        }
    }

    #[test]
    fn a_refusal_carries_nothing() {
        for status in Status::ALL {
            let mut bytes = Reply {
                status,
                first: 0,
                second: 0,
            }
            .encode()
            .unwrap();
            assert_eq!(status.check().is_ok(), status == Status::Done);
            bytes[11] = 1;
            assert_eq!(Reply::parse(&bytes).is_ok(), status == Status::Done);
        }
    }
}
