// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The TPM's bytes: big-endian numbers, and sized buffers of at most 65,535 bytes.

use asr_core::{Error, ErrorKind, Result};
use asr_memory::{SecretBuf, SensitiveMemory};
use zeroize::Zeroizing;

/// The longest command or answer. The specification's own examples use 4096, and so does Linux.
pub(crate) const MAX_MESSAGE: usize = 4096;

pub(crate) const ALG_HMAC: u16 = 0x0005;
pub(crate) const ALG_KEYEDHASH: u16 = 0x0008;
pub(crate) const ALG_XOR: u16 = 0x000a;
pub(crate) const ALG_AES: u16 = 0x0006;
pub(crate) const ALG_SHA384: u16 = 0x000c;
pub(crate) const ALG_NULL: u16 = 0x0010;
pub(crate) const ALG_SYMCIPHER: u16 = 0x0025;
pub(crate) const ALG_CFB: u16 = 0x0043;

const fn malformed() -> Error {
    Error::new(ErrorKind::UnsupportedFormat, "the TPM's answer")
}

/// Bytes on their way to the TPM or to a file.
pub(crate) struct Out(Bytes);

enum Bytes {
    /// What is no secret, or one that crosses the wire as it is. Wiped all the same.
    Plain(Zeroizing<Vec<u8>>),
    /// A secret, in the caller's secret memory, and how much of the buffer is used.
    Secret(SecretBuf, usize),
}

impl Out {
    pub(crate) fn new() -> Self {
        // No growth on the way, which would leave copies.
        Self(Bytes::Plain(Zeroizing::new(Vec::with_capacity(
            MAX_MESSAGE,
        ))))
    }

    /// In secret memory, for at most `room` bytes.
    pub(crate) fn secret(memory: &SensitiveMemory, room: usize) -> Result<Self> {
        Ok(Self(Bytes::Secret(memory.alloc(room)?, 0)))
    }

    pub(crate) fn raw(mut self, bytes: &[u8]) -> Self {
        match &mut self.0 {
            Bytes::Plain(all) => all.extend_from_slice(bytes),
            Bytes::Secret(all, used) => {
                let end = used.saturating_add(bytes.len());
                match all.expose_mut().get_mut(*used..end) {
                    Some(room) => room.copy_from_slice(bytes),
                    // Every length here is ours and fits. If one did not, there is nothing to send.
                    None => all.wipe(),
                }
                *used = end;
            }
        }
        self
    }

    pub(crate) fn u8(self, v: u8) -> Self {
        self.raw(&[v])
    }

    pub(crate) fn u16(self, v: u16) -> Self {
        self.raw(&v.to_be_bytes())
    }

    pub(crate) fn u32(self, v: u32) -> Self {
        self.raw(&v.to_be_bytes())
    }

    /// A sized buffer. Nothing here comes near the bound, so a longer one is only refused later, by
    /// the length of the whole command.
    pub(crate) fn sized(self, bytes: &[u8]) -> Self {
        self.u16(u16::try_from(bytes.len()).unwrap_or(u16::MAX))
            .raw(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match &self.0 {
            Bytes::Plain(all) => all,
            Bytes::Secret(all, used) => all.expose().get(..*used).unwrap_or_default(),
        }
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        match &mut self.0 {
            Bytes::Plain(all) => all,
            Bytes::Secret(all, used) => all.expose_mut().get_mut(..*used).unwrap_or_default(),
        }
    }
}

/// Bytes from the TPM, or from a file of ours.
pub(crate) struct In<'a>(pub(crate) &'a [u8]);

impl<'a> In<'a> {
    pub(crate) fn raw(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len).ok_or_else(malformed)?;
        self.0 = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.raw(N)?.try_into().map_err(|_| malformed())
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        self.array().map(|[b]| b)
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

    pub(crate) fn sized(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.raw(len)
    }

    pub(crate) fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}
