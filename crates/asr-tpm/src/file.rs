// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The format of the host's half. Version 4, all numbers big-endian:
//!
//! | Field | Size | Meaning |
//! |---|---|---|
//! | magic | 4 | `ASRT` |
//! | version | 1 | 0x04 |
//! | host's half | 32 | random |
//! | sealed | 2 + n, 2 + n | the TPM's half as the TPM encrypted it (`TPM2B_PRIVATE`), and its public area |
//! | seal's counter | 4, 8 | its index, and the number that `sealed` demands of it |
//! | attempts counter | 4, 8 | its index, and the number that `sealed` demands of it as well |
//! | store's counter | 1 | 0 or 1; with 1: its index (4) and its number when it was made (8), or 0 if it was there already and was only found again |
//! | update | 1 | 0 or 1; with 1: the number that the second object demands of the seal's counter (8), and that object, as `sealed` |
//! | tag | 48 | HMAC-SHA-384 of every byte before it, under a key from both halves |
//!
//! One encoding for each value, and anything else is refused, such as a counter's index where ASR makes
//! none, or a second object for any number but that of `sealed` or the one before it.
//!
//! **So are the versions before.** No product stored version 1 or 2. The sealed object of version 1 demanded no
//! number: it opened again after an update, once the firmware's old keys were put back. That of version 2
//! demanded one that was counted in this file alone. Version 3 had this layout under the earlier name in
//! ASR's labels.

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::SHA384_LEN;
use asr_memory::SensitiveMemory;

use crate::object::{Counter, NV_COUNT, NV_FIRST, Of, Sealed};
use crate::wire::{In, Out};

const MAGIC: [u8; 4] = *b"ASRT";
const VERSION: u8 = 4;
/// The largest file that is read. What a TPM gives for 32 bytes is a few hundred bytes.
pub(crate) const MAX_LEN: usize = 4096;
/// The longest part of a sealed object.
const MAX_PART: usize = 1024;
pub(crate) const HALF_LEN: usize = 32;

/// The second object of a planned update, and the only number of the seal's counter at which it opens.
///
/// Where that number is the one before the seal's, the update is near its end, or at its beginning. **At its
/// beginning there is no second object yet:** the counter is past that number, and what is here opens nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Update {
    pub(crate) number: u64,
    pub(crate) sealed: Sealed,
}

/// The file, apart from the host's half and the tag. So there is no secret in it.
pub(crate) struct HostFile {
    pub(crate) sealed: Sealed,
    /// The seal's counter, and the only number at which `sealed` opens.
    pub(crate) seal: (Counter, u64),
    /// The counter of attempts to seal, and the only number of it at which `sealed` opens.
    pub(crate) attempts: (Counter, u64),
    /// The store's counter, and its number when it was made. 0, which no counter has, if it was found
    /// again: then nobody knows what it has served.
    pub(crate) counter: Option<(Counter, u64)>,
    pub(crate) update: Option<Update>,
}

fn malformed() -> Error {
    Error::new(ErrorKind::UnsupportedFormat, "the host's half")
}

fn flag(input: &mut In<'_>) -> Result<bool> {
    match input.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(malformed()),
    }
}

fn counter(input: &mut In<'_>, of: Of) -> Result<(Counter, u64)> {
    let index = input.u32()?;
    // The file is not authenticated yet, and `retire` names what it could not remove for a person to.
    if !(NV_FIRST..NV_FIRST + NV_COUNT).contains(&index) {
        return Err(malformed());
    }
    Ok((Counter { index, of }, input.u64()?))
}

fn sealed(input: &mut In<'_>) -> Result<Sealed> {
    let (private, public) = (input.sized()?, input.sized()?);
    if [private, public]
        .iter()
        .any(|part| part.is_empty() || part.len() > MAX_PART)
    {
        return Err(malformed());
    }
    Ok(Sealed {
        private: private.to_vec(),
        public: public.to_vec(),
    })
}

/// A file as it was read. The tag **is not checked**, as its key needs both halves.
pub(crate) struct Parsed<'a> {
    pub(crate) file: HostFile,
    pub(crate) half: &'a [u8; HALF_LEN],
    /// Every byte before the tag.
    pub(crate) body: &'a [u8],
    pub(crate) tag: &'a [u8; SHA384_LEN],
}

impl HostFile {
    /// Whether the second object is here, and its number is the one that the seal demands too.
    pub(crate) fn update_sealed(&self) -> bool {
        self.update
            .as_ref()
            .is_some_and(|update| update.number == self.seal.1)
    }

    /// What stands before the host's half.
    pub(crate) fn front() -> Out {
        Out::new().raw(&MAGIC).u8(VERSION)
    }

    /// What stands between the host's half and the tag.
    pub(crate) fn back(&self) -> Out {
        let mut out = Out::new()
            .sized(&self.sealed.private)
            .sized(&self.sealed.public)
            .u32(self.seal.0.index)
            .raw(&self.seal.1.to_be_bytes())
            .u32(self.attempts.0.index)
            .raw(&self.attempts.1.to_be_bytes());
        out = match self.counter {
            None => out.u8(0),
            Some((counter, first)) => out.u8(1).u32(counter.index).raw(&first.to_be_bytes()),
        };
        match &self.update {
            None => out.u8(0),
            Some(update) => out
                .u8(1)
                .raw(&update.number.to_be_bytes())
                .sized(&update.sealed.private)
                .sized(&update.sealed.public),
        }
    }

    /// Every byte before the tag, in secret memory, as the host's half is among them.
    pub(crate) fn body(&self, half: &[u8], memory: &SensitiveMemory) -> Result<Out> {
        Ok(Out::secret(memory, MAX_LEN)?
            .raw(Self::front().bytes())
            .raw(half)
            .raw(self.back().bytes()))
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Parsed<'_>> {
        let (body, tag) = bytes.split_last_chunk().ok_or_else(malformed)?;
        let mut input = In(body);
        if input.array()? != MAGIC {
            return Err(malformed());
        }
        match input.u8()? {
            VERSION => {}
            1 => {
                return Err(Error::new(
                    ErrorKind::UnsupportedFormat,
                    "a host's half of version 1, whose seal no update ends",
                ));
            }
            2 => {
                return Err(Error::new(
                    ErrorKind::UnsupportedFormat,
                    "a host's half of version 2, which counts its seals in the file alone",
                ));
            }
            3 => {
                return Err(Error::new(
                    ErrorKind::UnsupportedFormat,
                    "a host's half of version 3, made under ASR's earlier label",
                ));
            }
            _ => return Err(malformed()),
        }
        let half = input.raw(HALF_LEN)?.first_chunk().ok_or_else(malformed)?;
        let first = sealed(&mut input)?;
        let seal = counter(&mut input, Of::Seal)?;
        let attempts = counter(&mut input, Of::Attempts)?;
        let store = if flag(&mut input)? {
            Some(counter(&mut input, Of::Store)?)
        } else {
            None
        };
        let update = if flag(&mut input)? {
            Some(Update {
                number: input.u64()?,
                sealed: sealed(&mut input)?,
            })
        } else {
            None
        };
        input.end()?;
        // The same number until the update is being finished, and then one before.
        if let Some(update) = &update
            && !matches!(seal.1.checked_sub(update.number), Some(0 | 1))
        {
            return Err(malformed());
        }
        let file = Self {
            sealed: first,
            seal,
            attempts,
            counter: store,
            update,
        };
        Ok(Parsed {
            file,
            half,
            body,
            tag,
        })
    }
}
