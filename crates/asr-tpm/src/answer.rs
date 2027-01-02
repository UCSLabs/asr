// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What the TPM answers, read as bytes from outside: a chip, or whoever sits on the wire to it.
//!
//! Nothing here believes an answer. The session's HMAC does that, in `tpm`, for the answers that
//! matter. These functions take any bytes and have a fuzz target.

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::SHA384_LEN;

use crate::wire::{ALG_SHA384, In, MAX_MESSAGE};

/// The length of an answer's header.
pub const HEADER_LEN: usize = 10;
const TAG_NO_SESSIONS: u16 = 0x8001;
const TAG_SESSIONS: u16 = 0x8002;
/// How many PCRs a TPM for a PC or server has.
pub const PCRS: u8 = 24;

const fn malformed() -> Error {
    Error::new(ErrorKind::UnsupportedFormat, "the TPM's answer")
}

/// An answer, taken apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    /// The response code: zero is success. After any other, everything else is empty.
    pub code: u32,
    /// The handle, for a command that gives one.
    pub handle: Option<u32>,
    /// The answer's parameters.
    pub parameters: &'a [u8],
    /// The session's part, for a command that had a session.
    pub session: Option<SessionAnswer<'a>>,
}

/// What the TPM says for the session of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionAnswer<'a> {
    /// The TPM's new nonce.
    pub nonce: &'a [u8],
    /// The session's attributes.
    pub attributes: u8,
    /// The HMAC over all of it.
    pub hmac: &'a [u8],
}

impl<'a> Answer<'a> {
    /// The length of the whole answer, from its header.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] if it is not one that a TPM gives.
    pub fn length(header: &[u8; HEADER_LEN]) -> Result<usize> {
        let mut input = In(header);
        let tag = input.u16()?;
        let len = usize::try_from(input.u32()?).map_err(|_| malformed())?;
        if (tag != TAG_NO_SESSIONS && tag != TAG_SESSIONS)
            || !(HEADER_LEN..=MAX_MESSAGE).contains(&len)
        {
            return Err(malformed());
        }
        Ok(len)
    }

    /// Take an answer apart. `handle` says whether the command gives a handle, `session` whether it
    /// had one session.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] if it is not the answer to such a command, to the byte.
    pub fn parse(bytes: &'a [u8], handle: bool, session: bool) -> Result<Self> {
        let (header, _) = bytes.split_first_chunk().ok_or_else(malformed)?;
        if Self::length(header)? != bytes.len() {
            return Err(malformed());
        }
        let mut input = In(bytes);
        let tag = input.u16()?;
        input.u32()?;
        let code = input.u32()?;
        if code != 0 {
            input.end()?;
            return Ok(Self {
                code,
                handle: None,
                parameters: &[],
                session: None,
            });
        }
        if (tag == TAG_SESSIONS) != session {
            return Err(malformed());
        }
        let handle = if handle { Some(input.u32()?) } else { None };
        if !session {
            return Ok(Self {
                code,
                handle,
                parameters: input.0,
                session: None,
            });
        }
        let len = usize::try_from(input.u32()?).map_err(|_| malformed())?;
        let parameters = input.raw(len)?;
        let answer = SessionAnswer {
            nonce: input.sized()?,
            attributes: input.u8()?,
            hmac: input.sized()?,
        };
        input.end()?;
        Ok(Self {
            code,
            handle,
            parameters,
            session: Some(answer),
        })
    }
}

/// The parts of a new object: `TPM2_Create`'s first two parameters.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] if they are not there.
pub fn created(parameters: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut input = In(parameters);
    let (private, public) = (input.sized()?, input.sized()?);
    if private.is_empty() || public.is_empty() {
        return Err(malformed());
    }
    Ok((private, public))
}

/// A selection of SHA-384 PCRs, as bits: PCR 0 is the lowest.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a PCR above 23.
pub fn selection(pcrs: &[u8]) -> Result<u32> {
    pcrs.iter().try_fold(0, |bits, pcr| {
        if *pcr < PCRS {
            Ok(bits | (1 << *pcr))
        } else {
            Err(Error::new(ErrorKind::InvalidArgument, "no such PCR"))
        }
    })
}

/// `TPM2_PCR_Read`'s parameters: which SHA-384 PCRs the TPM read, as [`selection`] has them, and their
/// values from the lowest up. It may read fewer than it was asked for, and none if it keeps no
/// SHA-384 bank.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for anything else.
pub fn pcr_values(parameters: &[u8]) -> Result<(u32, Vec<[u8; SHA384_LEN]>)> {
    let mut input = In(parameters);
    input.u32()?; // How often the PCRs changed.
    let read = read_selection(&mut input)?;
    let count = input.u32()?;
    if count > 8 || count != read.count_ones() {
        return Err(malformed());
    }
    let values = (0..count)
        .map(|_| input.sized()?.try_into().map_err(|_| malformed()))
        .collect::<Result<Vec<_>>>()?;
    input.end()?;
    Ok((read, values))
}

/// For [`capabilities`]: the handles of what is in the TPM.
pub const HANDLES: u32 = 1;
/// For [`capabilities`]: the TPM's properties, such as its maker.
pub const PROPERTIES: u32 = 6;

/// `TPM2_GetCapability`'s parameters: whether there are more than these, and the numbers. A handle is
/// one number, and a property two, its name and its value. The TPM's properties are for the test by hand alone
/// (`examples/real_tpm.rs`).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a `kind` that is neither [`HANDLES`] nor [`PROPERTIES`];
/// [`ErrorKind::UnsupportedFormat`] if this is no list of that kind, to the byte.
pub fn capabilities(parameters: &[u8], kind: u32) -> Result<(bool, Vec<u32>)> {
    let each = match kind {
        HANDLES => 1,
        PROPERTIES => 2,
        _ => return Err(Error::new(ErrorKind::InvalidArgument, "no such list")),
    };
    let mut input = In(parameters);
    let (more, named, count) = (input.u8()?, input.u32()?, input.u32()?);
    let (words, []) = input.0.as_chunks::<4>() else {
        return Err(malformed());
    };
    let counted = usize::try_from(count)
        .ok()
        .and_then(|n| n.checked_mul(each));
    if named != kind || counted != Some(words.len()) {
        return Err(malformed());
    }
    let numbers = words.iter().map(|word| u32::from_be_bytes(*word));
    Ok((more != 0, numbers.collect()))
}

/// A list of PCR selections that has SHA-384 or nothing in it.
pub(crate) fn read_selection(input: &mut In<'_>) -> Result<u32> {
    let mut read = 0;
    for _ in 0..input.u32()?.min(16) {
        let algorithm = input.u16()?;
        let len = input.u8()?;
        let bits = input.raw(usize::from(len))?;
        let bits = match *bits {
            [a, b, c] => u32::from_le_bytes([a, b, c, 0]),
            // Some TPMs answer with a fourth byte. There are no more PCRs than 24.
            [a, b, c, 0] => u32::from_le_bytes([a, b, c, 0]),
            _ => return Err(malformed()),
        };
        if bits != 0 && (algorithm != ALG_SHA384 || read != 0) {
            return Err(malformed());
        }
        read |= bits;
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_reads_only_at_its_length_and_form() {
        let plain = [&[0x80, 1, 0, 0, 0, 16][..], &[0; 4], &[1, 2, 3, 4], &[9, 9]].concat();
        let read = Answer::parse(&plain, true, false).unwrap();
        assert_eq!((read.code, read.handle), (0, Some(0x0102_0304)));
        assert_eq!(read.parameters, [9, 9]);
        assert!(Answer::parse(&plain, true, true).is_err());
        assert!(Answer::parse(&plain[..15], true, false).is_err());

        let auth = [0, 2, 7, 8, 0x41, 0, 3, 1, 1, 1];
        let with = [
            &[0x80, 2, 0, 0, 0, 26][..],
            &[0; 4],
            &[0, 0, 0, 2],
            &[5, 6],
            &auth,
        ]
        .concat();
        let read = Answer::parse(&with, false, true).unwrap();
        let session = read.session.unwrap();
        assert_eq!(read.parameters, [5, 6]);
        assert_eq!((session.nonce, session.attributes), (&[7, 8][..], 0x41));
        assert_eq!(session.hmac, [1, 1, 1]);
        for len in 0..with.len() {
            assert!(Answer::parse(&with[..len], false, true).is_err());
        }

        let refused = [0x80, 1, 0, 0, 0, 10, 0, 0, 9, 0x9d];
        let read = Answer::parse(&refused, true, true).unwrap();
        assert_eq!((read.code, read.handle, read.session), (0x99d, None, None));
    }

    #[test]
    fn a_bank_that_is_not_there_reads_as_no_pcr() {
        let none = [0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(pcr_values(&none).unwrap(), (0, vec![]));
        let empty = [0, 0, 0, 9, 0, 0, 0, 1, 0, 0x0c, 3, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(pcr_values(&empty).unwrap(), (0, vec![]));
        let mut one = vec![
            0, 0, 0, 9, 0, 0, 0, 1, 0, 0x0c, 3, 0x80, 0, 0, 0, 0, 0, 1, 0, 48,
        ];
        one.extend([3; 48]);
        assert_eq!(pcr_values(&one).unwrap(), (1 << 7, vec![[3; 48]]));
        // SHA-256's bank is not what was asked for.
        one[9] = 0x0b;
        assert!(pcr_values(&one).is_err());
        assert!(selection(&[24]).is_err());
        assert_eq!(selection(&[7, 0]).unwrap(), 0x81);
    }

    #[test]
    fn a_list_reads_only_in_its_form() {
        let list = |words: &[u32]| {
            let mut bytes = vec![1];
            bytes.extend(words.iter().flat_map(|word| word.to_be_bytes()));
            bytes
        };
        let handles = list(&[HANDLES, 2, 7, 9]);
        assert_eq!(capabilities(&handles, HANDLES).unwrap(), (true, vec![7, 9]));
        let properties = list(&[PROPERTIES, 1, 7, 9]);
        assert_eq!(
            capabilities(&properties, PROPERTIES).unwrap(),
            (true, vec![7, 9])
        );
        let none = [0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(capabilities(&none, HANDLES).unwrap(), (false, vec![]));
        for count in [0, 1, 3, u32::MAX] {
            assert!(capabilities(&list(&[HANDLES, count, 7, 9]), HANDLES).is_err());
        }
        assert!(capabilities(&list(&[PROPERTIES, 1 << 31, 7, 9]), PROPERTIES).is_err());
        assert!(capabilities(&properties, HANDLES).is_err());
        assert!(capabilities(&list(&[5, 2, 7, 9]), 5).is_err());
        for len in 0..handles.len() {
            assert!(capabilities(&handles[..len], HANDLES).is_err());
        }
    }
}
