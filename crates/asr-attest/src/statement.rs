// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What a TPM says of its PCRs (`TPMS_ATTEST` for a quote).

use asr_core::Result;
use asr_crypto::hash::SHA384_LEN;

use crate::bytes::{Reader, malformed};

/// A TPM starts everything that it says itself with this, and does not put a restricted key to
/// anything else that starts so.
const GENERATED: [u8; 4] = [0xff, b'T', b'C', b'G'];
const QUOTE: [u8; 2] = [0x80, 0x18];
const SHA384: [u8; 2] = [0, 0x0c];

/// The parts of a statement that are compared with something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement<'a> {
    /// What the TPM was given to put in: [`crate::message::Question::binding`].
    pub data: &'a [u8],
    /// The PCRs, as bits: PCR 0 is the lowest. All of the SHA-384 bank.
    pub pcrs: u32,
    /// SHA-384 of their values, from the lowest up.
    pub digest: [u8; SHA384_LEN],
}

/// PCRs as [`Statement::pcrs`] has them.
#[must_use]
pub fn bits(pcrs: &[u8]) -> u32 {
    pcrs.iter()
        .filter(|pcr| **pcr < 24)
        .fold(0, |bits, pcr| bits | (1 << *pcr))
}

impl<'a> Statement<'a> {
    /// Read a statement.
    ///
    /// # Errors
    ///
    /// [`asr_core::ErrorKind::UnsupportedFormat`] if it is not a quote of SHA-384 PCRs.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let what = "the TPM's statement";
        let mut r = Reader::new(bytes, what);
        if r.array()? != GENERATED || r.array()? != QUOTE {
            return Err(malformed(what));
        }
        r.sized()?; // The key's name with those above it: the tag says which key it was.
        let data = r.sized()?;
        r.take(8 + 4 + 4 + 1)?; // The TPM's clock and how often it started, scrambled for this key.
        r.take(8)?; // Its firmware's version, the same.
        if r.array()? != [0, 0, 0, 1] || r.array()? != SHA384 || r.u8()? != 3 {
            return Err(malformed(what));
        }
        let [a, b, c] = r.array()?;
        let digest = r.sized()?.try_into().map_err(|_| malformed(what))?;
        r.end()?;
        Ok(Self {
            data,
            pcrs: u32::from_le_bytes([a, b, c, 0]),
            digest,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The fields of a statement, in their order.
    #[derive(Clone)]
    pub(crate) struct Fields {
        magic: &'static [u8],
        kind: &'static [u8],
        signer: Vec<u8>,
        data: Vec<u8>,
        clock_and_firmware: Vec<u8>,
        count: &'static [u8],
        bank: &'static [u8],
        size: u8,
        pcrs: Vec<u8>,
        digest: Vec<u8>,
        after: &'static [u8],
    }

    impl Fields {
        /// What a TPM says of these PCRs.
        pub(crate) fn quote(data: &[u8], pcrs: &[u8], digest: [u8; 48]) -> Self {
            Self {
                magic: b"\xffTCG",
                kind: &[0x80, 0x18],
                signer: vec![1; 50],
                data: data.to_vec(),
                clock_and_firmware: vec![3; 25],
                count: &[0, 0, 0, 1],
                bank: &[0, 0x0c],
                size: 3,
                pcrs: bits(pcrs).to_le_bytes()[..3].to_vec(),
                digest: digest.to_vec(),
                after: &[],
            }
        }

        pub(crate) fn bytes(&self) -> Vec<u8> {
            let sized = |bytes: &[u8]| {
                let len = u16::try_from(bytes.len()).unwrap();
                [&len.to_be_bytes(), bytes].concat()
            };
            [
                self.magic,
                self.kind,
                &sized(&self.signer),
                &sized(&self.data),
                &self.clock_and_firmware,
                self.count,
                self.bank,
                &[self.size],
                &self.pcrs,
                &sized(&self.digest),
                self.after,
            ]
            .concat()
        }
    }

    #[test]
    fn a_statement_with_any_one_field_changed_is_refused() {
        let good = Fields::quote(&[2; 48], &[0, 10, 23], [4; 48]);
        let bytes = good.bytes();
        let read = Statement {
            data: &[2; 48],
            pcrs: 1 | 1 << 10 | 1 << 23,
            digest: [4; 48],
        };
        assert_eq!(Statement::parse(&bytes), Ok(read));
        let refused = |what: &str, change: &dyn Fn(&mut Fields)| {
            let mut other = good.clone();
            change(&mut other);
            let error = Statement::parse(&other.bytes()).unwrap_err();
            assert_eq!(error, malformed("the TPM's statement"), "{what}");
        };
        refused("magic", &|s| s.magic = b"\xffTCH");
        // What a TPM says when it certifies a key.
        refused("type", &|s| s.kind = &[0x80, 0x17]);
        refused("no bank", &|s| s.count = &[0, 0, 0, 0]);
        refused("two banks", &|s| s.count = &[0, 0, 0, 2]);
        // SHA-256, SHA-512 and SHA3-384.
        refused("SHA-256", &|s| s.bank = &[0, 0x0b]);
        refused("SHA-512", &|s| s.bank = &[0, 0x0d]);
        refused("SHA3-384", &|s| s.bank = &[0, 0x28]);
        // The bytes are three all the same, so that only the size is wrong.
        refused("size 2", &|s| s.size = 2);
        refused("size 4", &|s| s.size = 4);
        refused("a short digest", &|s| s.digest.truncate(32));
        refused("a long digest", &|s| s.digest.push(4));
        refused("a byte too many", &|s| s.after = &[0]);
        for len in 0..bytes.len() {
            assert!(Statement::parse(&bytes[..len]).is_err(), "{len} bytes");
        }
    }
}
