// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What goes over the connection. All numbers are big-endian, and each message has one encoding.
//!
//! ```text
//! question   "ASRQ", version 2, purpose (1 start, 2 regular), programs (0 or 1), nonce (32)
//! evidence   "ASRE", version 2, ML-KEM-1024 public key (1568), statement (2 + n), tag (48),
//!            number of PCR values (1), the values (48 each), the kernel's list (4 + n)
//! ```
//!
//! The answer is the host's part, wrapped in the format of `asr_crypto::kem`, and nothing around it. The connection
//! needs no secrecy and no authentication of its own for this: who changes a message on the way gets a
//! check that fails, as if they had cut the line.

use asr_core::{Identifier, Result};
use asr_crypto::hash::{SHA384_LEN, sha384};
use asr_crypto::kdf;
use asr_crypto::kem::ENCAPSULATION_KEY_LEN;

use crate::Pcr;
use crate::bytes::{Reader, malformed};

/// Version 1 had the same layout under the earlier name in ASR's labels. It is refused.
const VERSION: u8 = 2;
/// The length of a nonce.
pub const NONCE_LEN: usize = 32;
/// The length of a question.
pub const QUESTION_LEN: usize = 4 + 3 + NONCE_LEN;
/// The longest list of programs that is sent or read. A line of the kernel's list is some 150 bytes.
pub const MAX_LIST: usize = 8 << 20;
/// The longest evidence.
pub const MAX_EVIDENCE: usize = MAX_LIST + (1 << 14);

/// What a question is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// The host starts, and wants its part.
    Start,
    /// The host runs, and gets nothing.
    Regular,
}

/// What a verifier asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question {
    /// What for.
    pub purpose: Purpose,
    /// Whether it wants the list of the programs that ran too.
    pub programs: bool,
    /// Fresh for every question.
    pub nonce: [u8; NONCE_LEN],
}

fn flag(byte: u8, what: &'static str) -> Result<bool> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(malformed(what)),
    }
}

impl Question {
    fn kind(&self) -> [u8; 2] {
        let purpose = match self.purpose {
            Purpose::Start => 1,
            Purpose::Regular => 2,
        };
        [purpose, u8::from(self.programs)]
    }

    /// The bytes to send.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&b"ASRQ"[..], &[VERSION], &self.kind()[..], &self.nonce].concat()
    }

    /// Read a question.
    ///
    /// # Errors
    ///
    /// [`asr_core::ErrorKind::UnsupportedFormat`] if it is none.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let what = "a verifier's question";
        let mut r = Reader::new(bytes, what);
        if r.array()? != *b"ASRQ" || r.u8()? != VERSION {
            return Err(malformed(what));
        }
        let purpose = match r.u8()? {
            1 => Purpose::Start,
            2 => Purpose::Regular,
            _ => return Err(malformed(what)),
        };
        let programs = flag(r.u8()?, what)?;
        let nonce = r.array()?;
        r.end()?;
        Ok(Self {
            purpose,
            programs,
            nonce,
        })
    }

    /// What the TPM puts into its statement: a digest of who asks whom, what, and to which key the
    /// answer goes.
    ///
    /// # Errors
    ///
    /// None in practice: every part is short.
    pub fn binding(
        &self,
        host: &Identifier,
        verifier: &Identifier,
        public_key: &[u8],
    ) -> Result<[u8; SHA384_LEN]> {
        let parts: [&[u8]; 5] = [
            host.as_str().as_bytes(),
            verifier.as_str().as_bytes(),
            &self.kind(),
            &self.nonce,
            public_key,
        ];
        Ok(sha384(&kdf::label("attest/v1/quote", &parts)?))
    }

    /// What the wrapped part is bound to, beside the public key.
    #[cfg(any(feature = "host", feature = "verifier"))]
    pub(crate) fn answer_aad(&self, host: &Identifier, verifier: &Identifier) -> Result<Vec<u8>> {
        let parts: [&[u8]; 3] = [
            host.as_str().as_bytes(),
            verifier.as_str().as_bytes(),
            &self.nonce,
        ];
        kdf::label("attest/v1/part", &parts)
    }
}

/// What a host sends back. **Nothing in it is believed** before the statement's tag was checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence<'a> {
    /// The key that the part is to be wrapped to.
    pub public_key: &'a [u8],
    /// What the TPM says ([`crate::statement`]).
    pub statement: &'a [u8],
    /// The TPM's tag over it.
    pub tag: &'a [u8],
    /// The PCR values that the statement has the digest of.
    pub pcrs: &'a [Pcr],
    /// The kernel's list of programs ([`crate::programs`]). Empty if the question did not ask.
    pub list: &'a [u8],
}

impl<'a> Evidence<'a> {
    /// The bytes to send.
    ///
    /// # Errors
    ///
    /// [`asr_core::ErrorKind::UnsupportedFormat`] if a part is longer than its bound.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let what = "evidence";
        let sizes = (
            u16::try_from(self.statement.len()),
            u8::try_from(self.pcrs.len()),
            u32::try_from(self.list.len()),
        );
        let (Ok(statement), Ok(pcrs), Ok(list)) = sizes else {
            return Err(malformed(what));
        };
        if self.public_key.len() != ENCAPSULATION_KEY_LEN
            || self.tag.len() != SHA384_LEN
            || self.pcrs.len() > 24
            || self.list.len() > MAX_LIST
        {
            return Err(malformed(what));
        }
        Ok([
            &b"ASRE"[..],
            &[VERSION],
            self.public_key,
            &statement.to_be_bytes(),
            self.statement,
            self.tag,
            &[pcrs],
            self.pcrs.as_flattened(),
            &list.to_be_bytes(),
            self.list,
        ]
        .concat())
    }

    /// Read evidence.
    ///
    /// # Errors
    ///
    /// [`asr_core::ErrorKind::UnsupportedFormat`] if it is none.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let what = "evidence";
        let mut r = Reader::new(bytes, what);
        if bytes.len() > MAX_EVIDENCE || r.array()? != *b"ASRE" || r.u8()? != VERSION {
            return Err(malformed(what));
        }
        let public_key = r.take(ENCAPSULATION_KEY_LEN)?;
        let statement = r.sized()?;
        let tag = r.take(SHA384_LEN)?;
        let count = usize::from(r.u8()?);
        if count > 24 {
            return Err(malformed(what));
        }
        let (pcrs, _) = r.take(count * SHA384_LEN)?.as_chunks();
        let len = u32::from_be_bytes(r.array()?);
        let len = usize::try_from(len).map_err(|_| malformed(what))?;
        if len > MAX_LIST {
            return Err(malformed(what));
        }
        let list = r.take(len)?;
        r.end()?;
        Ok(Self {
            public_key,
            statement,
            tag,
            pcrs,
            list,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_has_one_form() {
        let question = Question {
            purpose: Purpose::Regular,
            programs: true,
            nonce: [7; 32],
        };
        let bytes = question.encode();
        assert_eq!(bytes.len(), QUESTION_LEN);
        assert_eq!(Question::parse(&bytes), Ok(question));
        for at in 0..7 {
            let mut other = bytes.clone();
            other[at] ^= 0x10;
            assert!(Question::parse(&other).is_err(), "byte {at}");
        }
        // Version 1 was made under ASR's earlier label.
        for version in [0, 1, 3] {
            let mut other = bytes.clone();
            other[4] = version;
            assert!(Question::parse(&other).is_err(), "version {version}");
        }
        assert!(Question::parse(&bytes[1..]).is_err());
        assert!(Question::parse(&[&bytes[..], &[0]].concat()).is_err());
    }

    #[test]
    fn a_binding_changes_with_each_thing_in_it() {
        let name = |s: &str| Identifier::new(s).unwrap();
        let question = Question {
            purpose: Purpose::Start,
            programs: false,
            nonce: [7; 32],
        };
        let other_purpose = Question {
            purpose: Purpose::Regular,
            ..question
        };
        let other_nonce = Question {
            nonce: [8; 32],
            ..question
        };
        let with_programs = Question {
            programs: true,
            ..question
        };
        let (a, b) = (name("a"), name("b"));
        let all = [
            question.binding(&a, &b, &[1]),
            question.binding(&b, &a, &[1]),
            question.binding(&a, &b, &[2]),
            other_purpose.binding(&a, &b, &[1]),
            other_nonce.binding(&a, &b, &[1]),
            with_programs.binding(&a, &b, &[1]),
        ]
        .map(Result::unwrap);
        for (i, one) in all.iter().enumerate() {
            assert!(!all[i + 1..].contains(one));
        }
    }

    #[test]
    fn evidence_reads_back_and_no_shorter_form_does() {
        let evidence = Evidence {
            public_key: &[1; ENCAPSULATION_KEY_LEN],
            statement: &[2; 90],
            tag: &[3; 48],
            pcrs: &[[4; 48], [5; 48]],
            list: b"list",
        };
        let bytes = evidence.encode().unwrap();
        assert_eq!(Evidence::parse(&bytes), Ok(evidence));
        for len in 0..bytes.len() {
            assert!(Evidence::parse(&bytes[..len]).is_err());
        }
        let short = Evidence {
            public_key: &[1; 32],
            ..evidence
        };
        assert!(short.encode().is_err());
    }
}
