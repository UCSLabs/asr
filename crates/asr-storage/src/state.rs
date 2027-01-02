// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The state record: what a stored vault holds beside its keyring and objects.
//!
//! Format version 1, all integers big-endian:
//!
//! | Field | Size | Meaning |
//! |---|---|---|
//! | magic | 4 | `ASRS` |
//! | version | 1 | 0x01 |
//! | domain | 1 | `TrustDomain` code |
//! | product | 1 + n | length byte, identifier |
//! | vault | 1 + n | length byte, identifier |
//! | generation | 8 | how many keyrings this record has committed, from 1 at creation |
//! | keyring digest | 48 | SHA-384 of the committed keyring |
//! | pending | 1 | 0 or 1: a keyring write is under way |
//! | pending digest | 48 | SHA-384 of the keyring being written; zeros when pending is 0 |
//! | failures | 4 | failed attempts, an attempt in progress counted (`VaultCounters`) |
//! | quarantined | 1 | 0 or 1 |
//! | wrap entries | 2 | at most `MAX_KEY_VERSIONS` |
//! | entries | 12 each | key version (`u32`) and wraps (`u64`), versions strictly ascending |
//! | checksum | 48 | SHA-384 of every byte before it |
//!
//! The checksum finds damage, such as a torn or corrupted write. **It is not authentication**:
//! anyone who can write the file can write a new checksum. Nothing secret is in the record.
//!
//! Format version 2 is the record of a store with an anchor outside its folder, such as a TPM's counter
//! (`asr_core::StoreAnchor`). It is version 1 with two differences:
//!
//! | Field | Size | Meaning |
//! |---|---|---|
//! | number | 8 | after the generation: the anchor's number at which this record opens |
//! | tag | 48 | in place of the checksum: the anchor's HMAC-SHA-384 of every byte before it |
//!
//! The tag **is** authentication, and it is checked before anything behind the version is read.
//!
//! The reader is strict: one encoding per record, so `parse` then `encode` gives back the same
//! bytes, and anything else is refused.

use std::collections::BTreeMap;

use asr_core::{Error, ErrorKind, Identifier, Result, SecurityScope, StoreAnchor};
use asr_crypto::hash::{SHA384_LEN, sha384};
use asr_secrets::{MAX_KEY_VERSIONS, VaultCounters};

use crate::codec::{Reader, Writer};

/// The magic bytes of a state record.
pub const MAGIC: [u8; 4] = *b"ASRS";
/// The format version of a store with no anchor.
pub const VERSION: u8 = 1;
/// The format version of a store with one.
pub const ANCHORED_VERSION: u8 = 2;
/// The largest state record that can exist (at most 3,376 bytes), rounded up. A file larger than
/// this is refused before it is read.
pub const MAX_LEN: usize = 4096;

/// A SHA-384 digest.
pub type Digest = [u8; SHA384_LEN];

/// A stored vault's state record. Not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateRecord {
    /// The product and trust domain of the vault.
    pub scope: SecurityScope,
    /// The vault's name.
    pub vault: Identifier,
    /// How many keyrings have been committed: 1 at creation, one more for each keyring written
    /// since. Never goes down while this record is kept.
    pub generation: u64,
    /// The anchor's number at which this record opens: format version 2. `None` for a store with no
    /// anchor: version 1.
    pub number: Option<u64>,
    /// The SHA-384 digest of the committed keyring.
    pub keyring: Digest,
    /// The digest of a keyring being written, between the two writes of the state record that
    /// surround it. A stored keyring that matches it is the new one, written before a crash.
    pub pending: Option<Digest>,
    /// The vault's counters, as it last wrote them.
    pub counters: VaultCounters,
}

/// What the last 48 bytes of a record are checked with.
#[derive(Clone, Copy)]
enum Check<'a> {
    Checksum,
    Anchor(&'a dyn StoreAnchor),
    Nothing,
}

fn malformed(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

impl StateRecord {
    /// Encode the record of a store with no anchor, checksum included.
    ///
    /// # Errors
    ///
    /// As [`Self::encode_for`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_for(None)
    }

    /// Encode the record, with the anchor's tag if the store has one and a checksum if not.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for a number without an anchor, or the other way round; the
    /// anchor's own;
    /// [`ErrorKind::ResourceLimit`] for more than `MAX_KEY_VERSIONS` wrap entries;
    /// [`ErrorKind::InvalidArgument`] for a generation of 0 (it starts at 1).
    pub fn encode_for(&self, anchor: Option<&dyn StoreAnchor>) -> Result<Vec<u8>> {
        if self.number.is_some() != anchor.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a number and an anchor go together",
            ));
        }
        if self.generation == 0 {
            return Err(Error::new(ErrorKind::InvalidArgument, "generation below 1"));
        }
        let entries = u16::try_from(self.counters.wraps.len())
            .ok()
            .filter(|n| usize::from(*n) <= MAX_KEY_VERSIONS)
            .ok_or(Error::new(ErrorKind::ResourceLimit, "too many wrap counts"))?;
        let mut w = Writer::default();
        w.bytes(&MAGIC)
            .u8(if anchor.is_some() {
                ANCHORED_VERSION
            } else {
                VERSION
            })
            .u8(self.scope.domain().code())
            .ident(self.scope.product())
            .ident(&self.vault)
            .u64(self.generation);
        if let Some(number) = self.number {
            w.u64(number);
        }
        w.bytes(&self.keyring);
        match &self.pending {
            Some(digest) => w.u8(1).bytes(digest),
            None => w.u8(0).bytes(&[0; SHA384_LEN]),
        };
        w.u32(self.counters.failures)
            .u8(u8::from(self.counters.quarantined))
            .u16(entries);
        for (version, count) in &self.counters.wraps {
            w.u32(*version).u64(*count);
        }
        let last = match anchor {
            Some(anchor) => anchor.tag(w.as_slice())?,
            None => sha384(w.as_slice()),
        };
        w.bytes(&last);
        w.finish()
    }

    /// Parse the record of a store with no anchor.
    ///
    /// # Errors
    ///
    /// As [`Self::parse_for`].
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_for(bytes, None)
    }

    /// Parse a stored record: of version 2, and only that, if the store has an anchor, and of version
    /// 1, and only that, if it has none.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] for input longer than [`MAX_LEN`];
    /// [`ErrorKind::UnsupportedFormat`] for anything malformed or not in its one encoding;
    /// [`ErrorKind::IntegrityFailure`] if the anchor's tag does not match, or the checksum (damage,
    /// not tampering: the checksum is not a key).
    pub fn parse_for(bytes: &[u8], anchor: Option<&dyn StoreAnchor>) -> Result<Self> {
        Self::read(bytes, anchor.map_or(Check::Checksum, Check::Anchor))
    }

    /// Read a record of either version **without believing it**: the checksum of version 1 is
    /// checked, the tag of version 2 is not. For the restore of a backup alone, whose anchor may be
    /// gone.
    pub(crate) fn read_backup(bytes: &[u8]) -> Result<Self> {
        match bytes.get(MAGIC.len()) {
            Some(&ANCHORED_VERSION) => Self::read(bytes, Check::Nothing),
            _ => Self::parse(bytes),
        }
    }

    fn read(bytes: &[u8], check: Check<'_>) -> Result<Self> {
        if bytes.len() > MAX_LEN {
            return Err(Error::new(
                ErrorKind::ResourceLimit,
                "state record too large",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.array::<4>()? != MAGIC {
            return Err(malformed("not a state record"));
        }
        let (version, expected) = match check {
            Check::Checksum => (r.u8()?, VERSION),
            Check::Anchor(_) | Check::Nothing => (r.u8()?, ANCHORED_VERSION),
        };
        if version != expected {
            return Err(malformed(match version {
                VERSION => "the state record of a store with no anchor",
                ANCHORED_VERSION => "the state record of a store with an anchor",
                _ => "unknown state record version",
            }));
        }
        if let Check::Anchor(anchor) = check {
            let (body, tag) = bytes.split_last_chunk().ok_or(malformed("truncated"))?;
            anchor.verify(body, tag)?;
        }
        let domain = r.domain()?;
        let product = r.ident()?;
        let vault = r.ident()?;
        let generation = r.u64()?;
        if generation == 0 {
            // The writer starts at 1: a 0 was not written by it.
            return Err(malformed("generation below 1"));
        }
        let number = if expected == ANCHORED_VERSION {
            Some(r.u64()?)
        } else {
            None
        };
        let keyring = r.array::<SHA384_LEN>()?;
        let has_pending = r.flag()?;
        let pending_digest = r.array::<SHA384_LEN>()?;
        let pending = if has_pending {
            Some(pending_digest)
        } else if pending_digest == [0; SHA384_LEN] {
            None
        } else {
            return Err(malformed("a digest with no pending write"));
        };
        let failures = r.u32()?;
        let quarantined = r.flag()?;
        let entries = usize::from(r.u16()?);
        if entries > MAX_KEY_VERSIONS {
            return Err(malformed("too many wrap counts"));
        }
        let mut wraps = BTreeMap::new();
        let mut previous: Option<u32> = None;
        for _ in 0..entries {
            let version = r.u32()?;
            let count = r.u64()?;
            if previous.is_some_and(|p| version <= p) {
                return Err(malformed("wrap counts out of order"));
            }
            previous = Some(version);
            wraps.insert(version, count);
        }
        let body_len = bytes.len().saturating_sub(r.remaining());
        let checksum = r.array::<SHA384_LEN>()?;
        r.finish()?;
        let body = bytes.get(..body_len).ok_or(malformed("truncated"))?;
        if matches!(check, Check::Checksum) && sha384(body) != checksum {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "state record checksum",
            ));
        }
        Ok(Self {
            scope: SecurityScope::new(domain, product),
            vault,
            generation,
            number,
            keyring,
            pending,
            counters: VaultCounters {
                failures,
                quarantined,
                wraps,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use asr_core::TrustDomain;

    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn sample() -> asr_core::Result<StateRecord> {
        let mut wraps = BTreeMap::new();
        wraps.insert(1, 7);
        wraps.insert(4, u64::MAX);
        Ok(StateRecord {
            scope: SecurityScope::new(
                TrustDomain::PersonalSecrets,
                Identifier::new("password-manager")?,
            ),
            vault: Identifier::new("personal")?,
            generation: 9,
            number: None,
            keyring: [0xab; SHA384_LEN],
            pending: Some([0xcd; SHA384_LEN]),
            counters: VaultCounters {
                failures: 2,
                quarantined: true,
                wraps,
            },
        })
    }

    fn kind(r: asr_core::Result<StateRecord>) -> Option<ErrorKind> {
        r.err().map(|e| e.kind())
    }

    /// Rewrite the checksum so that a test reaches the structural checks behind it.
    fn reseal(body: &[u8]) -> Vec<u8> {
        let mut out = body.to_vec();
        out.extend_from_slice(&sha384(body));
        out
    }

    #[test]
    fn a_generation_of_0_is_neither_written_nor_read() -> TestResult {
        let mut record = sample()?;
        record.generation = 0;
        assert_eq!(
            record.encode().err().map(|e| e.kind()),
            Some(ErrorKind::InvalidArgument)
        );
        // Written by hand, checksum and all. The generation follows magic (4), version (1),
        // domain (1), "password-manager" (1 + 16) and "personal" (1 + 8): bytes 32 to 39.
        let bytes = sample()?.encode()?;
        let mut body = bytes
            .get(..bytes.len().saturating_sub(SHA384_LEN))
            .ok_or("short")?
            .to_vec();
        body.get_mut(32..40)
            .ok_or("short")?
            .copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            kind(StateRecord::parse(&reseal(&body))),
            Some(ErrorKind::UnsupportedFormat)
        );
        Ok(())
    }

    #[test]
    fn a_record_round_trips_byte_for_byte() -> TestResult {
        for record in [
            sample()?,
            StateRecord {
                pending: None,
                counters: VaultCounters::default(),
                ..sample()?
            },
        ] {
            let bytes = record.encode()?;
            assert!(bytes.len() <= MAX_LEN);
            let parsed = StateRecord::parse(&bytes)?;
            assert_eq!(parsed, record);
            assert_eq!(parsed.encode()?, bytes);
        }
        Ok(())
    }

    #[test]
    fn the_largest_record_fits() -> TestResult {
        let mut record = sample()?;
        record.scope = SecurityScope::new(
            TrustDomain::PersonalSecrets,
            Identifier::new(&"a".repeat(64))?,
        );
        record.vault = Identifier::new(&"b".repeat(64))?;
        record.counters.wraps = (0..256).map(|v| (v, u64::MAX)).collect();
        let bytes = record.encode()?;
        assert_eq!(bytes.len(), 3368);
        assert!(bytes.len() <= MAX_LEN);
        assert_eq!(StateRecord::parse(&bytes)?, record);
        record.counters.wraps.insert(256, 1);
        assert_eq!(
            record.encode().err().map(|e| e.kind()),
            Some(ErrorKind::ResourceLimit)
        );
        Ok(())
    }

    #[test]
    fn every_bit_flip_is_refused() -> TestResult {
        let bytes = sample()?.encode()?;
        for i in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                if let Some(b) = changed.get_mut(i) {
                    *b ^= 1 << bit;
                }
                assert!(
                    StateRecord::parse(&changed).is_err(),
                    "byte {i} bit {bit} was accepted"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn truncation_trailing_data_and_oversize_are_refused() -> TestResult {
        let bytes = sample()?.encode()?;
        for len in 0..bytes.len() {
            assert!(StateRecord::parse(bytes.get(..len).unwrap_or_default()).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            kind(StateRecord::parse(&longer)),
            Some(ErrorKind::UnsupportedFormat)
        );
        assert_eq!(
            kind(StateRecord::parse(&vec![0; MAX_LEN + 1])),
            Some(ErrorKind::ResourceLimit)
        );
        Ok(())
    }

    #[test]
    fn a_damaged_checksum_is_an_integrity_failure() -> TestResult {
        let mut bytes = sample()?.encode()?;
        if let Some(last) = bytes.last_mut() {
            *last ^= 1;
        }
        assert_eq!(
            kind(StateRecord::parse(&bytes)),
            Some(ErrorKind::IntegrityFailure)
        );
        Ok(())
    }

    #[test]
    fn non_canonical_encodings_are_refused_even_with_a_good_checksum() -> TestResult {
        let bytes = sample()?.encode()?;
        let body = bytes
            .get(..bytes.len() - SHA384_LEN)
            .ok_or("short")?
            .to_vec();
        // Offsets in the sample: 4 magic, 1 version, 1 domain, 17 product, 9 vault, 8
        // generation, 48 keyring, then the pending flag.
        let pending_flag = 4 + 1 + 1 + 17 + 9 + 8 + 48;
        let quarantined = pending_flag + 1 + 48 + 4;
        let entries = quarantined + 1;

        let mut flag_two = body.clone();
        if let Some(b) = flag_two.get_mut(pending_flag) {
            *b = 2;
        }
        let mut digest_without_pending = body.clone();
        if let Some(b) = digest_without_pending.get_mut(pending_flag) {
            *b = 0;
        }
        let mut quarantined_two = body.clone();
        if let Some(b) = quarantined_two.get_mut(quarantined) {
            *b = 2;
        }
        // Swap the two wrap entries, so that the versions descend.
        let mut out_of_order = body.clone();
        let first = entries + 2;
        let a = out_of_order.get(first..first + 12).ok_or("short")?.to_vec();
        let b = out_of_order
            .get(first + 12..first + 24)
            .ok_or("short")?
            .to_vec();
        out_of_order.splice(first..first + 24, b.into_iter().chain(a));
        let mut too_many = body.clone();
        too_many.splice(entries..entries + 2, 257u16.to_be_bytes());
        let mut unknown_version = body.clone();
        if let Some(b) = unknown_version.get_mut(4) {
            *b = 3;
        }
        let mut unknown_domain = body;
        if let Some(b) = unknown_domain.get_mut(5) {
            *b = 0;
        }
        for (name, case) in [
            ("pending flag 2", flag_two),
            ("digest without pending", digest_without_pending),
            ("quarantined 2", quarantined_two),
            ("versions out of order", out_of_order),
            ("too many entries", too_many),
            ("unknown version", unknown_version),
            ("unknown domain", unknown_domain),
        ] {
            assert_eq!(
                kind(StateRecord::parse(&reseal(&case))),
                Some(ErrorKind::UnsupportedFormat),
                "{name}"
            );
        }
        Ok(())
    }
}
