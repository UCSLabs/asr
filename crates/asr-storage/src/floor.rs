// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The policy floor: the highest signed version of one policy recorded for a product, kept on disk
//! so that a restart cannot be handed an older, validly signed policy. `asr_runtime::start` records
//! the signed policy it starts, once every check has passed; the product records a signed update it
//! takes while it runs. An unsigned policy, which only a development runtime accepts, is held to
//! the floor and never recorded.
//!
//! A product creates the floor once, at install ([`PolicyFloor::create`]), opens it at each start
//! ([`PolicyFloor::open`]) and passes it to `asr_runtime::start`, which applies it itself: it
//! refuses a policy below [`PolicyFloor::min_version`], and once start-up has passed every other
//! check it records a signed policy's version with [`PolicyFloor::record`], and stops if that
//! fails. A signed policy the product takes while it runs, with `accept_update`, is not recorded by
//! `start`: the product calls [`PolicyFloor::record`] with its version before it uses it, or the
//! next start accepts the version it replaced. `record` is the gate: it re-reads the floor under
//! its lock, so a floor another process raised is seen, and refuses a version below it. A product
//! that starts through `start` never handles the version, so it cannot pass 0; one that assembles
//! its own start-up without `start` keeps no floor unless it calls these itself. The floor never
//! goes down: to go back to an earlier policy's settings, sign them again under a newer version.
//! The file is `policy-<id>.floor` in a folder the product chooses.
//!
//! Format version 1, all integers big-endian:
//!
//! | Field | Size | Meaning |
//! |---|---|---|
//! | magic | 4 | `ASRP` |
//! | version | 1 | 0x01 |
//! | product | 1 + n | length byte, identifier |
//! | policy | 1 + n | length byte, identifier |
//! | floor | 8 | the highest signed policy version recorded |
//! | checksum | 48 | SHA-384 of every byte before it (damage, not authentication) |

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use asr_core::{Error, ErrorKind, Identifier, Result};
use asr_crypto::hash::{SHA384_LEN, sha384};

use crate::codec::{Reader, Writer};
use crate::fs;

/// The magic bytes of a policy floor record.
pub const MAGIC: [u8; 4] = *b"ASRP";
/// The format version this code writes and reads.
pub const VERSION: u8 = 1;
/// The largest record that can exist (4 + 1 + 65 + 65 + 8 + 48 = 191 bytes), rounded up.
pub const MAX_LEN: usize = 256;

/// A stored policy floor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorRecord {
    /// The product the policy is for.
    pub product: Identifier,
    /// The policy's identifier.
    pub policy: Identifier,
    /// The highest signed policy version recorded for the product.
    pub floor: u64,
}

fn malformed(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

impl FloorRecord {
    /// Encode the record, checksum included.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for an identifier longer than its one-byte length prefix
    /// allows (none can be today: identifiers are at most 64 bytes).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::default();
        w.bytes(&MAGIC)
            .u8(VERSION)
            .ident(&self.product)
            .ident(&self.policy)
            .u64(self.floor);
        let checksum = sha384(w.as_slice());
        w.bytes(&checksum);
        w.finish()
    }

    /// Parse a stored record.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] for input longer than [`MAX_LEN`];
    /// [`ErrorKind::UnsupportedFormat`] for anything malformed; [`ErrorKind::IntegrityFailure`]
    /// if the checksum does not match.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_LEN {
            return Err(Error::new(
                ErrorKind::ResourceLimit,
                "floor record too large",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.array::<4>()? != MAGIC {
            return Err(malformed("not a policy floor"));
        }
        if r.u8()? != VERSION {
            return Err(malformed("unknown policy floor version"));
        }
        let product = r.ident()?;
        let policy = r.ident()?;
        let floor = r.u64()?;
        let body_len = bytes.len().saturating_sub(r.remaining());
        let checksum = r.array::<SHA384_LEN>()?;
        r.finish()?;
        let body = bytes.get(..body_len).ok_or(malformed("truncated"))?;
        if sha384(body) != checksum {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "policy floor checksum",
            ));
        }
        Ok(Self {
            product,
            policy,
            floor,
        })
    }
}

/// The policy floor of one product's policy, in one folder.
#[derive(Debug)]
pub struct PolicyFloor {
    dir: PathBuf,
    product: Identifier,
    policy: Identifier,
    floor: Mutex<u64>,
}

impl PolicyFloor {
    fn file(policy: &Identifier) -> String {
        format!("policy-{}.floor", policy.as_str())
    }

    fn lock_path(dir: &Path, policy: &Identifier) -> PathBuf {
        dir.join(format!("policy-{}.lock", policy.as_str()))
    }

    /// Read the stored floor under the file's lock, checking it is for this product and policy.
    fn read(dir: &Path, product: &Identifier, policy: &Identifier) -> Result<Option<u64>> {
        let Some(bytes) = fs::read(&dir.join(Self::file(policy)), MAX_LEN)? else {
            return Ok(None);
        };
        let record = FloorRecord::parse(&bytes)?;
        if &record.product != product || &record.policy != policy {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "policy floor belongs to another product or policy",
            ));
        }
        Ok(Some(record.floor))
    }

    fn write(&self, floor: u64) -> Result<()> {
        let record = FloorRecord {
            product: self.product.clone(),
            policy: self.policy.clone(),
            floor,
        };
        fs::replace(&self.dir, &Self::file(&self.policy), &record.encode()?)
    }

    /// Create the floor for `product`'s `policy` in `dir` at 0, when the product is installed.
    /// Creating it is a step of its own, never done by [`Self::open`]: a floor file that has gone
    /// missing must not quietly become 0.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if the floor already exists; [`ErrorKind::Platform`] if it
    /// cannot be written.
    pub fn create(dir: &Path, product: &Identifier, policy: &Identifier) -> Result<Self> {
        fs::create_dir(dir)?;
        let _lock = fs::lock_blocking(&Self::lock_path(dir, policy))?;
        if fs::exists(&dir.join(Self::file(policy))) {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "the policy floor already exists",
            ));
        }
        let floor = Self {
            dir: dir.to_path_buf(),
            product: product.clone(),
            policy: policy.clone(),
            floor: Mutex::new(0),
        };
        floor.write(0)?;
        Ok(floor)
    }

    /// Open the floor for `product`'s `policy` in `dir`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if there is none (create it at install time with
    /// [`Self::create`]); [`ErrorKind::IntegrityFailure`] if it is for another product or
    /// policy, or damaged; [`ErrorKind::UnsupportedFormat`] if malformed.
    pub fn open(dir: &Path, product: &Identifier, policy: &Identifier) -> Result<Self> {
        if !dir.is_dir() {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "no policy floor stored",
            ));
        }
        let _lock = fs::lock_blocking(&Self::lock_path(dir, policy))?;
        let floor = Self::read(dir, product, policy)?.ok_or(Error::new(
            ErrorKind::InvalidState,
            "no policy floor stored",
        ))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            product: product.clone(),
            policy: policy.clone(),
            floor: Mutex::new(floor),
        })
    }

    /// The product this floor is for.
    #[must_use]
    pub const fn product(&self) -> &Identifier {
        &self.product
    }

    /// The policy this floor is for.
    #[must_use]
    pub const fn policy(&self) -> &Identifier {
        &self.policy
    }

    /// The lowest policy version to accept: the highest recorded so far, read again from the file
    /// under its lock, so a floor another process raised is seen. It can still rise after this
    /// returns: [`Self::record`] is the check that counts.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::open`] for the stored file.
    pub fn min_version(&self) -> Result<u64> {
        let mut cached = self.floor.lock().unwrap_or_else(PoisonError::into_inner);
        let _lock = fs::lock_blocking(&Self::lock_path(&self.dir, &self.policy))?;
        let stored = Self::read(&self.dir, &self.product, &self.policy)?.ok_or(Error::new(
            ErrorKind::InvalidState,
            "no policy floor stored",
        ))?;
        // Never below what this instance has seen, even if the file was set back.
        *cached = stored.max(*cached);
        Ok(*cached)
    }

    /// Record that the product runs signed policy `version`, and check that it may. The stored
    /// floor is read again under its lock, so two processes recording at once cannot lower it, and
    /// a version another process has already moved past is refused. A version equal to the floor
    /// changes nothing. `asr_runtime::start` calls it for the signed policy it starts, once
    /// start-up has passed every other check. A product that takes a newer signed policy while it
    /// runs (`VerifiedPolicy::accept_update`) calls it with that policy's version before it uses
    /// the policy, and does not use it if this fails. Never call it for an unsigned policy: anyone
    /// who can write the policy file could write any version into it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] if `version` is below the stored floor; the errors of
    /// [`Self::open`] for the stored file; [`ErrorKind::Platform`] if it cannot be written.
    pub fn record(&self, version: u64) -> Result<()> {
        let mut cached = self.floor.lock().unwrap_or_else(PoisonError::into_inner);
        let _lock = fs::lock_blocking(&Self::lock_path(&self.dir, &self.policy))?;
        let stored = Self::read(&self.dir, &self.product, &self.policy)?.ok_or(Error::new(
            ErrorKind::InvalidState,
            "no policy floor stored",
        ))?;
        let floor = stored.max(*cached);
        if version < floor {
            *cached = floor;
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "policy version is below the stored floor",
            ));
        }
        if version > stored {
            self.write(version)?;
        }
        *cached = version;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn sample() -> asr_core::Result<FloorRecord> {
        Ok(FloorRecord {
            product: Identifier::new("example-server")?,
            policy: Identifier::new("example-server-production")?,
            floor: 42,
        })
    }

    #[test]
    fn a_record_round_trips_and_every_bit_flip_is_refused() -> TestResult {
        let bytes = sample()?.encode()?;
        assert_eq!(FloorRecord::parse(&bytes)?, sample()?);
        for i in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                if let Some(b) = changed.get_mut(i) {
                    *b ^= 1 << bit;
                }
                assert!(FloorRecord::parse(&changed).is_err(), "byte {i} bit {bit}");
            }
        }
        for len in 0..bytes.len() {
            assert!(FloorRecord::parse(bytes.get(..len).unwrap_or_default()).is_err());
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(FloorRecord::parse(&longer).is_err());
        Ok(())
    }

    #[test]
    fn the_largest_record_fits() -> TestResult {
        let record = FloorRecord {
            product: Identifier::new(&"a".repeat(64))?,
            policy: Identifier::new(&"b".repeat(64))?,
            floor: u64::MAX,
        };
        let bytes = record.encode()?;
        assert_eq!(bytes.len(), 191);
        assert_eq!(FloorRecord::parse(&bytes)?, record);
        assert_eq!(
            FloorRecord::parse(&[0; MAX_LEN + 1])
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::ResourceLimit)
        );
        Ok(())
    }
}
