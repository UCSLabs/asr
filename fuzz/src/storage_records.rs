// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Any bytes as a stored vault's state record and as a policy floor.

use asr_core::{Error, ErrorKind, Result, StoreAnchor};
use asr_storage::{FloorRecord, StateRecord};

/// An anchor whose tag is the same for every record, so that the reader behind the tag is reached.
pub(crate) struct Constant;

impl StoreAnchor for Constant {
    fn tag(&self, _: &[u8]) -> Result<[u8; 48]> {
        Ok([5; 48])
    }
    fn verify(&self, _: &[u8], tag: &[u8; 48]) -> Result<()> {
        if *tag == [5; 48] {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::IntegrityFailure, "tag"))
        }
    }
    fn number(&self) -> Result<u64> {
        Ok(1)
    }
    fn unused(&self) -> Result<bool> {
        Ok(true)
    }
    fn named(&self) -> bool {
        true
    }
    fn raise(&self, _: u64) -> Result<()> {
        Ok(())
    }
}

/// Parsing never panics, and a record it accepts has exactly one encoding: the bytes it came from.
pub fn check(data: &[u8]) {
    if let Ok(record) = StateRecord::parse(data) {
        assert_eq!(
            record.encode().ok().as_deref(),
            Some(data),
            "a state record has one encoding"
        );
    }
    if let Ok(record) = StateRecord::parse_for(data, Some(&Constant)) {
        assert_eq!(
            record.encode_for(Some(&Constant)).ok().as_deref(),
            Some(data),
            "the state record of a store with an anchor has one encoding"
        );
    }
    if let Ok(record) = FloorRecord::parse(data) {
        assert_eq!(
            record.encode().ok().as_deref(),
            Some(data),
            "a policy floor has one encoding"
        );
    }
}
