// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Any bytes as a requirements file for `asr-inspect --requirements`.

use asr_inspect::{Format, Requirements};

/// Must never panic. A file it accepts names at least one format, and every list it returns is
/// non-empty and has no property twice.
pub fn check(data: &[u8]) {
    let Ok(requirements) = Requirements::parse(data) else {
        return;
    };
    let mut listed = 0usize;
    for format in [Format::Elf, Format::Pe, Format::MachO] {
        if let Some(list) = requirements.for_format(format) {
            listed += 1;
            assert!(!list.is_empty(), "an accepted list is empty");
            for (i, property) in list.iter().enumerate() {
                assert!(
                    !list.get(..i).unwrap_or_default().contains(property),
                    "an accepted list has a property twice"
                );
            }
        }
    }
    assert!(listed > 0, "an accepted file lists no format");
}
