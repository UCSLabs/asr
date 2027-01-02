// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Any bytes as a binary to inspect.

use asr_inspect::{Property, check as check_report, inspect};

/// Must never panic; a report it returns must answer every property it is asked about.
pub fn check(data: &[u8]) {
    if let Ok(report) = inspect(data) {
        let _ = check_report(&report, &Property::ALL);
    }
}
