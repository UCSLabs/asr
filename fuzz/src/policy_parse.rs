// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Any bytes to the policy parser.

use asr_policy::Policy;

/// Must never panic. A policy it accepts must never weaken itself, and must parse the same way
/// twice.
pub fn check(data: &[u8]) {
    if let Ok(policy) = Policy::parse(data) {
        assert!(policy.weakenings(&policy).is_empty());
        assert_eq!(Policy::parse(data).as_ref(), Ok(&policy));
    }
}
