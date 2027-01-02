// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR core: the parts of the Application Security Runtime that every other ASR crate builds on.
//!
//! - [`error`]: one error type whose values never carry runtime data.
//! - [`capability`]: explicit capability discovery; nothing unimplemented reports as available.
//! - [`lifecycle`]: the security state machine, with in-flight operation tracking and epochs that
//!   invalidate handles.
//! - [`scope`]: trust domains and the product scope every key is bound to.
//! - [`telemetry`]: non-sensitive security events and the sink the consumer supplies.
//!
//! This crate has no dependencies, no unsafe code and no platform code.

pub mod anchor;
pub mod capability;
pub mod error;
pub mod lifecycle;
pub mod scope;
pub mod telemetry;

pub use anchor::{ANCHOR_TAG_LEN, StoreAnchor};
pub use capability::{Capability, CapabilityReport, CapabilityStatus, UnavailableReason};
pub use error::{Error, ErrorKind, Result};
pub use lifecycle::{Epoch, Lifecycle, OperationGuard, State, Transition};
pub use scope::{Identifier, SecurityScope, TrustDomain};
pub use telemetry::{EventKind, EventSink, MemorySink, NullSink, SecurityEvent};

/// The runtime's version, from its manifest.
pub const RUNTIME_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The compatibility contract version. A consumer built against `major.minor` works with any
/// runtime of the same major and an equal or greater minor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiVersion {
    /// Incompatible changes.
    pub major: u16,
    /// Compatible additions.
    pub minor: u16,
}

/// The ABI version this runtime provides. Pre-1.0: every minor may break.
pub const ABI_VERSION: AbiVersion = AbiVersion { major: 0, minor: 3 };

impl AbiVersion {
    /// Whether a consumer built against `wanted` can use this runtime. Before 1.0 the minor
    /// must match exactly.
    #[must_use]
    pub const fn supports(self, wanted: Self) -> bool {
        if self.major != wanted.major {
            return false;
        }
        if self.major == 0 {
            return self.minor == wanted.minor;
        }
        self.minor >= wanted.minor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_negotiation() {
        let v = |major, minor| AbiVersion { major, minor };
        assert!(v(0, 1).supports(v(0, 1)));
        assert!(!v(0, 2).supports(v(0, 1)));
        assert!(v(1, 3).supports(v(1, 2)));
        assert!(!v(1, 2).supports(v(1, 3)));
        assert!(!v(2, 0).supports(v(1, 0)));
    }
}
