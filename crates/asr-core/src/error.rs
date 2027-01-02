// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! One error type for the whole runtime.
//!
//! An [`Error`] carries a kind, a `&'static str` context and optionally the capability that was
//! missing. It never carries runtime data: no key, no plaintext, no caller input, no path. That
//! makes INV-005 ("no intentional secret logging") hold by construction for every error that
//! reaches a log, and keeps the codes stable for the C ABI that will come later (ABI design in
//! docs/c-abi.md).

use core::fmt;

use crate::capability::Capability;

/// What went wrong. The numeric codes are part of the compatibility contract: never renumber a
/// variant, only add new ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A caller passed a value outside the documented range (a length, a version, a name).
    InvalidArgument,
    /// A capability the policy requires is not available in this process. Fail closed.
    CapabilityUnavailable,
    /// The operation is not allowed by the active policy.
    PolicyViolation,
    /// A policy document could not be parsed or validated.
    PolicyInvalid,
    /// A signature did not verify, or a signed document had no signature where one is required.
    SignatureInvalid,
    /// Authentication failed (wrong passphrase, wrong key).
    AuthenticationFailed,
    /// Authenticated data failed its check: a tampered ciphertext, a substituted object, a
    /// changed header.
    IntegrityFailure,
    /// The runtime is not in a state that allows this operation (for example, sealed).
    InvalidState,
    /// A handle is unknown, of the wrong kind, or was invalidated by sealing.
    HandleInvalid,
    /// A configured limit was reached (sensitive memory, object size, handle count).
    ResourceLimit,
    /// A cryptographic primitive failed in a way that is not an integrity failure.
    CryptoFailure,
    /// The operating system refused or failed a call.
    Platform,
    /// The operation is defined but ASR does not implement it (INV-024: never represented as
    /// implemented).
    NotImplemented,
    /// An encoded object has an unknown version or algorithm identifier.
    UnsupportedFormat,
}

impl ErrorKind {
    /// Stable numeric code, for the C ABI and for telemetry. Zero is reserved for success.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::InvalidArgument => 1,
            Self::CapabilityUnavailable => 2,
            Self::PolicyViolation => 3,
            Self::PolicyInvalid => 4,
            Self::SignatureInvalid => 5,
            Self::AuthenticationFailed => 6,
            Self::IntegrityFailure => 7,
            Self::InvalidState => 8,
            Self::HandleInvalid => 9,
            Self::ResourceLimit => 10,
            Self::CryptoFailure => 11,
            Self::Platform => 12,
            Self::NotImplemented => 13,
            Self::UnsupportedFormat => 14,
        }
    }

    /// A short, fixed name for the kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid argument",
            Self::CapabilityUnavailable => "capability unavailable",
            Self::PolicyViolation => "policy violation",
            Self::PolicyInvalid => "policy invalid",
            Self::SignatureInvalid => "signature invalid",
            Self::AuthenticationFailed => "authentication failed",
            Self::IntegrityFailure => "integrity failure",
            Self::InvalidState => "invalid state",
            Self::HandleInvalid => "handle invalid",
            Self::ResourceLimit => "resource limit",
            Self::CryptoFailure => "crypto failure",
            Self::Platform => "platform error",
            Self::NotImplemented => "not implemented",
            Self::UnsupportedFormat => "unsupported format",
        }
    }
}

/// An ASR error. Cheap to copy, and free of runtime data by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    context: &'static str,
    capability: Option<Capability>,
}

impl Error {
    /// A new error. `context` is a fixed string written in the source, never formatted data.
    #[must_use]
    pub const fn new(kind: ErrorKind, context: &'static str) -> Self {
        Self {
            kind,
            context,
            capability: None,
        }
    }

    /// The error for a missing capability, naming it.
    #[must_use]
    pub const fn capability_unavailable(capability: Capability, context: &'static str) -> Self {
        Self {
            kind: ErrorKind::CapabilityUnavailable,
            context,
            capability: Some(capability),
        }
    }

    /// The error for something ASR defines but does not implement.
    #[must_use]
    pub const fn not_implemented(capability: Capability, context: &'static str) -> Self {
        Self {
            kind: ErrorKind::NotImplemented,
            context,
            capability: Some(capability),
        }
    }

    /// What went wrong.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Where it went wrong, as a fixed string.
    #[must_use]
    pub const fn context(&self) -> &'static str {
        self.context
    }

    /// The capability involved, if any.
    #[must_use]
    pub const fn capability(&self) -> Option<Capability> {
        self.capability
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.capability {
            Some(capability) => {
                write!(
                    f,
                    "{}: {} ({})",
                    self.kind.name(),
                    self.context,
                    capability.name()
                )
            }
            None => write!(f, "{}: {}", self.kind.name(), self.context),
        }
    }
}

impl std::error::Error for Error {}

/// The result type of the runtime.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_non_zero() {
        let kinds = [
            ErrorKind::InvalidArgument,
            ErrorKind::CapabilityUnavailable,
            ErrorKind::PolicyViolation,
            ErrorKind::PolicyInvalid,
            ErrorKind::SignatureInvalid,
            ErrorKind::AuthenticationFailed,
            ErrorKind::IntegrityFailure,
            ErrorKind::InvalidState,
            ErrorKind::HandleInvalid,
            ErrorKind::ResourceLimit,
            ErrorKind::CryptoFailure,
            ErrorKind::Platform,
            ErrorKind::NotImplemented,
            ErrorKind::UnsupportedFormat,
        ];
        let mut codes: Vec<i32> = kinds.iter().map(|k| k.code()).collect();
        assert!(codes.iter().all(|c| *c > 0));
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), kinds.len());
    }

    /// Every variant with its pinned code and name. The `match` has no wildcard, so a new
    /// variant fails to compile until it is listed here. Changing a value is a breaking change
    /// to the C ABI and to telemetry: never edit this table to make a test pass.
    #[test]
    fn every_error_kind_has_its_pinned_code_and_name() {
        fn pinned(kind: ErrorKind) -> (i32, &'static str) {
            match kind {
                ErrorKind::InvalidArgument => (1, "invalid argument"),
                ErrorKind::CapabilityUnavailable => (2, "capability unavailable"),
                ErrorKind::PolicyViolation => (3, "policy violation"),
                ErrorKind::PolicyInvalid => (4, "policy invalid"),
                ErrorKind::SignatureInvalid => (5, "signature invalid"),
                ErrorKind::AuthenticationFailed => (6, "authentication failed"),
                ErrorKind::IntegrityFailure => (7, "integrity failure"),
                ErrorKind::InvalidState => (8, "invalid state"),
                ErrorKind::HandleInvalid => (9, "handle invalid"),
                ErrorKind::ResourceLimit => (10, "resource limit"),
                ErrorKind::CryptoFailure => (11, "crypto failure"),
                ErrorKind::Platform => (12, "platform error"),
                ErrorKind::NotImplemented => (13, "not implemented"),
                ErrorKind::UnsupportedFormat => (14, "unsupported format"),
            }
        }
        let kinds = [
            ErrorKind::InvalidArgument,
            ErrorKind::CapabilityUnavailable,
            ErrorKind::PolicyViolation,
            ErrorKind::PolicyInvalid,
            ErrorKind::SignatureInvalid,
            ErrorKind::AuthenticationFailed,
            ErrorKind::IntegrityFailure,
            ErrorKind::InvalidState,
            ErrorKind::HandleInvalid,
            ErrorKind::ResourceLimit,
            ErrorKind::CryptoFailure,
            ErrorKind::Platform,
            ErrorKind::NotImplemented,
            ErrorKind::UnsupportedFormat,
        ];
        for kind in kinds {
            let (code, name) = pinned(kind);
            assert_eq!(kind.code(), code, "{kind:?}");
            assert_eq!(kind.name(), name, "{kind:?}");
        }
        // The list above is every variant: codes 1..=14, once each.
        let mut codes: Vec<i32> = kinds.iter().map(|k| k.code()).collect();
        codes.sort_unstable();
        assert_eq!(codes, (1..=14).collect::<Vec<i32>>());
    }

    #[test]
    fn display_names_the_missing_capability() {
        let e = Error::capability_unavailable(Capability::MemoryLock, "secret buffer");
        assert_eq!(
            e.to_string(),
            "capability unavailable: secret buffer (memory-lock)"
        );
    }
}
