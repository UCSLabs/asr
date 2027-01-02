// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Protection profiles and the capability check.
//!
//! Profiles do not inherit: each lists its own complete requirement set.

use asr_core::{Capability, CapabilityReport, Error, Result};

use crate::model::{MemoryLockPolicy, Policy, ProtectionProfile};

/// What a profile requires: every capability in `all_of`, and at least one in `any_of` (when
/// `any_of` is not empty).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileRequirements {
    /// All of these.
    pub all_of: &'static [Capability],
    /// At least one of these, unless empty.
    pub any_of: &'static [Capability],
}

impl ProtectionProfile {
    /// This profile's own requirement set.
    ///
    /// P4 lists `pkcs11` here, but evaluation of tamper-resistant hardware cannot be probed, so
    /// [`Policy::check_capabilities`] never succeeds for P4 (see there).
    #[must_use]
    pub const fn requirements(self) -> ProfileRequirements {
        match self {
            Self::P0 => ProfileRequirements {
                all_of: &[Capability::ZeroizeOnDrop, Capability::SoftwareCrypto],
                any_of: &[],
            },
            Self::P1 => ProfileRequirements {
                all_of: &[Capability::ZeroizeOnDrop, Capability::SoftwareCrypto],
                any_of: &[
                    Capability::Tpm2,
                    Capability::WindowsCng,
                    Capability::AppleSecureEnclave,
                ],
            },
            Self::P2 => ProfileRequirements {
                all_of: &[Capability::ZeroizeOnDrop, Capability::SoftwareCrypto],
                any_of: &[Capability::RemoteKms, Capability::IsolatedService],
            },
            Self::P3 => ProfileRequirements {
                all_of: &[Capability::TrustedExecution, Capability::Attestation],
                any_of: &[],
            },
            Self::P4 => ProfileRequirements {
                all_of: &[Capability::Pkcs11],
                any_of: &[],
            },
        }
    }

    /// A one-line description.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::P0 => "software-hardened",
            Self::P1 => "hardware-backed, device-bound",
            Self::P2 => "independently authorised, online",
            Self::P3 => "hardware-isolated execution",
            Self::P4 => "evaluated tamper-resistant hardware",
        }
    }
}

impl Policy {
    /// Every capability the policy requires, in a fixed order: the profile's all-of set, the
    /// policy's `require-capabilities`, and `memory-lock` when `memory-lock = "required"`.
    #[must_use]
    pub fn required_capabilities(&self) -> Vec<Capability> {
        let mut set: std::collections::BTreeSet<Capability> =
            self.profile.requirements().all_of.iter().copied().collect();
        set.extend(self.runtime.require_capabilities.iter().copied());
        if self.runtime.memory_lock == MemoryLockPolicy::Required {
            set.insert(Capability::MemoryLock);
        }
        set.into_iter().collect()
    }

    /// The profile's any-of set (empty means none).
    #[must_use]
    pub const fn required_any_of(&self) -> &'static [Capability] {
        self.profile.requirements().any_of
    }

    /// Check a capability report against this policy and fail closed.
    ///
    /// The first missing all-of capability is named; then, if the profile has an any-of set and
    /// none of it is available, the error names the first alternative. For P4 the check never
    /// succeeds: evaluation of tamper-resistant hardware cannot be probed, so the runtime alone
    /// can never show P4 is met (INV-024). It returns [`asr_core::ErrorKind::NotImplemented`]
    /// naming `pkcs11` while that is missing, then `attestation`.
    ///
    /// # Errors
    ///
    /// [`asr_core::ErrorKind::CapabilityUnavailable`] or [`asr_core::ErrorKind::NotImplemented`].
    pub fn check_capabilities(&self, report: &CapabilityReport) -> Result<()> {
        report.require(&self.required_capabilities())?;
        let any_of = self.required_any_of();
        if let Some(first) = any_of.first()
            && !any_of.iter().any(|c| report.status(*c).is_available())
        {
            return report.require(&[*first]);
        }
        if self.profile == ProtectionProfile::P4 {
            return Err(Error::not_implemented(
                Capability::Attestation,
                "P4 evaluation cannot be probed by the runtime",
            ));
        }
        Ok(())
    }
}
