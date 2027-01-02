// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Explicit capability discovery.
//!
//! Every security capability ASR knows about has one of three statuses in a
//! [`CapabilityReport`]:
//!
//! - [`CapabilityStatus::Available`]: probed in this process and shown to work.
//! - [`CapabilityStatus::Unavailable`]: probed, or known for this platform, and not working, with
//!   a reason.
//! - [`CapabilityStatus::NotImplemented`]: ASR defines it but has no implementation yet.
//!
//! A report starts with every capability `NotImplemented` ([`CapabilityReport::baseline`]). Only
//! code that implements a capability and has just probed it may mark it `Available`, so an
//! unimplemented provider can never be reported as working (INV-024). A policy states what it
//! requires, and [`CapabilityReport::require`] fails closed, naming the first capability that is
//! missing (INV-002, INV-018).
//!
//! A probe that finds a capability missing also says why, as a fixed string
//! ([`CapabilityReport::set_with_reason`]), and the error [`CapabilityReport::require`] returns
//! carries it, so a refusal names both the capability and its cause. Where a
//! probe gave none, the error says which of the three statuses, and which [`UnavailableReason`], it
//! found.

use std::collections::BTreeMap;

use crate::error::{Error, Result};

/// A security capability of the runtime, the platform or a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Capability {
    /// Secret buffers are overwritten before their memory is released (`zeroize`).
    ZeroizeOnDrop,
    /// The pages of a secret buffer are locked in RAM (`mlock`, `VirtualLock`), so the operating
    /// system does not write them to swap.
    MemoryLock,
    /// All of the process's current and future pages are locked (`mlockall`).
    ProcessMemoryLock,
    /// The process cannot be dumped by the kernel: `RLIMIT_CORE` is 0 and, on Linux, the process
    /// is not dumpable (`PR_SET_DUMPABLE` 0, which also refuses ptrace by other users). On
    /// Windows, through `asr-ffi` only: Windows Error Reporting is off for
    /// the process (`SEM_NOGPFAULTERRORBOX`) and a report that is made anyway holds no heap.
    CoreDumpSuppression,
    /// No debugger was attached when the process was hardened, and from then on no other
    /// unprivileged process may attach one or open the process's memory: on Linux the process is
    /// not dumpable (`PR_SET_DUMPABLE` 0, read back) and `TracerPid` is 0 for every thread
    /// (`/proc/self/task/<tid>/status`). An attach that was under way is waited for first, on a host that
    /// gives a way to (`asr_memory::process::waited_for_attaches_under_way`). It says nothing of
    /// memory another process of the same user opened before that, which stays open. It does not stop
    /// root or a process with `CAP_SYS_PTRACE`, and a tracer in a parent PID namespace reads as none.
    DebuggerProtection,
    /// No thread of the process can gain privileges by running a program: `no_new_privs` is set on
    /// every thread (`PR_SET_NO_NEW_PRIVS`, `NoNewPrivs` 1 in each `/proc/self/task/<tid>/status`),
    /// so a setuid or setgid bit or file capabilities grant nothing. Linux only.
    NoNewPrivileges,
    /// The program that runs is the one its signed Release lists: its SHA-384 is on the list, and the
    /// signatures lead from the list to the Release root key that the installer left on the host. Checked once, at start. It says nothing of shared libraries, the kernel or memory
    /// after that, and root can replace the check. Linux only.
    ReleaseIntegrity,
    /// Secret buffers live between inaccessible guard pages. Needs unsafe code in ASR, which needs
    /// an accepted UNSAFE record.
    GuardedAllocation,
    /// Secret pages are removed from the kernel's direct map (`memfd_secret`, Linux 5.14 and
    /// later). Needs unsafe code in ASR, as above.
    SecretMemory,
    /// The pure-Rust software cryptographic provider.
    SoftwareCrypto,
    /// Keys sealed to a TPM 2.0.
    Tpm2,
    /// Keys held by Windows CNG (Platform Crypto Provider).
    WindowsCng,
    /// Keys held by the Apple Secure Enclave or Keychain.
    AppleSecureEnclave,
    /// Keys held by a PKCS#11 token or HSM.
    Pkcs11,
    /// Keys held by a remote key-management service.
    RemoteKms,
    /// Hardware-backed attestation evidence.
    Attestation,
    /// A trusted execution environment or confidential VM.
    TrustedExecution,
    /// Local IPC to an isolated vault or signing service with peer identity checks.
    IsolatedService,
}

impl Capability {
    /// Every capability, in a fixed order.
    pub const ALL: [Self; 18] = [
        Self::ZeroizeOnDrop,
        Self::MemoryLock,
        Self::ProcessMemoryLock,
        Self::CoreDumpSuppression,
        Self::DebuggerProtection,
        Self::NoNewPrivileges,
        Self::ReleaseIntegrity,
        Self::GuardedAllocation,
        Self::SecretMemory,
        Self::SoftwareCrypto,
        Self::Tpm2,
        Self::WindowsCng,
        Self::AppleSecureEnclave,
        Self::Pkcs11,
        Self::RemoteKms,
        Self::Attestation,
        Self::TrustedExecution,
        Self::IsolatedService,
    ];

    /// The capability's name in policy files and reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroizeOnDrop => "zeroize-on-drop",
            Self::MemoryLock => "memory-lock",
            Self::ProcessMemoryLock => "process-memory-lock",
            Self::CoreDumpSuppression => "core-dump-suppression",
            Self::DebuggerProtection => "debugger-protection",
            Self::NoNewPrivileges => "no-new-privileges",
            Self::ReleaseIntegrity => "release-integrity",
            Self::GuardedAllocation => "guarded-allocation",
            Self::SecretMemory => "secret-memory",
            Self::SoftwareCrypto => "software-crypto",
            Self::Tpm2 => "tpm2",
            Self::WindowsCng => "windows-cng",
            Self::AppleSecureEnclave => "apple-secure-enclave",
            Self::Pkcs11 => "pkcs11",
            Self::RemoteKms => "remote-kms",
            Self::Attestation => "attestation",
            Self::TrustedExecution => "trusted-execution",
            Self::IsolatedService => "isolated-service",
        }
    }

    /// The capability with this policy name, if there is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }
}

/// Why a capability is not available.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnavailableReason {
    /// The operating system or architecture has no such facility.
    UnsupportedPlatform,
    /// The facility exists but the process may not use it (privilege, quota, `RLIMIT_MEMLOCK`).
    PermissionDenied,
    /// The facility was tried and failed.
    ProbeFailed,
    /// The facility needs deployment configuration that is not present.
    NotConfigured,
    /// Implementing it needs a decision that has not been taken (for example, an
    /// unsafe-code exception).
    AwaitingDecision,
}

impl UnavailableReason {
    /// A short, fixed name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "unsupported platform",
            Self::PermissionDenied => "permission denied",
            Self::ProbeFailed => "probe failed",
            Self::NotConfigured => "not configured",
            Self::AwaitingDecision => "awaiting decision",
        }
    }

    /// The context of a refusal for a required capability with this reason, when the probe gave
    /// none of its own.
    const fn refusal(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "required by policy; unavailable: unsupported platform",
            Self::PermissionDenied => "required by policy; unavailable: permission denied",
            Self::ProbeFailed => "required by policy; unavailable: probe failed",
            Self::NotConfigured => "required by policy; unavailable: not configured",
            Self::AwaitingDecision => "required by policy; unavailable: awaiting decision",
        }
    }
}

/// The status of one capability in this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityStatus {
    /// Probed and working.
    Available,
    /// Not working, with the reason.
    Unavailable(UnavailableReason),
    /// Defined by ASR, not implemented.
    NotImplemented,
}

impl CapabilityStatus {
    /// Whether the capability can be relied on.
    #[must_use]
    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }
}

/// The status of every capability, for one process at one time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityReport {
    statuses: BTreeMap<Capability, CapabilityStatus>,
    /// Why a capability is not available, as its probe said it; only for capabilities whose
    /// status came with a reason ([`CapabilityReport::set_with_reason`]).
    reasons: BTreeMap<Capability, &'static str>,
}

impl CapabilityReport {
    /// A report in which nothing is implemented. Providers overlay what they have probed.
    #[must_use]
    pub fn baseline() -> Self {
        Self {
            statuses: Capability::ALL
                .into_iter()
                .map(|c| (c, CapabilityStatus::NotImplemented))
                .collect(),
            reasons: BTreeMap::new(),
        }
    }

    /// Record a status found by a probe. Any reason recorded earlier for the capability is
    /// dropped.
    pub fn set(&mut self, capability: Capability, status: CapabilityStatus) {
        self.statuses.insert(capability, status);
        self.reasons.remove(&capability);
    }

    /// Record a status found by a probe with why, as a fixed string from the source, never
    /// formatted data. The reason is kept only when the status is not
    /// [`CapabilityStatus::Available`]: an available capability needs none.
    pub fn set_with_reason(
        &mut self,
        capability: Capability,
        status: CapabilityStatus,
        reason: &'static str,
    ) {
        self.set(capability, status);
        if !status.is_available() {
            self.reasons.insert(capability, reason);
        }
    }

    /// Why a capability is not available, as a fixed string: its probe's own reason when it gave
    /// one, else the status and its [`UnavailableReason`]. `None` for an available capability.
    #[must_use]
    pub fn reason(&self, capability: Capability) -> Option<&'static str> {
        match self.status(capability) {
            CapabilityStatus::Available => None,
            CapabilityStatus::Unavailable(reason) => Some(
                self.reasons
                    .get(&capability)
                    .copied()
                    .unwrap_or(reason.refusal()),
            ),
            CapabilityStatus::NotImplemented => Some(
                self.reasons
                    .get(&capability)
                    .copied()
                    .unwrap_or("required by policy; not implemented"),
            ),
        }
    }

    /// The status of one capability.
    #[must_use]
    pub fn status(&self, capability: Capability) -> CapabilityStatus {
        self.statuses
            .get(&capability)
            .copied()
            .unwrap_or(CapabilityStatus::NotImplemented)
    }

    /// Every capability and its status, in a fixed order.
    pub fn iter(&self) -> impl Iterator<Item = (Capability, CapabilityStatus)> + '_ {
        self.statuses.iter().map(|(c, s)| (*c, *s))
    }

    /// Succeed only if every required capability is available. The error names the first one
    /// that is not, says whether it is unavailable or not implemented, and carries why as its
    /// context ([`CapabilityReport::reason`]).
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::CapabilityUnavailable`] or [`crate::ErrorKind::NotImplemented`] for the
    /// first missing capability.
    pub fn require(&self, required: &[Capability]) -> Result<()> {
        for capability in required {
            let Some(reason) = self.reason(*capability) else {
                continue;
            };
            return Err(match self.status(*capability) {
                CapabilityStatus::NotImplemented => Error::not_implemented(*capability, reason),
                _ => Error::capability_unavailable(*capability, reason),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn baseline_marks_everything_not_implemented() {
        let report = CapabilityReport::baseline();
        for c in Capability::ALL {
            assert_eq!(report.status(c), CapabilityStatus::NotImplemented);
        }
    }

    #[test]
    fn names_round_trip_and_are_unique() {
        let mut names: Vec<&str> = Capability::ALL.iter().map(|c| c.name()).collect();
        for c in Capability::ALL {
            assert_eq!(Capability::from_name(c.name()), Some(c));
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Capability::ALL.len());
        assert_eq!(Capability::from_name("tpm"), None);
    }

    #[test]
    fn require_fails_closed_and_names_the_capability() {
        let mut report = CapabilityReport::baseline();
        report.set(Capability::ZeroizeOnDrop, CapabilityStatus::Available);
        report.set(
            Capability::MemoryLock,
            CapabilityStatus::Unavailable(UnavailableReason::PermissionDenied),
        );
        assert!(report.require(&[Capability::ZeroizeOnDrop]).is_ok());

        let err = report
            .require(&[Capability::ZeroizeOnDrop, Capability::MemoryLock])
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
        assert_eq!(err.capability(), Some(Capability::MemoryLock));

        let err = report.require(&[Capability::Tpm2]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotImplemented);
        assert_eq!(err.capability(), Some(Capability::Tpm2));
    }

    #[test]
    fn a_refusal_says_why() {
        let mut report = CapabilityReport::baseline();
        report.set(
            Capability::MemoryLock,
            CapabilityStatus::Unavailable(UnavailableReason::PermissionDenied),
        );
        report.set_with_reason(
            Capability::SecretMemory,
            CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform),
            "the probe's own reason",
        );
        // With no reason from the probe, the status's own.
        let err = report.require(&[Capability::MemoryLock]).unwrap_err();
        assert_eq!(
            err.context(),
            "required by policy; unavailable: permission denied"
        );
        let err = report.require(&[Capability::Tpm2]).unwrap_err();
        assert_eq!(err.context(), "required by policy; not implemented");
        // With one, that.
        let err = report.require(&[Capability::SecretMemory]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
        assert_eq!(err.context(), "the probe's own reason");
        assert_eq!(
            report.reason(Capability::SecretMemory),
            Some("the probe's own reason")
        );

        // A later status drops an earlier reason, and an available capability keeps none.
        report.set(
            Capability::SecretMemory,
            CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed),
        );
        assert_eq!(
            report.reason(Capability::SecretMemory),
            Some("required by policy; unavailable: probe failed")
        );
        report.set_with_reason(
            Capability::SecretMemory,
            CapabilityStatus::Available,
            "ignored",
        );
        assert_eq!(report.reason(Capability::SecretMemory), None);
        assert!(report.require(&[Capability::SecretMemory]).is_ok());
    }
}
