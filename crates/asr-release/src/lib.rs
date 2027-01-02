// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Is the program that runs the one the signed Release lists?
//!
//! A Release is signed under an offline root. It
//! lists the SHA-384 of each program in its packages, and the installer leaves that list and its
//! signatures on the host. This crate checks them again when a program starts, and compares the
//! program with the list.
//!
//! - [`probe`] is what `asr_runtime::start` calls: it checks the running program and records
//!   [`Capability::ReleaseIntegrity`].
//! - [`check_running`] checks the running program, [`check_file`] a file that something else is about
//!   to run. The program `asr-release-check` is [`check_file`], for a unit's `ExecStartPre=`.
//! - [`chain`] is the check itself, over bytes, and [`format`](mod@format) reads the files.
//!
//! **What it finds:** a damaged file, a half-finished update and a wrong build.
//!
//! **A program replaced on purpose is stopped only by [`check_file`]**, run by the unit before the
//! program, and only if whoever replaced it cannot also write the installed files or change the
//! unit. [`probe`] and [`check_running`] are code in the program that was replaced: a replacement
//! leaves the call out, and nothing notices.
//!
//! **What it does not stop:** root, who can replace all of it; an older Release that was signed; a
//! Release signed with a stolen key; a changed shared library, kernel or configuration; a change in
//! memory after the start. It says nothing to anyone outside the host.
//!
//! The certificate's dates are read and never refuse a start, and revocation is not looked at: both
//! are the installer's to check. Otherwise a certificate that ran out would stop every server at its
//! next restart. [`Checked::certificate_in_date`] lets the caller say so in its log.
//!
//! This crate holds no key and signs nothing. Checking works on Linux only.

pub mod chain;
pub mod format;
#[cfg(target_os = "linux")]
mod host;

use asr_core::{Capability, CapabilityReport};
#[cfg(target_os = "linux")]
use asr_core::{CapabilityStatus, UnavailableReason};

#[cfg(target_os = "linux")]
pub use host::{check_file, check_running};

/// Which program this is, and where its Release's files are.
///
/// In a product all three are constants in its code, never read from configuration, the environment
/// or any input: whoever chose the folder would choose what counts as genuine. `asr_runtime` takes
/// an `Installed<'static>` for that reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Installed<'a> {
    /// The folder with the six files, or a link to it that is in the same folder, as the installer makes
    /// it. It, the folder it is in and every file must belong to root or to the program's own owner, and
    /// only that owner may write them. In a user namespace that maps neither owner this cannot be
    /// told, and the check is refused: run it with `ExecStartPre=+`, or where they are mapped.
    pub folder: &'a str,
    /// The project, as its Release names it: `my-server`.
    pub project: &'a str,
    /// The path the package installs the program at, as `BINARIES-<project>` lists it.
    pub program: &'a str,
}

/// A program that is the one its signed Release lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Checked {
    /// Whether today is inside the dates of the certificate that the Release was signed under. If
    /// not, the program is still the right one, and it is time to install a newer Release: log it.
    /// False too when the host's clock cannot be read.
    pub certificate_in_date: bool,
}

/// Check the running program and record [`Capability::ReleaseIntegrity`]: `Available` only if it is
/// the one its signed Release lists. With no `installed`, it is `Unavailable` as not configured.
#[cfg(target_os = "linux")]
pub fn probe(report: &mut CapabilityReport, installed: Option<&Installed<'_>>) -> Option<Checked> {
    let (reason, context) = match installed.map(check_running) {
        Some(Ok(checked)) => {
            report.set(Capability::ReleaseIntegrity, CapabilityStatus::Available);
            return Some(checked);
        }
        Some(Err(error)) => (UnavailableReason::ProbeFailed, error.context()),
        None => (
            UnavailableReason::NotConfigured,
            "the product does not say which installed release it is from",
        ),
    };
    report.set_with_reason(
        Capability::ReleaseIntegrity,
        CapabilityStatus::Unavailable(reason),
        context,
    );
    None
}

/// Only Linux has the check: elsewhere [`Capability::ReleaseIntegrity`] stays not implemented.
#[cfg(not(target_os = "linux"))]
pub fn probe(report: &mut CapabilityReport, _installed: Option<&Installed<'_>>) -> Option<Checked> {
    report.set_with_reason(
        Capability::ReleaseIntegrity,
        asr_core::CapabilityStatus::NotImplemented,
        "the check of the running program is built for Linux only",
    );
    None
}
