// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! How a product talks to its vault process.
//!
//! The keys are in a process of their own, `asr-vault-service`. A product asks it for results over a
//! Unix socket and never sees a key: this crate is the product's side, and it reaches no code that
//! signs or opens keys.
//!
//! - [`Vault`] is the connection: [`sign`](Vault::sign), [`seal`](Vault::seal),
//!   [`open`](Vault::open), [`make`](Vault::make) and [`rewrap`](Vault::rewrap), and
//!   [`load`](Vault::load), which hands over a key row and gives a [`Handle`] for this connection.
//! - [`frame`] is what goes over the socket, and [`row`] the few bytes of a key row that anyone may
//!   read. Both parse bytes from outside and both are fuzzed.
//! - [`probe`] is what `asr_runtime::start` calls: it asks the vault whether it is there, and records
//!   [`Capability::IsolatedService`].
//!
//! **The frames are not sealed.** Both ends are on one host and the kernel keeps the socket. Each end
//! asks the kernel who the other is before it sends or reads a byte, by user and never by process
//! number.
//!
//! **What it does not stop:** whoever controls the product can ask for whatever the product may ask
//! for, at the rate it may ask, until the product is stopped. The limits are the vault's, compiled
//! into it. Data that the vault opens is plain in the product.
//!
//! The socket works on Linux only.

pub mod frame;
pub mod row;
pub mod user;

#[cfg(target_os = "linux")]
mod client;
#[cfg(target_os = "linux")]
pub mod wire;

#[cfg(target_os = "linux")]
pub use client::{Handle, Made, Vault};

use asr_core::{Capability, CapabilityReport, CapabilityStatus};

/// Where a product's vault is and which user it runs as.
///
/// In a product both are constants in its code, never read from configuration, the environment or any
/// input: whoever chose them would choose who gets the product's messages. `asr_runtime` takes an
/// `InstalledVault<'static>` for that reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstalledVault<'a> {
    /// The path of the socket.
    pub socket: &'a str,
    /// The name of the vault's user, as `/etc/passwd` has it ([`user::user_of`]).
    pub user: &'a str,
}

/// How long [`probe`] waits for the vault.
#[cfg(target_os = "linux")]
const PROBE: core::time::Duration = core::time::Duration::from_secs(5);

/// Ask the product's vault whether it is there, and record [`Capability::IsolatedService`]:
/// `Available` only if a process of the vault's user answered in this protocol. With no `vault`, it
/// is `Unavailable` as not configured.
///
/// It says that the vault runs, not that the product uses it or what the vault allows.
#[cfg(target_os = "linux")]
pub fn probe(report: &mut CapabilityReport, vault: Option<&InstalledVault<'_>>) {
    use asr_core::UnavailableReason;
    let (reason, context) = match vault.map(|v| Vault::connect(v, PROBE)) {
        Some(Ok(_)) => {
            report.set(Capability::IsolatedService, CapabilityStatus::Available);
            return;
        }
        Some(Err(error)) => (UnavailableReason::ProbeFailed, error.context()),
        None => (
            UnavailableReason::NotConfigured,
            "the product does not say where its vault is",
        ),
    };
    report.set_with_reason(
        Capability::IsolatedService,
        CapabilityStatus::Unavailable(reason),
        context,
    );
}

/// Only Linux has the vault: elsewhere [`Capability::IsolatedService`] stays not implemented.
#[cfg(not(target_os = "linux"))]
pub fn probe(report: &mut CapabilityReport, _vault: Option<&InstalledVault<'_>>) {
    report.set_with_reason(
        Capability::IsolatedService,
        CapabilityStatus::NotImplemented,
        "the vault process is built for Linux only",
    );
}
