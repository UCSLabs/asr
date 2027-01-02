// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR and the host's TPM 2.0, with symmetric keys only and no C library.
//!
//! - [`HostSeal`]: a root key that opens only on this host, started as it was when the key was
//!   sealed. Two random halves, one sealed in the TPM and one in a file, make the key that wraps it.
//! - The same value is the [`asr_core::StoreAnchor`] of one store: it authenticates the store's
//!   record, and a counter in the TPM refuses an old one.
//! - [`HostSeal::prepare_update`] and [`HostSeal::finish_update`]: for firmware updates. Two other
//!   counters refuse what was sealed before one. [`HostSeal::retire`] is for an update that nobody
//!   planned.
//! - [`HostSeal::enrol`] and [`HostSeal::quote`]: what `asr-attest` needs of the TPM.
//! - [`probe`] says whether this host's TPM can do all that. One that cannot does not qualify: there
//!   is no fallback to AES-128, SHA-256, RSA or ECC.
//!
//! **It does not stop** root on the running host, another system that starts under the same Secure
//! Boot keys, or someone who has a copy of the disk **and** a recording of the wire to the TPM. See
//! `docs/tpm.md`.
//!
//! **Tested on a software TPM** (`swtpm`), **and by hand on one real TPM** on 2026-12-30 and
//! 2026-12-31, before a seal had two counters, with no restart and no real firmware update.
//! `docs/tpm.md` says which, and how to try another (`examples/real_tpm.rs`).
//!
//! On anything but Linux only [`probe`] is here, and it says so.

#[cfg(target_os = "linux")]
pub mod answer;
#[cfg(target_os = "linux")]
mod file;
#[cfg(target_os = "linux")]
mod folder;
#[cfg(target_os = "linux")]
mod host;
#[cfg(target_os = "linux")]
mod object;
#[cfg(target_os = "linux")]
mod tpm;
#[cfg(target_os = "linux")]
mod wire;

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests;

use asr_core::{Capability, CapabilityReport};
use asr_memory::SensitiveMemory;

#[cfg(target_os = "linux")]
pub use host::{
    Expected, Export, HostSeal, NO_HALVES, QUOTE_KEY_LEN, Quote, Retired, VERIFIER_PART_LEN,
};
#[cfg(target_os = "linux")]
pub use tpm::Tpm;

/// Whether these bytes have the form of the host's file, and then whether writing it again gives the
/// same bytes, which it must. Nothing is authenticated: for the fuzz target.
#[cfg(target_os = "linux")]
#[must_use]
pub fn host_file_form(bytes: &[u8]) -> Option<bool> {
    let read = file::HostFile::parse(bytes).ok()?;
    let after = read
        .body
        .strip_prefix(file::HostFile::front().bytes())
        .and_then(|rest| rest.strip_prefix(read.half));
    Some(after == Some(read.file.back().bytes()))
}

/// Try the host's TPM and write the result for `tpm2`: `Available` only if it made an AES-256 storage
/// key, sealed something under PCR 7 of SHA-384 and a secret, and gave it back in an encrypted
/// session. It changes nothing in the TPM, so it does not try a counter, which [`HostSeal`] needs too:
/// that would wear the TPM's memory at each start.
///
/// Only the process that holds the keys may call it, as only that one may open the device (point 8).
pub fn probe(memory: &SensitiveMemory, report: &mut CapabilityReport) {
    #[cfg(target_os = "linux")]
    match Tpm::open().and_then(|mut tpm| host::try_it(&mut tpm, memory)) {
        Ok(()) => report.set(Capability::Tpm2, asr_core::CapabilityStatus::Available),
        Err(error) => report.set_with_reason(
            Capability::Tpm2,
            asr_core::CapabilityStatus::Unavailable(asr_core::UnavailableReason::ProbeFailed),
            error.context(),
        ),
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = memory;
        report.set(
            Capability::Tpm2,
            asr_core::CapabilityStatus::Unavailable(
                asr_core::UnavailableReason::UnsupportedPlatform,
            ),
        );
    }
}
