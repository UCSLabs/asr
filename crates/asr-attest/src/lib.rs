// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A host of ours proves to a verifier of ours how it started, and only then can open its root key.
//!
//! 1. The host asks to start. The verifier sends a [`message::Question`] with a fresh nonce.
//! 2. The host makes a new ML-KEM-1024 key pair and has its TPM quote the PCRs over a digest of the
//!    names, the question and the public key: [`message::Evidence`]. The quote is signed with
//!    HMAC-SHA-384 under a key that only this host's TPM and this verifier have.
//! 3. The verifier compares what the TPM says with its own list, **exactly**. If all of it is known, it
//!    wraps the host's part to the new public key. If not it gives nothing, and says to a person why.
//! 4. The host opens its root key with the part and the two halves that the TPM and the disk hold, and forgets the part.
//!
//! `host` is the host's side and `verifier` the verifier's, each behind a feature of its name. The
//! product brings the connection between them: nothing here opens one.
//!
//! **It proves something to that verifier only,** which has the same key and could make such a quote
//! itself. So it is no proof to anyone else, such as a customer. It does not show a change in memory,
//! or one made after the check.
//!
//! **Tested on a software TPM only.** One real TPM made a quote for `asr-tpm`'s test by hand
//! (`docs/tpm.md`), and no verifier took part. Which values a real host's start-up gives, and how often
//! they change, nobody has looked at yet.

#[cfg(feature = "host")]
#[cfg(target_os = "linux")]
pub mod host;
pub mod message;
pub mod programs;
pub mod statement;
#[cfg(feature = "verifier")]
pub mod verifier;

mod bytes;

/// The PCRs that show the start-up (part 1): the firmware and its drivers (0, 2), the boot loader
/// (4), Secure Boot (7), GRUB's commands with the kernel's command line, and the files that it read (8,
/// 9), the parts and the command line of a unified kernel image (11, 12), and shim's own keys (14).
///
/// A PCR that a host's boot loader leaves alone is all zeros, and the list says so. Not here: the
/// firmware's settings and the disk's partitions (1, 3, 5, 6), which change without a change of what runs.
pub const START_UP_PCRS: [u8; 9] = [0, 2, 4, 7, 8, 9, 11, 12, 14];

/// The PCR of the kernel's own list of the programs that ran (part 2).
pub const PROGRAMS_PCR: u8 = 10;

/// A PCR's value.
pub type Pcr = [u8; asr_crypto::hash::SHA384_LEN];

/// The values of [`START_UP_PCRS`], in that order: one start-up.
pub type StartUp = [Pcr; START_UP_PCRS.len()];

/// The length of the key that a host's TPM and a verifier share.
pub const KEY_LEN: usize = 48;

/// The length of a host's part.
pub const PART_LEN: usize = 32;

#[cfg(all(target_os = "linux", feature = "host", feature = "verifier"))]
#[cfg(test)]
mod tests;
