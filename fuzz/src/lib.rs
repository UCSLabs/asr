// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The checks behind the fuzz targets of ASR.
//!
//! Each module has one `check(data: &[u8])`. A target in `fuzz_targets/` calls it, and
//! `replay_tests.rs` calls the same function over every committed seed and every crash input in
//! `artifacts/`, so a crash that was fixed stays fixed under a plain `cargo test`.
//!
//! A check calls public APIs only and asserts only what must always hold. Nothing here holds a
//! real secret: the vault passphrase, the trust anchor, the keys of `jose_verify` and
//! `x509_verify`, the ML-KEM-1024 key of `kem_unwrap`, the wrapping key of `key_unwrap` and
//! the channel keys of `frame_open` are fixed test values, and the signing key of the
//! `policy_signature` seeds is generated when the seeds are made and thrown away.
//!
//! To rebuild the seeds in `corpus/` (all targets but `artefact_inspect` and
//! `artefact_requirements`, whose seeds are made by hand), run from this folder:
//!
//! ```text
//! cargo test --locked --lib -- --ignored regenerate_seeds
//! ```

pub mod artefact_inspect;
pub mod artefact_requirements;
pub mod attest_messages;
pub mod frame_open;
pub mod jose_verify;
pub mod kem_unwrap;
pub mod key_unwrap;
pub mod keyring_open;
pub mod object_open;
pub mod policy_parse;
pub mod policy_signature;
pub mod release_files;
pub mod storage_records;
pub mod tpm_answers;
pub mod vault_frames;
pub mod x509_verify;

/// One check: what a target feeds to the public API, and what it asserts.
pub type Check = fn(&[u8]);

/// A check, by the name of its target. The replay test walks this list.
pub const CHECKS: [(&str, Check); 16] = [
    ("policy_parse", policy_parse::check),
    ("policy_signature", policy_signature::check),
    ("object_open", object_open::check),
    ("keyring_open", keyring_open::check),
    ("artefact_inspect", artefact_inspect::check),
    ("artefact_requirements", artefact_requirements::check),
    ("storage_records", storage_records::check),
    ("jose_verify", jose_verify::check),
    ("kem_unwrap", kem_unwrap::check),
    ("key_unwrap", key_unwrap::check),
    ("x509_verify", x509_verify::check),
    ("frame_open", frame_open::check),
    ("release_files", release_files::check),
    ("vault_frames", vault_frames::check),
    ("tpm_answers", tpm_answers::check),
    ("attest_messages", attest_messages::check),
];

#[cfg(test)]
mod replay_tests;
#[cfg(test)]
mod seeds;
