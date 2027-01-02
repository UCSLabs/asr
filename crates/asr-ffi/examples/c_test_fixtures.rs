// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Writes what the C test program and the C fuzz harness need (tests/c/run.sh): the shipped
//! example-client profile, its detached signature, and the raw public key it was signed with.
//!
//! The key is a throwaway made here, in memory, and dropped on exit: no seed is ever written, so
//! no signing key is left on a build or CI machine (INV-021).
//!
//! Usage: `cargo run --example c_test_fixtures -- OUTDIR`

use std::path::PathBuf;
use std::process::ExitCode;

use asr_crypto::slh_dsa::{SEED_LEN, SlhDsaSha2_256sSigningKey};

const PROFILE: &[u8] = include_bytes!("../../../profiles/example-client.toml");

fn write(dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let seed: [u8; SEED_LEN] = asr_crypto::random::array()?;
    let key = SlhDsaSha2_256sSigningKey::from_seed(&seed);
    let signature = asr_policy::sign_policy(PROFILE, &key)?;
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("policy.toml"), PROFILE)?;
    std::fs::write(dir.join("policy.sig"), signature)?;
    std::fs::write(dir.join("anchor.bin"), key.verifying_key().to_bytes())?;
    Ok(())
}

fn main() -> ExitCode {
    let Some(dir) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: c_test_fixtures OUTDIR");
        return ExitCode::from(2);
    };
    match write(&dir) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("c_test_fixtures: {error}");
            ExitCode::FAILURE
        }
    }
}
