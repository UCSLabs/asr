// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The verifier links no TPM code. `crate-boundaries.toml` sees both sides at once,
//! so it cannot say so.

use std::error::Error;
use std::process::Command;

fn linked(feature: &str) -> Result<String, Box<dyn Error>> {
    let tree = Command::new(env!("CARGO"))
        .args(["tree", "--locked", "--offline", "--prefix", "none"])
        .args(["--edges", "normal", "--package", "ucslabs-asr-attest"])
        .args(["--target", "x86_64-unknown-linux-gnu"])
        .args(["--no-default-features", "--features", feature])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    if !tree.status.success() {
        return Err(String::from_utf8_lossy(&tree.stderr).into());
    }
    Ok(String::from_utf8(tree.stdout)?)
}

#[test]
fn only_the_hosts_side_links_the_tpm() {
    let verifier = linked("verifier").unwrap();
    assert!(verifier.contains("ucslabs-asr-crypto "));
    assert!(!verifier.contains("ucslabs-asr-tpm "));
    assert!(linked("host").unwrap().contains("ucslabs-asr-tpm "));
}
