// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Shared helpers. They return `Result`; only `#[test]` functions may unwrap.

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub const BASE: &str = r#"schema = 1

[policy]
id = "example-server"
mode = "production"
version = 1

[product]
name = "example-server"
trust-domain = "identity"
profile = "P0"

[build]
require-compiler-hardening = true
require-release-signing = true
require-dependency-verification = true
generate-sbom = true

[build.artefact]
elf = ["pie", "nx", "wx-segments-absent", "full-relro", "no-rpath"]
pe = ["pie", "nx", "high-entropy-aslr", "wx-segments-absent"]
macho = ["pie", "nx", "wx-segments-absent"]

[runtime]
require-capabilities = ["zeroize-on-drop", "memory-lock", "core-dump-suppression", "software-crypto"]
memory-lock = "required"
max-sensitive-bytes = 16777216
max-secret-buffers = 4096
session-idle-seconds = 900
session-max-seconds = 28800

[cryptography]
allowed-providers = ["software"]
prefer-hardware-provider = true
allow-raw-private-key-export = false
allow-implicit-downgrade = false
password-kdf = { memory-kib = 65536, iterations = 3, parallelism = 1 }
max-wraps-per-key = 1000000

[response]
verified-integrity-failure = "quarantine"
authentication-failure-limit = 5
preserve-encrypted-storage = true
preserve-audit-records = true

[deployment]
require = ["secure-boot", "disk-encryption", "dma-protection"]
prefer = ["tpm2"]
"#;

/// `text` with the one occurrence of `from` replaced by `to`; an error if `from` is not there
/// exactly once, so a typo in a test cannot turn it into a no-op.
pub fn mutate(text: &str, from: &str, to: &str) -> TestResult<String> {
    if text.matches(from).count() != 1 {
        return Err(format!("pattern {from:?} is not in the text exactly once").into());
    }
    Ok(text.replacen(from, to, 1))
}

pub fn base_with(from: &str, to: &str) -> TestResult<String> {
    mutate(BASE, from, to)
}

pub fn dev(text: &str) -> TestResult<String> {
    mutate(text, "mode = \"production\"", "mode = \"development\"")
}

pub fn key() -> asr_crypto::slh_dsa::SlhDsaSha2_256sSigningKey {
    use asr_crypto::slh_dsa::{SEED_LEN, SlhDsaSha2_256sSigningKey};
    let mut seed = [7u8; SEED_LEN];
    // Throwaway test key: mixed with OS randomness so no two runs share one.
    if let Ok(random) = asr_crypto::random::array::<SEED_LEN>() {
        seed = random;
    }
    SlhDsaSha2_256sSigningKey::from_seed(&seed)
}
