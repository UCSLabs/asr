// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Installed Releases for the tests of this crate and of `asr-runtime`, which includes this file by
//! its path. A set is signed under the certificates in `fixtures/`, which OpenSSL made: the seeds of
//! their Release signing keys are in `fixtures/make.sh`, and are worthless on purpose.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use asr_crypto::hash::sha384;
use asr_crypto::sign::{MlDsa87SigningKey, SignatureContext};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The project in every fixture.
pub const PROJECT: &str = "demo";

/// The files an installer leaves, in the order they are checked.
pub const NAMES: [&str; 6] = [
    "release-root.txt",
    "SHA384SUMS-demo.cert",
    "SHA384SUMS-demo.cert.sig",
    "SHA384SUMS-demo",
    "SHA384SUMS-demo.sig",
    "BINARIES-demo",
];

/// Where a fixture of `asr-release` is.
pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../asr-release/tests/fixtures")
        .join(name)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A folder of its own, that only this user may write, removed when dropped.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new(name: &str) -> TestResult<Self> {
        let tag = u64::from_be_bytes(asr_crypto::random::array()?);
        let path =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("release-{name}-{tag:016x}"));
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        Ok(Self(path))
    }

    pub fn path(&self, name: &str) -> TestResult<String> {
        let path = self.0.join(name);
        Ok(path.to_str().ok_or("the test folder is not UTF-8")?.into())
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write a file that only its owner may write.
pub fn write(path: &Path, data: &[u8]) -> TestResult {
    fs::write(path, data)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

/// Copy a fixture's six files into a new folder `to`.
pub fn install_fixture(generation: &str, to: &Path) -> TestResult {
    fs::create_dir(to)?;
    fs::set_permissions(to, fs::Permissions::from_mode(0o755))?;
    for name in NAMES {
        write(&to.join(name), &fs::read(fixture(generation).join(name))?)?;
    }
    Ok(())
}

/// Install into a new folder `to` a Release that lists `programs`, given as (path, contents), signed
/// under the first fixture's certificate.
pub fn install(to: &Path, programs: &[(&str, &[u8])]) -> TestResult {
    install_fixture("gen1", to)?;
    let mut lines: Vec<(&str, String)> = programs
        .iter()
        .map(|(path, data)| (*path, hex(&sha384(data))))
        .collect();
    lines.sort();
    let mut binaries = format!("format: ucslabs-release-binaries-v1\nproject: {PROJECT}\n");
    for (path, digest) in lines {
        binaries.push_str(&format!("binary: {digest} {path}\n"));
    }
    let manifest = format!("{}  BINARIES-demo\n", hex(&sha384(binaries.as_bytes())));
    write(&to.join("BINARIES-demo"), binaries.as_bytes())?;
    sign_manifest(to, manifest.as_bytes())
}

/// Write `manifest` and its signature by the first fixture's Release signing key.
pub fn sign_manifest(to: &Path, manifest: &[u8]) -> TestResult {
    let context = SignatureContext::new(b"ucslabs-release-manifest-v1")?;
    let signature = MlDsa87SigningKey::from_seed(&[0x11; 32]).sign(manifest, context)?;
    write(&to.join("SHA384SUMS-demo"), manifest)?;
    write(&to.join("SHA384SUMS-demo.sig"), &signature)
}
