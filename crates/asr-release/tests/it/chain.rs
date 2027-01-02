// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The chain over bytes, against Releases signed by OpenSSL through the release tooling
//! (`fixtures/make.sh`).

use std::fs;
use std::path::{Path, PathBuf};

use asr_core::ErrorKind;
use asr_crypto::hash::sha384;
use asr_release::chain::{Files, verify};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PROJECT: &str = "demo";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn files(generation: &str) -> TestResult<Files> {
    let read = |name: &str| fs::read(fixture(generation).join(name));
    Ok(Files {
        root: read("release-root.txt")?,
        certificate: read("SHA384SUMS-demo.cert")?,
        certificate_signature: read("SHA384SUMS-demo.cert.sig")?,
        manifest: read("SHA384SUMS-demo")?,
        manifest_signature: read("SHA384SUMS-demo.sig")?,
        binaries: read("BINARIES-demo")?,
    })
}

type Field = fn(&mut Files) -> &mut Vec<u8>;

/// Each file of a set, to change one at a time.
const EACH: [(&str, Field); 6] = [
    ("root", |f| &mut f.root),
    ("certificate", |f| &mut f.certificate),
    ("certificate signature", |f| &mut f.certificate_signature),
    ("manifest", |f| &mut f.manifest),
    ("manifest signature", |f| &mut f.manifest_signature),
    ("binaries", |f| &mut f.binaries),
];

fn refusal(project: &str, files: &Files) -> Option<ErrorKind> {
    verify(project, files).err().map(|e| e.kind())
}

#[test]
fn releases_signed_by_openssl_verify_under_each_root() -> TestResult {
    for (generation, program) in [("gen1", "demo-1"), ("gen2", "demo-2")] {
        let files = files(generation)?;
        let release = verify(PROJECT, &files)?;
        let digest = sha384(&fs::read(fixture(program))?);
        release.check("/usr/bin/demo", &digest)?;
        // The other program of the same Release is genuine too, and is not this one.
        let worker = sha384(&fs::read(fixture("demo-worker"))?);
        release.check("/usr/libexec/demo-worker", &worker)?;
        for (path, digest) in [
            ("/usr/bin/demo", &worker),
            ("/usr/libexec/demo-worker", &digest),
            ("/usr/bin/other", &digest),
        ] {
            let err = release.check(path, digest).err().map(|e| e.kind());
            assert_eq!(err, Some(ErrorKind::IntegrityFailure), "{path}");
        }
    }
    Ok(())
}

#[test]
fn the_certificates_dates_are_reported_and_refuse_nothing() -> TestResult {
    let files = files("gen1")?;
    let release = verify(PROJECT, &files)?;
    // 2026-12-01 to 2027-12-31.
    for (day, inside) in [
        (20_787, false),
        (20_788, true),
        (21_183, true),
        (21_184, false),
    ] {
        assert_eq!(release.in_date(day), inside, "{day}");
    }
    Ok(())
}

#[test]
fn a_change_anywhere_in_any_file_is_refused() -> TestResult {
    let good = files("gen1")?;
    for (name, field) in EACH {
        let mut changed = good.clone();
        let len = field(&mut changed).len();
        // Every byte of the short files; of the two signatures, a spread and both ends.
        let step = (len / 400).max(1);
        for at in (0..len).step_by(step).chain([len - 1]) {
            let byte = field(&mut changed).get_mut(at).ok_or("in range")?;
            *byte ^= 1;
            assert!(refusal(PROJECT, &changed).is_some(), "{name} byte {at}");
            *field(&mut changed).get_mut(at).ok_or("in range")? ^= 1;
        }
        for cut in [0, len - 1] {
            field(&mut changed).truncate(cut);
            assert!(refusal(PROJECT, &changed).is_some(), "{name} cut to {cut}");
            field(&mut changed).clone_from(field(&mut good.clone()));
        }
        field(&mut changed).push(b'\n');
        assert!(
            refusal(PROJECT, &changed).is_some(),
            "{name} with a newline"
        );
    }
    assert!(refusal(PROJECT, &good).is_none());
    Ok(())
}

#[test]
fn files_of_two_generations_do_not_mix() -> TestResult {
    let (old, new) = (files("gen1")?, files("gen2")?);
    for (name, field) in EACH {
        let mut mixed = old.clone();
        field(&mut mixed).clone_from(field(&mut new.clone()));
        assert!(refusal(PROJECT, &mixed).is_some(), "{name} of the new set");
    }
    // After a handover the installer writes the new root with the new set: the new root with the
    // whole old Release is refused, and the old root with the whole new one.
    let mut old_release = old.clone();
    old_release.root.clone_from(&new.root);
    assert_eq!(
        refusal(PROJECT, &old_release),
        Some(ErrorKind::SignatureInvalid)
    );
    let mut new_release = new.clone();
    new_release.root.clone_from(&old.root);
    assert_eq!(
        refusal(PROJECT, &new_release),
        Some(ErrorKind::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn a_root_file_that_says_another_generation_is_refused() -> TestResult {
    let mut files = files("gen1")?;
    let text = String::from_utf8(files.root.clone())?;
    files.root = text
        .replace("root-generation: 1", "root-generation: 2")
        .into_bytes();
    assert_eq!(refusal(PROJECT, &files), Some(ErrorKind::IntegrityFailure));
    Ok(())
}

#[test]
fn another_products_release_is_refused() -> TestResult {
    let files = files("gen1")?;
    assert_eq!(refusal("other", &files), Some(ErrorKind::IntegrityFailure));
    Ok(())
}
