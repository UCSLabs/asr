// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Replays every committed seed and every crash input through the check of its target.
//!
//! `corpus/<target>/` holds the seeds that CI also feeds to the fuzzer. `artifacts/<target>/`
//! holds what a fuzzer run left behind (it is not committed; a crash that is fixed gets a
//! regression test or a seed). Both run here under a plain `cargo test`, with no fuzzing engine.

use std::fs;
use std::path::{Path, PathBuf};

use crate::CHECKS;

fn files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    out.sort();
    out
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn every_target_has_seeds_and_every_seed_passes() {
    for (name, check) in CHECKS {
        let seeds = files(&root().join("corpus").join(name));
        assert!(
            !seeds.is_empty(),
            "target {name} has no seed in corpus/{name}"
        );
        for path in seeds {
            let data =
                fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            check(&data);
        }
    }
}

#[test]
fn every_crash_input_passes() {
    for (name, check) in CHECKS {
        for path in files(&root().join("artifacts").join(name)) {
            let data =
                fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            check(&data);
        }
    }
}

/// Every `[[bin]]` target in `Cargo.toml` has a check in [`CHECKS`], and so seeds and a replay
/// here; and every check has a target the fuzzer runs.
#[test]
fn every_fuzz_target_has_a_check() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).expect("read Cargo.toml");
    let mut bins = Vec::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin
            && let Some(name) = line
                .strip_prefix("name = \"")
                .and_then(|rest| rest.strip_suffix('"'))
        {
            bins.push(name.to_owned());
        }
    }
    let mut checks: Vec<String> = CHECKS.iter().map(|(name, _)| (*name).to_owned()).collect();
    bins.sort();
    checks.sort();
    assert!(!bins.is_empty(), "Cargo.toml has no [[bin]] target");
    assert_eq!(bins, checks, "the fuzz targets and CHECKS differ");
}

#[test]
fn every_corpus_folder_belongs_to_a_target() {
    let Ok(entries) = fs::read_dir(root().join("corpus")) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            CHECKS.iter().any(|(target, _)| *target == name),
            "corpus/{name} belongs to no target"
        );
    }
}

#[test]
fn every_seed_is_small() {
    for (name, _) in CHECKS {
        for path in files(&root().join("corpus").join(name)) {
            let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            assert!(len < 70_000, "{} is {len} bytes", path.display());
        }
    }
}
