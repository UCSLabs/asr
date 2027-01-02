// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What this crate links: nothing that signs, derives keys or agrees on one. Read from
//! `Cargo.lock`, which counts optional and other platforms' dependencies too, so the test may refuse
//! too much and cannot miss an edge. `crate-boundaries.toml` says the same to CI.

use std::collections::{BTreeMap, BTreeSet};

const LOCK: &str = include_str!("../../../Cargo.lock");

fn graph() -> BTreeMap<&'static str, BTreeSet<&'static str>> {
    let mut out: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for package in LOCK.split("[[package]]").skip(1) {
        let mut lines = package.lines().map(str::trim);
        let name = lines
            .find_map(|line| line.strip_prefix("name = "))
            .unwrap()
            .trim_matches('"');
        let needs = lines
            .skip_while(|line| *line != "dependencies = [")
            .skip(1)
            .take_while(|line| *line != "]")
            .filter_map(|line| line.trim_matches(['"', ',']).split(' ').next());
        out.entry(name).or_default().extend(needs);
    }
    out
}

fn linked(start: &'static str) -> BTreeSet<&'static str> {
    let graph = graph();
    let (mut seen, mut todo) = (BTreeSet::new(), vec![start]);
    while let Some(name) = todo.pop() {
        if seen.insert(name) {
            todo.extend(graph[name].iter());
        }
    }
    seen
}

#[test]
fn no_code_that_signs_or_makes_keys_is_linked() {
    const REFUSED: [&str; 14] = [
        "ucslabs-asr-crypto",
        "ucslabs-asr-primitives",
        "ucslabs-asr-policy",
        "ucslabs-asr-secrets",
        "ucslabs-asr-storage",
        "ucslabs-asr-runtime",
        "ml-dsa",
        "slh-dsa",
        "ml-kem",
        "signature",
        "hmac",
        "hkdf",
        "argon2",
        "sha2",
    ];
    let seal = linked("ucslabs-asr-seal");
    // Given that the walk reaches what is two edges away
    for known in [
        "ucslabs-asr-core",
        "ucslabs-asr-memory",
        "aes-gcm-siv",
        "polyval",
        "aes",
    ] {
        assert!(seal.contains(known), "{known}");
    }
    // Then none of these is there, and each is somewhere in the workspace, so its name is right
    let whole = graph();
    for refused in REFUSED {
        assert!(whole.contains_key(refused), "{refused} is not a crate here");
        assert!(!seal.contains(refused), "asr-seal links {refused}");
    }
    // And the same walk does find signing where it is
    assert!(linked("ucslabs-asr-crypto").contains("ml-dsa"));
}
