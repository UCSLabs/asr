// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What the release check reads of files that whoever can write the install folder controls
//! (`asr_release::format`).

use std::fmt::Write;

use asr_release::format::{Binaries, Certificate, Manifest, Root, program_path, project_name};

fn hex(out: &mut String, digest: &[u8]) {
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
}

/// Every reader gets the same bytes. What one accepts has exactly one spelling: written again from
/// what was read, a list is the bytes that came in, so nothing in the file went unread.
pub fn check(data: &[u8]) {
    if let Ok(manifest) = Manifest::parse(data) {
        let mut again = String::new();
        for (name, digest) in manifest.entries() {
            hex(&mut again, digest);
            let _ = writeln!(again, "  {name}");
            assert_eq!(manifest.digest_of(name), Some(digest));
        }
        assert_eq!(again.as_bytes(), data);
    }
    if let Ok(binaries) = Binaries::parse(data) {
        assert!(project_name(binaries.project()));
        let mut again = format!(
            "format: ucslabs-release-binaries-v1\nproject: {}\n",
            binaries.project()
        );
        for (path, digest) in binaries.entries() {
            assert!(program_path(path));
            again.push_str("binary: ");
            hex(&mut again, digest);
            let _ = writeln!(again, " {path}");
        }
        assert_eq!(again.as_bytes(), data);
    }
    if let Ok(root) = Root::parse(data) {
        assert!(root.generation > 0);
    }
    if let Ok(certificate) = Certificate::parse(data) {
        assert!(certificate.generation > 0);
        assert!(certificate.not_before <= certificate.not_after);
    }
}
