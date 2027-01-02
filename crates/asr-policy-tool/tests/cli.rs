// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_asr-policy");

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A unique temp directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TestResult<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("asr-policy-cli-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&dyn AsRef<std::ffi::OsStr>]) -> TestResult<Output> {
    let mut cmd = Command::new(BIN);
    for a in args {
        cmd.arg(a.as_ref());
    }
    Ok(cmd.output()?)
}

fn code(o: &Output) -> Option<i32> {
    o.status.code()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Write a seed-like file only its owner may read, as `sign` requires on Unix.
fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> TestResult {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn profile(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles")
        .join(format!("{name}.toml"))
}

#[test]
fn version_prints_exactly_the_name_and_version() -> TestResult {
    let o = run(&[&"--version"])?;
    assert_eq!(code(&o), Some(0));
    assert_eq!(
        stdout(&o),
        format!("asr-policy {}\n", env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}

#[test]
fn usage_errors_exit_2() -> TestResult {
    for args in [
        vec![],
        vec!["frobnicate"],
        vec!["validate"],
        vec!["verify", "x.toml"],
        vec!["sign", "x.toml"],
        vec!["keygen"],
        vec!["check"],
        vec!["validate", "--bogus", "x"],
        vec!["capabilities", "extra"],
    ] {
        let refs: Vec<&dyn AsRef<std::ffi::OsStr>> = args
            .iter()
            .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
            .collect();
        assert_eq!(code(&run(&refs)?), Some(2), "{args:?}");
    }
    let o = run(&[&"validate", &"/definitely/not/here.toml"])?;
    assert_eq!(code(&o), Some(2));
    assert_eq!(code(&run(&[&"--help"])?), Some(0));
    Ok(())
}

#[test]
fn validate_accepts_every_shipped_profile_and_rejects_a_bad_file() -> TestResult {
    let dir = TempDir::new()?;
    let mut args: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles"))? {
        args.push(entry?.path());
    }
    assert!(args.len() >= 2, "{args:?}");
    let mut cmd = Command::new(BIN);
    cmd.arg("validate").args(&args);
    let o = cmd.output()?;
    assert_eq!(code(&o), Some(0), "{}", stdout(&o));
    assert_eq!(
        stdout(&o).lines().filter(|l| l.contains(": ok (")).count(),
        args.len()
    );

    let bad = dir.join("bad.toml");
    std::fs::write(
        &bad,
        std::fs::read_to_string(profile("example-server"))?.replace("schema = 1", "schema = 9"),
    )?;
    let o = run(&[&"validate", &profile("example-client"), &bad])?;
    assert_eq!(code(&o), Some(1));
    let out = stdout(&o);
    assert!(out.contains("example-client.toml: ok"), "{out}");
    assert!(
        out.contains("bad.toml: INVALID: policy invalid: unsupported or missing schema version"),
        "{out}"
    );
    Ok(())
}

#[test]
fn keygen_sign_verify_round_trip() -> TestResult {
    let dir = TempDir::new()?;
    let (seed, public, sig) = (
        dir.join("seed.bin"),
        dir.join("pub.hex"),
        dir.join("example.sig"),
    );
    let policy = profile("example-server");

    let o = run(&[&"keygen", &"--seed-out", &seed, &"--public-out", &public])?;
    assert_eq!(code(&o), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    // SLH-DSA-SHA2-256s: a 96-byte seed (SK.seed, SK.prf, PK.seed) and a 64-byte public key.
    assert_eq!(std::fs::read(&seed)?.len(), 96);
    assert_eq!(std::fs::read_to_string(&public)?.trim().len(), 64 * 2);

    // Existing files are never overwritten.
    let o = run(&[
        &"keygen",
        &"--seed-out",
        &seed,
        &"--public-out",
        &dir.join("other.hex"),
    ])?;
    assert_eq!(code(&o), Some(2));
    assert!(!dir.join("other.hex").exists());
    let o = run(&[
        &"keygen",
        &"--seed-out",
        &dir.join("s2"),
        &"--public-out",
        &public,
    ])?;
    assert_eq!(code(&o), Some(2));
    assert!(!dir.join("s2").exists());

    let o = run(&[&"sign", &policy, &"--seed", &seed, &"--out", &sig])?;
    assert_eq!(code(&o), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        code(&run(&[&"sign", &policy, &"--seed", &seed, &"--out", &sig])?),
        Some(2),
        "no overwrite"
    );

    let o = run(&[
        &"verify",
        &policy,
        &"--signature",
        &sig,
        &"--anchor",
        &public,
    ])?;
    assert_eq!(code(&o), Some(0), "{}", stdout(&o));
    assert!(
        stdout(&o).contains("verified (example-server v1, production"),
        "{}",
        stdout(&o)
    );

    // A raw-bytes anchor works too.
    let raw = dir.join("pub.raw");
    let bytes: Vec<u8> = (0..64)
        .map(|i| {
            u8::from_str_radix(
                &std::fs::read_to_string(&public).unwrap_or_default().trim()[i * 2..i * 2 + 2],
                16,
            )
            .unwrap_or(0)
        })
        .collect();
    std::fs::write(&raw, &bytes)?;
    assert_eq!(
        code(&run(&[
            &"verify",
            &policy,
            &"--signature",
            &sig,
            &"--anchor",
            &raw
        ])?),
        Some(0)
    );

    // Another policy file does not verify under this signature.
    let o = run(&[
        &"verify",
        &profile("example-client"),
        &"--signature",
        &sig,
        &"--anchor",
        &public,
    ])?;
    assert_eq!(code(&o), Some(1));
    assert!(stdout(&o).contains("NOT VERIFIED"));

    // Nor does a tampered copy.
    let tampered = dir.join("tampered.toml");
    let signed = std::fs::read_to_string(&policy)?;
    let changed = signed.replace("version = 1", "version = 2");
    assert_ne!(changed, signed, "the copy is not tampered with");
    std::fs::write(&tampered, changed)?;
    assert_eq!(
        code(&run(&[
            &"verify",
            &tampered,
            &"--signature",
            &sig,
            &"--anchor",
            &public
        ])?),
        Some(1)
    );

    // A different anchor does not trust it.
    let (seed2, public2) = (dir.join("seed2.bin"), dir.join("pub2.hex"));
    assert_eq!(
        code(&run(&[
            &"keygen",
            &"--seed-out",
            &seed2,
            &"--public-out",
            &public2
        ])?),
        Some(0)
    );
    assert_eq!(
        code(&run(&[
            &"verify",
            &policy,
            &"--signature",
            &sig,
            &"--anchor",
            &public2
        ])?),
        Some(1)
    );
    // Both anchors given: fine.
    assert_eq!(
        code(&run(&[
            &"verify",
            &policy,
            &"--signature",
            &sig,
            &"--anchor",
            &public2,
            &"--anchor",
            &public
        ])?),
        Some(0)
    );
    Ok(())
}

#[test]
fn sign_accepts_a_hex_seed_and_refuses_bad_seeds_and_invalid_policies() -> TestResult {
    let dir = TempDir::new()?;
    let (seed, public, sig) = (dir.join("seed.bin"), dir.join("pub.hex"), dir.join("a.sig"));
    assert_eq!(
        code(&run(&[
            &"keygen",
            &"--seed-out",
            &seed,
            &"--public-out",
            &public
        ])?),
        Some(0)
    );
    let hex_seed = dir.join("seed.hex");
    let hex: String = std::fs::read(&seed)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    write_private(&hex_seed, format!("{hex}\n"))?;
    let policy = profile("example-client");
    assert_eq!(
        code(&run(&[
            &"sign", &policy, &"--seed", &hex_seed, &"--out", &sig
        ])?),
        Some(0)
    );
    assert_eq!(
        code(&run(&[
            &"verify",
            &policy,
            &"--signature",
            &sig,
            &"--anchor",
            &public
        ])?),
        Some(0)
    );

    let short = dir.join("short");
    write_private(&short, b"abc")?;
    // A 32-byte ML-DSA-87 seed, raw or in hex, as this tool wrote before policy keys moved to
    // SLH-DSA, is not a seed now.
    for (name, old_seed) in [
        ("ml-dsa.bin", vec![7u8; 32]),
        ("ml-dsa.hex", "07".repeat(32).into_bytes()),
    ] {
        let old = dir.join(name);
        write_private(&old, old_seed)?;
        let o = run(&[
            &"sign",
            &policy,
            &"--seed",
            &old,
            &"--out",
            &dir.join("e.sig"),
        ])?;
        assert_eq!(code(&o), Some(2), "{name}");
        let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(
            stderr.contains("seed file must hold 96 raw bytes or 192 hex characters"),
            "{stderr}"
        );
        assert!(!dir.join("e.sig").exists());
    }
    let o = run(&[
        &"sign",
        &policy,
        &"--seed",
        &short,
        &"--out",
        &dir.join("b.sig"),
    ])?;
    assert_eq!(code(&o), Some(2));
    assert!(!dir.join("b.sig").exists());
    let huge = dir.join("huge");
    write_private(&huge, vec![b'a'; 1000])?;
    assert_eq!(
        code(&run(&[
            &"sign",
            &policy,
            &"--seed",
            &huge,
            &"--out",
            &dir.join("c.sig")
        ])?),
        Some(2)
    );

    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "schema = 1\n")?;
    let o = run(&[
        &"sign",
        &bad,
        &"--seed",
        &seed,
        &"--out",
        &dir.join("d.sig"),
    ])?;
    assert_eq!(code(&o), Some(1));
    assert!(!dir.join("d.sig").exists());
    Ok(())
}

#[test]
fn keys_and_signatures_of_the_retired_parameter_sets_are_refused() -> TestResult {
    // Policies are signed with SLH-DSA-SHA2-256s only. An anchor file holding an
    // ML-DSA-87 public key (2592 bytes, format 2) or an ML-DSA-65 one (1952 bytes, format 1), raw
    // or hex, is not a key, and a signature file of format 3, 2 or 1 is not read.
    let dir = TempDir::new()?;
    let (seed, public, sig) = (dir.join("seed.bin"), dir.join("pub.hex"), dir.join("a.sig"));
    let policy = profile("example-server");
    assert_eq!(
        code(&run(&[
            &"keygen",
            &"--seed-out",
            &seed,
            &"--public-out",
            &public
        ])?),
        Some(0)
    );
    assert_eq!(
        code(&run(&[&"sign", &policy, &"--seed", &seed, &"--out", &sig])?),
        Some(0)
    );
    let signature = std::fs::read_to_string(&sig)?;
    assert!(signature.contains("format = 4\n"), "{signature}");
    assert!(
        signature.contains("algorithm = \"slh-dsa-sha2-256s\""),
        "{signature}"
    );

    for (name, bytes) in [
        ("ml-dsa-87.raw", vec![7u8; 2592]),
        ("ml-dsa-87.hex", "07".repeat(2592).into_bytes()),
        ("ml-dsa-65.raw", vec![7u8; 1952]),
        ("ml-dsa-65.hex", "07".repeat(1952).into_bytes()),
    ] {
        let old_key = dir.join(name);
        std::fs::write(&old_key, bytes)?;
        let o = run(&[
            &"verify",
            &policy,
            &"--signature",
            &sig,
            &"--anchor",
            &old_key,
        ])?;
        assert_eq!(code(&o), Some(2), "{name}");
        let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(
            stderr.contains("is not an SLH-DSA-SHA2-256s public key"),
            "{stderr}"
        );
    }

    for (format, algorithm) in [
        ("3", "slh-dsa-sha2-256s"),
        ("2", "ml-dsa-87"),
        ("1", "ml-dsa-65"),
    ] {
        let old_signature = dir.join(&format!("format-{format}.sig"));
        std::fs::write(
            &old_signature,
            signature
                .replace("format = 4", &format!("format = {format}"))
                .replace("slh-dsa-sha2-256s", algorithm),
        )?;
        let o = run(&[
            &"verify",
            &policy,
            &"--signature",
            &old_signature,
            &"--anchor",
            &public,
        ])?;
        assert_eq!(code(&o), Some(1), "format {format}");
        assert!(
            stdout(&o).contains("unsupported signature file format"),
            "{}",
            stdout(&o)
        );
    }
    Ok(())
}

#[test]
fn verify_refuses_a_development_mode_policy_even_when_signed() -> TestResult {
    let dir = TempDir::new()?;
    let (seed, public, sig, policy) = (
        dir.join("s"),
        dir.join("p"),
        dir.join("x.sig"),
        dir.join("dev.toml"),
    );
    assert_eq!(
        code(&run(&[
            &"keygen",
            &"--seed-out",
            &seed,
            &"--public-out",
            &public
        ])?),
        Some(0)
    );
    std::fs::write(
        &policy,
        std::fs::read_to_string(profile("example-server"))?
            .replace("mode = \"production\"", "mode = \"development\""),
    )?;
    assert_eq!(
        code(&run(&[&"sign", &policy, &"--seed", &seed, &"--out", &sig])?),
        Some(0)
    );
    assert_eq!(
        code(&run(&[
            &"verify",
            &policy,
            &"--signature",
            &sig,
            &"--anchor",
            &public
        ])?),
        Some(1)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn keygen_creates_the_seed_file_with_mode_0600() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new()?;
    let seed = dir.join("seed");
    assert_eq!(
        code(&run(&[
            &"keygen",
            &"--seed-out",
            &seed,
            &"--public-out",
            &dir.join("pub")
        ])?),
        Some(0)
    );
    assert_eq!(
        std::fs::metadata(&seed)?.permissions().mode() & 0o777,
        0o600
    );
    Ok(())
}

#[test]
fn capabilities_lists_every_capability() -> TestResult {
    let o = run(&[&"capabilities"])?;
    assert_eq!(code(&o), Some(0));
    let out = stdout(&o);
    for c in asr_core::Capability::ALL {
        assert!(
            out.contains(&format!("{}: ", c.name())),
            "{} missing in {out}",
            c.name()
        );
    }
    assert!(out.contains("software-crypto: available"), "{out}");
    assert!(out.contains("zeroize-on-drop: available"), "{out}");
    // Unimplemented providers are never reported as working (INV-024).
    assert!(out.contains("tpm2: not-implemented"), "{out}");
    assert!(out.contains("pkcs11: not-implemented"), "{out}");
    Ok(())
}

#[test]
fn check_reports_the_result_for_a_profile() -> TestResult {
    let o = run(&[&"check", &profile("example-server")])?;
    let out = stdout(&o);
    // The result depends on the host (memory lock, core dumps), but it is always explicit.
    match code(&o) {
        Some(0) => assert!(
            out.contains("example-server.toml: ok, this host meets the policy"),
            "{out}"
        ),
        Some(1) => assert!(out.contains("example-server.toml: FAILED: "), "{out}"),
        other => return Err(format!("unexpected exit {other:?}: {out}").into()),
    }
    Ok(())
}

#[test]
fn check_fails_for_p1_and_up_as_not_implemented() -> TestResult {
    let dir = TempDir::new()?;
    for p in ["P1", "P2", "P3", "P4"] {
        let file = dir.join(&format!("{p}.toml"));
        std::fs::write(
            &file,
            std::fs::read_to_string(profile("example-server"))?
                .replace("profile = \"P0\"", &format!("profile = \"{p}\""))
                .replace("\"core-dump-suppression\", ", "")
                .replace("\"memory-lock\", ", "")
                .replace(
                    "memory-lock = \"required\"",
                    "memory-lock = \"best-effort\"",
                )
                .replace("mode = \"production\"", "mode = \"development\""),
        )?;
        let o = run(&[&"check", &file])?;
        assert_eq!(code(&o), Some(1), "{p}");
        assert!(
            stdout(&o).contains("FAILED: not implemented:"),
            "{p}: {}",
            stdout(&o)
        );
    }
    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "nope")?;
    let o = run(&[&"check", &bad])?;
    assert_eq!(code(&o), Some(1));
    assert!(stdout(&o).contains("INVALID"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn sign_refuses_a_seed_file_its_group_or_others_may_read() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new()?;
    let (seed, public) = (dir.join("seed"), dir.join("pub"));
    assert_eq!(
        code(&run(&[
            &"keygen",
            &"--seed-out",
            &seed,
            &"--public-out",
            &public
        ])?),
        Some(0)
    );
    let policy = profile("example-client");
    for mode in [0o640, 0o620, 0o610, 0o604, 0o602, 0o601] {
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(mode))?;
        let sig = dir.join(&format!("{mode:o}.sig"));
        let o = run(&[&"sign", &policy, &"--seed", &seed, &"--out", &sig])?;
        assert_eq!(code(&o), Some(2), "mode {mode:o}");
        assert!(!sig.exists(), "mode {mode:o} wrote a signature");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("chmod 600"),
            "mode {mode:o}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o400))?;
    let sig = dir.join("owner-only.sig");
    assert_eq!(
        code(&run(&[&"sign", &policy, &"--seed", &seed, &"--out", &sig])?),
        Some(0)
    );
    Ok(())
}

/// Every shipped profile, by name.
fn shipped_profiles() -> TestResult<Vec<String>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "toml") {
            let stem = path.file_stem().and_then(|s| s.to_str()).ok_or("name")?;
            names.push(stem.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// The value of `key = [...]` in the `[build.artefact]` table of a profile, as written there.
fn artefact_list(profile_text: &str, key: &str) -> TestResult<Vec<String>> {
    let table = profile_text
        .split("[build.artefact]")
        .nth(1)
        .ok_or("no [build.artefact]")?;
    let line = table
        .lines()
        .find(|l| l.starts_with(&format!("{key} = ")))
        .ok_or("no list")?;
    let inside = line
        .split_once('[')
        .and_then(|(_, r)| r.split_once(']'))
        .ok_or("not a list")?
        .0;
    Ok(inside
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_owned())
        .filter(|s| !s.is_empty())
        .collect())
}

#[test]
fn artefact_requirements_writes_every_shipped_profile_s_lists() -> TestResult {
    let dir = TempDir::new()?;
    for name in shipped_profiles()? {
        let out = dir.join(&format!("{name}.req"));
        let o = run(&[&"artefact-requirements", &profile(&name), &"--out", &out])?;
        assert_eq!(
            code(&o),
            Some(0),
            "{name}: {}{}",
            stdout(&o),
            String::from_utf8_lossy(&o.stderr)
        );
        let written = std::fs::read_to_string(&out)?;
        let text = std::fs::read_to_string(profile(&name))?;
        let mut lines = written.lines();
        assert_eq!(lines.next(), Some("asr-artefact-requirements 1"), "{name}");
        let comment = lines.next().ok_or("no comment")?;
        assert!(
            comment.starts_with(&format!("# from policy {name} version ")),
            "{comment}"
        );
        assert!(comment.ends_with(", signature not checked"), "{comment}");
        // The same properties per format as the profile; the order within a list is the
        // policy's own (a set), not the file's.
        let mut expected = Vec::new();
        for format in ["elf", "pe", "macho"] {
            let mut list = artefact_list(&text, format)?;
            if !list.is_empty() {
                list.sort();
                expected.push((format.to_owned(), list));
            }
        }
        let mut found = Vec::new();
        for line in lines {
            let (format, list) = line.split_once(' ').ok_or("not a format line")?;
            let mut list: Vec<String> = list.split(',').map(str::to_owned).collect();
            list.sort();
            found.push((format.to_owned(), list));
        }
        assert_eq!(found, expected, "{name}");
        // Never over an existing file.
        let o = run(&[&"artefact-requirements", &profile(&name), &"--out", &out])?;
        assert_eq!(code(&o), Some(2), "{name}");
        assert_eq!(std::fs::read_to_string(&out)?, written, "{name}");
    }
    Ok(())
}

#[test]
fn artefact_requirements_verifies_a_signature_when_given_one() -> TestResult {
    let dir = TempDir::new()?;
    let (seed, public, sig, other_public) = (
        dir.join("seed"),
        dir.join("pub"),
        dir.join("example.sig"),
        dir.join("other.pub"),
    );
    let policy = profile("example-server");
    for (s, p) in [(&seed, &public), (&dir.join("other.seed"), &other_public)] {
        let o = run(&[&"keygen", &"--seed-out", s, &"--public-out", p])?;
        assert_eq!(code(&o), Some(0));
    }
    let o = run(&[&"sign", &policy, &"--seed", &seed, &"--out", &sig])?;
    assert_eq!(code(&o), Some(0));

    let out = dir.join("ok.req");
    let o = run(&[
        &"artefact-requirements",
        &policy,
        &"--signature",
        &sig,
        &"--anchor",
        &public,
        &"--out",
        &out,
    ])?;
    assert_eq!(code(&o), Some(0), "{}", stdout(&o));
    let written = std::fs::read_to_string(&out)?;
    assert!(
        written.contains(", signature verified, signer sha384:"),
        "{written}"
    );

    // The wrong anchor: nothing is written.
    let out = dir.join("wrong-anchor.req");
    let o = run(&[
        &"artefact-requirements",
        &policy,
        &"--signature",
        &sig,
        &"--anchor",
        &other_public,
        &"--out",
        &out,
    ])?;
    assert_eq!(code(&o), Some(1), "{}", stdout(&o));
    assert!(stdout(&o).contains("NOT VERIFIED, nothing written"));
    assert!(!out.exists());

    // A policy changed after signing, still valid: nothing is written.
    let edited = dir.join("edited.toml");
    std::fs::write(
        &edited,
        format!(
            "{}# edited
",
            std::fs::read_to_string(&policy)?
        ),
    )?;
    let out = dir.join("edited.req");
    let o = run(&[
        &"artefact-requirements",
        &edited,
        &"--signature",
        &sig,
        &"--anchor",
        &public,
        &"--out",
        &out,
    ])?;
    assert_eq!(code(&o), Some(1), "{}", stdout(&o));
    assert!(stdout(&o).contains("NOT VERIFIED, nothing written"));
    assert!(!out.exists());
    Ok(())
}

#[test]
fn artefact_requirements_refuses_development_and_empty_policies() -> TestResult {
    let dir = TempDir::new()?;
    let text = std::fs::read_to_string(profile("example-server"))?;

    let dev = dir.join("dev.toml");
    std::fs::write(
        &dev,
        text.replace("mode = \"production\"", "mode = \"development\""),
    )?;
    let out = dir.join("dev.req");
    let o = run(&[&"artefact-requirements", &dev, &"--out", &out])?;
    assert_eq!(code(&o), Some(1), "{}", stdout(&o));
    assert!(
        stdout(&o).contains("REFUSED, nothing written"),
        "{}",
        stdout(&o)
    );
    assert!(!out.exists());

    // Every list emptied: the policy may parse, but it gives nothing to check against.
    let mut empty = String::new();
    let mut in_artefact = false;
    for line in text.lines() {
        if line.starts_with('[') {
            in_artefact = line == "[build.artefact]";
        }
        let key = line.split(" = ").next().unwrap_or_default();
        if in_artefact && ["elf", "pe", "macho"].contains(&key) {
            empty.push_str(&format!("{key} = []\n"));
        } else {
            empty.push_str(line);
            empty.push('\n');
        }
    }
    let empty_path = dir.join("empty.toml");
    std::fs::write(&empty_path, empty)?;
    let out = dir.join("empty.req");
    let o = run(&[&"artefact-requirements", &empty_path, &"--out", &out])?;
    assert_eq!(code(&o), Some(1), "{}", stdout(&o));
    assert!(!out.exists());

    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "schema = 1\n")?;
    let o = run(&[
        &"artefact-requirements",
        &bad,
        &"--out",
        &dir.join("bad.req"),
    ])?;
    assert_eq!(code(&o), Some(1));
    assert!(stdout(&o).contains("INVALID, nothing written"));
    assert!(!dir.join("bad.req").exists());
    Ok(())
}

#[test]
fn artefact_requirements_usage_errors_exit_2() -> TestResult {
    let dir = TempDir::new()?;
    let policy = profile("example-server");
    let out = dir.join("x.req");
    let any = dir.join("any");
    std::fs::write(&any, "x")?;
    for args in [
        vec![
            &"artefact-requirements" as &dyn AsRef<std::ffi::OsStr>,
            &policy,
        ],
        vec![&"artefact-requirements", &"--out", &out],
        vec![&"artefact-requirements", &policy, &policy, &"--out", &out],
        vec![
            &"artefact-requirements",
            &policy,
            &"--out",
            &out,
            &"--anchor",
            &any,
        ],
        vec![
            &"artefact-requirements",
            &policy,
            &"--out",
            &out,
            &"--signature",
            &any,
        ],
        vec![
            &"artefact-requirements",
            &policy,
            &"--out",
            &out,
            &"--out",
            &out,
        ],
        vec![
            &"artefact-requirements",
            &policy,
            &"--out",
            &out,
            &"--bogus",
            &any,
        ],
    ] {
        let o = run(&args)?;
        assert_eq!(code(&o), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(!out.exists());
    }
    Ok(())
}
