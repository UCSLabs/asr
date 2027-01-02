// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The `asr-inspect` binary.

use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run(args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_asr-inspect"))
        .args(args)
        .output()?)
}

fn own_exe() -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::env::current_exe()?
        .to_str()
        .ok_or("exe path is not UTF-8")?
        .to_owned())
}

#[test]
fn version_prints_and_exits_zero() -> TestResult {
    let out = run(&["--version"])?;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout)?,
        format!("asr-inspect {}\n", env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}

#[test]
fn requirements_met_exit_zero_and_print_every_property() -> TestResult {
    let exe = own_exe()?;
    let out = run(&["--require", "pie,nx", &exe])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert_eq!(stdout.lines().count(), asr_inspect::Property::ALL.len());
    assert!(stdout.lines().any(|l| l == format!("{exe}\tpie\tpresent")));
    assert!(stdout.lines().any(|l| l == format!("{exe}\tnx\tpresent")));
    assert!(!stdout.contains("FAIL"));
    Ok(())
}

#[test]
fn unmet_requirement_prints_fail_and_exits_one() -> TestResult {
    let exe = own_exe()?;
    // `no-rpath` is not applicable on PE and Mach-O and present on a clean ELF; `full-relro` and
    // `no-rpath` together cannot both be required of a PE, so use a property that is never
    // present on a test binary: a code signature blob.
    let out = run(&["--require=code-signature-blob-present", &exe])?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with(&format!("FAIL\t{exe}\tcode-signature-blob-present\t")))
    );
    Ok(())
}

#[test]
fn not_applicable_requirement_fails() -> TestResult {
    let exe = own_exe()?;
    let property = if cfg!(windows) {
        "full-relro"
    } else {
        "control-flow-guard"
    };
    let out = run(&["--require", property, &exe])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stdout)?.contains("FAIL\t"));
    Ok(())
}

#[test]
fn unknown_property_is_a_usage_error() -> TestResult {
    let exe = own_exe()?;
    for args in [
        vec!["--require", "no-such-thing", exe.as_str()],
        vec!["--require", "pie,", exe.as_str()],
        vec!["--require", "", exe.as_str()],
        vec!["--require"],
        vec!["--bogus", exe.as_str()],
        vec![],
    ] {
        let out = run(&args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    Ok(())
}

#[test]
fn unreadable_or_unparsable_files_exit_two() -> TestResult {
    let out = run(&["definitely-missing-file.bin"])?;
    assert_eq!(out.status.code(), Some(2));
    // A source file is not an executable.
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let out = run(&[source])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    // A directory is not a regular file.
    let out = run(&[env!("CARGO_MANIFEST_DIR")])?;
    assert_eq!(out.status.code(), Some(2));
    Ok(())
}

#[test]
fn an_error_in_one_file_does_not_hide_the_others() -> TestResult {
    let exe = own_exe()?;
    let out = run(&["missing.bin", &exe])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stdout)?.contains("\tpie\t"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_is_a_usage_error_not_a_panic() -> TestResult {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let bad = OsString::from_vec(vec![b'a', 0xff, 0xfe, b'z']);
    let out = Command::new(env!("CARGO_BIN_EXE_asr-inspect"))
        .arg(&bad)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));
    Ok(())
}

#[cfg(windows)]
#[test]
fn unpaired_surrogate_argument_is_a_usage_error_not_a_panic() -> TestResult {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    let bad = OsString::from_wide(&[0x61, 0xD800, 0x7A]);
    assert!(bad.to_str().is_none());
    let out = Command::new(env!("CARGO_BIN_EXE_asr-inspect"))
        .arg(&bad)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));
    Ok(())
}

#[test]
fn a_directory_is_refused_with_exit_two() -> TestResult {
    let out = run(&[env!("CARGO_MANIFEST_DIR")])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular file"));
    Ok(())
}

/// A FIFO with no writer used to block the open forever. The tool runs under a watchdog thread
/// so a regression fails the test instead of hanging it.
#[cfg(unix)]
#[test]
fn a_fifo_is_refused_without_blocking() -> TestResult {
    let dir = std::env::temp_dir().join(format!("asr-inspect-fifo-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let fifo = dir.join("pipe");
    let made = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(made.success());
    let mut child = Command::new(env!("CARGO_BIN_EXE_asr-inspect"))
        .arg(&fifo)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if start.elapsed() > std::time::Duration::from_secs(20) {
            child.kill()?;
            child.wait()?;
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let _ = std::fs::remove_dir_all(&dir);
    let status = status.ok_or("asr-inspect hung on a FIFO")?;
    assert_eq!(status.code(), Some(2));
    Ok(())
}

#[test]
fn a_closed_output_pipe_exits_two_not_a_panic() -> TestResult {
    let exe = own_exe()?;
    for args in [vec!["--version"], vec!["--help"], vec![exe.as_str()]] {
        // A pipe whose reading end is already closed: every write to it fails.
        let (reader, writer) = std::io::pipe()?;
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_asr-inspect"))
            .args(&args)
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("panicked"),
            "{args:?}"
        );
    }
    Ok(())
}

/// The format of the binaries this test is built for, by its name in a requirements file.
const HOST_FORMAT: &str = if cfg!(windows) {
    "pe"
} else if cfg!(target_vendor = "apple") {
    "macho"
} else {
    "elf"
};

/// A file in a fresh temp directory, removed (with the directory) on drop.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(tag: &str, contents: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "asr-inspect-req-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("requirements.txt");
        std::fs::write(&path, contents)?;
        Ok(Self(path))
    }

    fn path(&self) -> Result<&str, Box<dyn std::error::Error>> {
        Ok(self.0.to_str().ok_or("temp path is not UTF-8")?)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(dir) = self.0.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[test]
fn requirements_for_the_host_format_are_checked() -> TestResult {
    let exe = own_exe()?;
    let req = TempFile::new(
        "met",
        &format!("asr-artefact-requirements 1\n# test\n{HOST_FORMAT} pie,nx\n"),
    )?;
    let out = run(&["--requirements", req.path()?, &exe])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert_eq!(stdout.lines().count(), asr_inspect::Property::ALL.len());
    assert!(!stdout.contains("FAIL"));

    // The `=` form, and a property no test binary has: the requirement fails.
    let req = TempFile::new(
        "unmet",
        &format!("asr-artefact-requirements 1\n{HOST_FORMAT} pie,code-signature-blob-present\n"),
    )?;
    let out = run(&[&format!("--requirements={}", req.path()?), &exe])?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with(&format!("FAIL\t{exe}\tcode-signature-blob-present\t"))),
        "{stdout}"
    );
    assert!(!stdout.contains(&format!("FAIL\t{exe}\tpie\t")), "{stdout}");
    Ok(())
}

#[test]
fn a_format_the_requirements_do_not_list_fails() -> TestResult {
    let exe = own_exe()?;
    let others: Vec<&str> = ["elf", "pe", "macho"]
        .into_iter()
        .filter(|f| *f != HOST_FORMAT)
        .collect();
    let mut text = "asr-artefact-requirements 1\n".to_owned();
    for format in &others {
        text.push_str(&format!("{format} pie,nx\n"));
    }
    let req = TempFile::new("other", &text)?;
    let out = run(&["--requirements", req.path()?, &exe])?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        stdout.lines().any(|l| l
            == format!(
                "FAIL\t{exe}\t{HOST_FORMAT}\tthe requirements file sets no requirements for this format"
            )),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn a_bad_requirements_file_is_a_usage_error_and_nothing_is_inspected() -> TestResult {
    let exe = own_exe()?;
    for (tag, text) in [
        ("empty", ""),
        ("header", "asr-artefact-requirements 2\nelf pie\n"),
        ("noformat", "asr-artefact-requirements 1\n"),
        ("unknown", "asr-artefact-requirements 1\nelf pie,aslr\n"),
        ("twice", "asr-artefact-requirements 1\nelf pie\nelf nx\n"),
    ] {
        let req = TempFile::new(tag, text)?;
        let out = run(&["--requirements", req.path()?, &exe])?;
        assert_eq!(out.status.code(), Some(2), "{tag}");
        assert!(out.stdout.is_empty(), "{tag}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("asr-inspect: "),
            "{tag}"
        );
    }
    let req = TempFile::new("big", &"#".repeat(asr_inspect::MAX_REQUIREMENTS_BYTES + 1))?;
    let out = run(&["--requirements", req.path()?, &exe])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("size limit"));
    let out = run(&[
        "--requirements",
        "definitely-missing-requirements.txt",
        &exe,
    ])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn requirements_option_misuse_is_a_usage_error() -> TestResult {
    let exe = own_exe()?;
    let req = TempFile::new(
        "misuse",
        &format!("asr-artefact-requirements 1\n{HOST_FORMAT} pie\n"),
    )?;
    let path = req.path()?;
    for args in [
        vec!["--requirements", path, "--require", "pie", exe.as_str()],
        vec!["--require", "pie", "--requirements", path, exe.as_str()],
        vec!["--requirements", path, "--requirements", path, exe.as_str()],
        vec!["--requirements=", exe.as_str()],
        vec!["--requirements"],
        vec!["--requirements", path],
    ] {
        let out = run(&args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    Ok(())
}

/// A hardened synthetic image, from the committed fuzz seeds.
fn seed(name: &str) -> String {
    let dir = env!("CARGO_MANIFEST_DIR");
    format!("{dir}/../../fuzz/corpus/artefact_inspect/{name}")
}

/// Only the caller knows which machine will load the file.
#[test]
fn a_32_bit_elf_counts_only_when_its_machine_is_named() -> TestResult {
    const LIST: &str = "pie,nx,wx-segments-absent,full-relro";
    let (x86, arm) = (
        seed("elf-x86-none-relocation"),
        seed("elf-arm-none-relocation"),
    );
    let (x86_64, macho) = (seed("elf-hardened"), seed("macho-hardened"));
    let req = TempFile::new(
        "machine",
        &format!("asr-artefact-requirements 1\nelf {LIST}\nmacho pie\n"),
    )?;
    let by_file = ["--requirements", req.path()?];

    for file in [&x86, &arm] {
        for list in [&["--require", LIST], &by_file] {
            let out = run(&[list[0], list[1], file])?;
            assert_eq!(out.status.code(), Some(1), "{file}");
            let text = String::from_utf8(out.stdout)?;
            assert!(
                text.contains(&format!("FAIL\t{file}\tmachine\ta 32-bit ELF")),
                "{text}"
            );
        }
        // Without a list nothing is checked, and the findings are shown.
        assert_eq!(run(&[file])?.status.code(), Some(0));
    }
    for (machine, file, want) in [
        ("x86", &x86, 0),
        ("arm", &arm, 0),
        ("x86_64", &x86_64, 0),
        ("x86_64", &macho, 0),
        ("x86_64", &x86, 1),
        ("arm", &x86, 1),
        ("aarch64", &x86_64, 1),
        ("aarch64", &macho, 1),
    ] {
        let out = run(&["--machine", machine, by_file[0], by_file[1], file])?;
        assert_eq!(out.status.code(), Some(want), "{machine} {file}");
        // The machine alone is a check too.
        let out = run(&[&format!("--machine={machine}"), file])?;
        assert_eq!(out.status.code(), Some(want), "{machine} {file}");
    }
    for args in [
        &["--machine", "other", x86.as_str()][..],
        &["--machine=", x86.as_str()],
        &["--machine", "x86", "--machine", "x86", x86.as_str()],
        &["--machine"],
    ] {
        let out = run(args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    Ok(())
}
