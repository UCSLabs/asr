// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The check on a Linux host: the installed files, the running program, and `asr-release-check`.
//!
//! A test that needs a program to change copies this test executable, changes the copy, and runs it:
//! [`child`] is the program it then is.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output};

use crate::support::{
    Folder, NAMES, PROJECT, TestResult, fixture, install, install_fixture, write,
};
use asr_core::{Capability, CapabilityReport, CapabilityStatus, ErrorKind, UnavailableReason};
use asr_release::{Checked, Installed, check_file, check_running, probe};

/// Set for a child: the installed folder. Without it [`child`] is a test that does nothing.
const CHILD_FOLDER: &str = "ASR_RELEASE_TEST_FOLDER";
/// The path every test Release lists this program at. It need not exist: a running program is known
/// by its contents, and its path only picks the line of the list.
const LISTED: &str = "/usr/bin/demo";

#[test]
fn child() {
    let Ok(folder) = std::env::var(CHILD_FOLDER) else {
        return;
    };
    let installed = Installed {
        folder: &folder,
        project: PROJECT,
        program: LISTED,
    };
    match check_running(&installed) {
        Ok(Checked { .. }) => println!("CHILD ok"),
        Err(e) => println!("CHILD {:?}: {}", e.kind(), e.context()),
    }
}

/// Run a copy of this executable as [`child`] and return what it said.
fn run_child(program: &Path, folder: &str) -> TestResult<String> {
    let out = Command::new(program)
        .args(["--exact", "host::child", "--nocapture"])
        .env(CHILD_FOLDER, folder)
        .output()?;
    let text = String::from_utf8(out.stdout)?;
    let said = text.split("CHILD ").nth(1).and_then(|t| t.lines().next());
    Ok(said.ok_or("the child said nothing")?.into())
}

fn set_mode(path: &Path, mode: u32) -> TestResult {
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
}

/// This executable, its Release, and a copy of it that a test may change.
struct Copied {
    folder: Folder,
    program: std::path::PathBuf,
    data: Vec<u8>,
}

fn copied(name: &str) -> TestResult<Copied> {
    let folder = Folder::new(name)?;
    let data = fs::read(std::env::current_exe()?)?;
    let program = folder.0.join("program");
    write(&program, &data)?;
    set_mode(&program, 0o755)?;
    install(&folder.0.join("release"), &[(LISTED, &data)])?;
    Ok(Copied {
        folder,
        program,
        data,
    })
}

#[test]
fn a_running_program_is_checked_and_one_changed_byte_refuses_it() -> TestResult {
    let mut it = copied("running")?;
    let release = it.folder.path("release")?;
    assert_eq!(run_child(&it.program, &release)?, "ok");

    // The last byte is in the section table, which the loader does not read: the program still runs,
    // and is still not the one in the Release.
    *it.data.last_mut().ok_or("not empty")? ^= 1;
    fs::remove_file(&it.program)?;
    write(&it.program, &it.data)?;
    set_mode(&it.program, 0o755)?;
    let said = run_child(&it.program, &release)?;
    assert_eq!(
        said,
        "IntegrityFailure: the program is not the one in the signed release"
    );
    Ok(())
}

/// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
/// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
fn to_log(line: &str) {
    use std::io::Write as _;
    let test = std::thread::current();
    let test = test.name().unwrap_or("a test");
    let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
}

#[test]
fn a_program_that_may_not_read_itself_is_refused_with_the_reason() -> TestResult {
    let it = copied("unreadable")?;
    // As `asr_memory::process` advises for a program whose user must not read its memory. Root reads
    // it all the same, and so do the tests when root runs them.
    set_mode(&it.program, 0o111)?;
    if fs::File::open(&it.program).is_ok() {
        to_log("SKIPPED: this user reads a file of mode 0111 (root)");
        return Ok(());
    }
    // A process whose file its user cannot read is not dumpable, so its /proc entry is root's.
    let said = run_child(&it.program, &it.folder.path("release")?)?;
    assert_eq!(
        said,
        "Platform: the program may not read its own file: its unit has to check it"
    );
    Ok(())
}

/// An installed fixture and its program, for the checks of a file.
struct Host {
    folder: Folder,
    release: String,
    program: String,
}

impl Host {
    fn new(name: &str) -> TestResult<Self> {
        let folder = Folder::new(name)?;
        let program = folder.path("demo")?;
        write(Path::new(&program), b"a program")?;
        let release = folder.path("release")?;
        install(Path::new(&release), &[(&program, b"a program")])?;
        Ok(Self {
            folder,
            release,
            program,
        })
    }

    fn installed(&self) -> Installed<'_> {
        Installed {
            folder: &self.release,
            project: PROJECT,
            program: &self.program,
        }
    }

    fn refusal(&self) -> Option<ErrorKind> {
        check_file(&self.installed()).err().map(|e| e.kind())
    }

    fn release_file(&self, name: &str) -> std::path::PathBuf {
        Path::new(&self.release).join(name)
    }
}

#[test]
fn a_file_is_checked_against_the_installed_release() -> TestResult {
    let host = Host::new("file")?;
    // The fixture's certificate is in date from 2026-12-01 to 2027-12-31. The test does not depend
    // on the day it runs, so it asserts only that the check passes.
    let _checked = check_file(&host.installed())?;
    write(Path::new(&host.program), b"b program")?;
    assert_eq!(host.refusal(), Some(ErrorKind::IntegrityFailure));
    Ok(())
}

#[test]
fn a_certificate_that_ran_out_is_said_and_refuses_nothing() -> TestResult {
    let host = Host::new("ran-out")?;
    for name in ["SHA384SUMS-demo.cert", "SHA384SUMS-demo.cert.sig"] {
        write(
            &host.release_file(name),
            &fs::read(fixture("ran-out").join(name))?,
        )?;
    }
    let checked = check_file(&host.installed())?;
    assert!(!checked.certificate_in_date);
    let out = tool(&[
        "--folder",
        &host.release,
        "--project",
        PROJECT,
        &host.program,
    ])?;
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(String::from_utf8(out.stderr)?.contains("warning: today is outside the dates"));
    Ok(())
}

#[test]
fn each_missing_changed_or_linked_file_refuses() -> TestResult {
    let host = Host::new("each")?;
    for name in NAMES {
        let path = host.release_file(name);
        let good = fs::read(&path)?;

        fs::remove_file(&path)?;
        assert_eq!(host.refusal(), Some(ErrorKind::InvalidState), "{name} gone");

        // The right contents, through a link.
        let aside = host.folder.0.join("aside");
        write(&aside, &good)?;
        symlink(&aside, &path)?;
        assert_eq!(host.refusal(), Some(ErrorKind::InvalidState), "{name} link");
        fs::remove_file(&path)?;

        fs::create_dir(&path)?;
        assert_eq!(host.refusal(), Some(ErrorKind::InvalidState), "{name} dir");
        fs::remove_dir(&path)?;

        let mut changed = good.clone();
        let middle = changed.len() / 2;
        *changed.get_mut(middle).ok_or("not empty")? ^= 1;
        write(&path, &changed)?;
        assert!(host.refusal().is_some(), "{name} changed");

        write(&path, &vec![b'a'; (1 << 20) + 1])?;
        assert_eq!(
            host.refusal(),
            Some(ErrorKind::ResourceLimit),
            "{name} large"
        );
        write(&path, &good)?;
        assert_eq!(host.refusal(), None, "{name} back");
    }
    Ok(())
}

#[test]
fn files_someone_else_may_write_are_refused() -> TestResult {
    let host = Host::new("writable")?;
    let folder = Path::new(&host.release);
    let mut paths: Vec<_> = NAMES
        .iter()
        .map(|n| (host.release_file(n), 0o644))
        .collect();
    paths.push((folder.to_path_buf(), 0o755));
    paths.push((host.folder.0.clone(), 0o755));
    for (path, good) in paths {
        for bits in [0o020, 0o002] {
            set_mode(&path, good | bits)?;
            assert_eq!(
                host.refusal(),
                Some(ErrorKind::PolicyViolation),
                "{} {bits:o}",
                path.display()
            );
        }
        set_mode(&path, good)?;
    }
    assert_eq!(host.refusal(), None);
    Ok(())
}

#[test]
fn a_release_owned_by_someone_other_than_the_programs_owner_is_refused() -> TestResult {
    // /usr/bin/env is root's, and the files are this user's.
    let program = fs::canonicalize("/usr/bin/env")?;
    let folder = Folder::new("owner")?;
    if fs::metadata(&folder.0)?.uid() == 0 {
        to_log("SKIPPED: this test's files are root's");
        return Ok(());
    }
    let program = program.to_str().ok_or("UTF-8")?;
    let release = folder.path("release")?;
    install(Path::new(&release), &[(program, &fs::read(program)?)])?;
    let err = check_file(&Installed {
        folder: &release,
        project: PROJECT,
        program,
    });
    assert_eq!(
        err.err().map(|e| e.kind()),
        Some(ErrorKind::PolicyViolation)
    );
    Ok(())
}

/// A namespace answers one number for every owner it does not map.
#[test]
fn owners_that_a_user_namespace_does_not_map_are_not_one_owner() -> TestResult {
    // /usr/bin/env is root's, and the files are this user's. One namespace maps neither, the other shows
    // this user as root.
    let program = fs::canonicalize("/usr/bin/env")?;
    let folder = Folder::new("unmapped")?;
    if fs::metadata(&folder.0)?.uid() == 0 {
        to_log("SKIPPED: this test's files are root's");
        return Ok(());
    }
    let within = |map: &str, args: &[&str]| Command::new("unshare").arg(map).args(args).output();
    if !within("-Ur", &["true"]).is_ok_and(|out| out.status.success()) {
        to_log("SKIPPED: no unshare, or this host lets no user make a namespace");
        return Ok(());
    }
    let program = program.to_str().ok_or("UTF-8")?;
    let release = folder.path("release")?;
    install(Path::new(&release), &[(program, &fs::read(program)?)])?;
    for map in ["-U", "-Ur"] {
        let out = within(
            map,
            &[
                env!("CARGO_BIN_EXE_asr-release-check"),
                "--folder",
                &release,
                "--project",
                PROJECT,
                program,
            ],
        )?;
        assert_eq!(out.status.code(), Some(1), "{map}: {out:?}");
        let said = String::from_utf8(out.stderr)?;
        assert!(
            said.contains("a user namespace does not map it"),
            "{map}: {said}"
        );
    }
    Ok(())
}

/// The folder that holds the files is the one whose owner and mode are checked.
#[test]
fn a_link_to_a_folder_that_is_not_beside_it_is_refused() -> TestResult {
    let host = Host::new("beside")?;
    let at = |name: &str| host.folder.0.join(name);
    for name in ["etc", "open"] {
        fs::create_dir(at(name))?;
        set_mode(&at(name), 0o755)?;
    }
    fs::rename(&host.release, at("open/r"))?;
    let refusal = |folder: &str| -> TestResult<Option<ErrorKind>> {
        let folder = host.folder.path(folder)?;
        let installed = Installed {
            folder: &folder,
            ..host.installed()
        };
        Ok(check_file(&installed).err().map(|e| e.kind()))
    };
    let elsewhere = Some(ErrorKind::PolicyViolation);
    assert_eq!(refusal("open/r")?, None, "named itself");

    symlink("../open/r", at("etc/release"))?;
    // Through a link in between, which is in a folder of its own.
    symlink("../open/r", at("etc/next"))?;
    symlink("../etc/next", at("open/hop"))?;
    symlink("../open/hop", at("etc/twice"))?;
    for mode in [0o777, 0o775, 0o755] {
        set_mode(&at("open"), mode)?;
        assert_eq!(refusal("etc/release")?, elsewhere, "{mode:o}");
        assert_eq!(refusal("etc/twice")?, elsewhere, "{mode:o}");
    }

    // Beside its link it is accepted, and so is a path that reaches both through a link.
    symlink("r", at("open/release"))?;
    symlink("open", at("path"))?;
    assert_eq!(refusal("open/release")?, None);
    assert_eq!(refusal("path/release")?, None);
    set_mode(&at("open"), 0o777)?;
    assert_eq!(refusal("open/release")?, elsewhere, "others may write it");
    Ok(())
}

#[test]
fn an_update_that_swaps_the_link_never_mixes_two_releases() -> TestResult {
    let folder = Folder::new("swap")?;
    install_fixture("gen1", &folder.0.join("1"))?;
    install_fixture("gen2", &folder.0.join("2"))?;
    let release = folder.path("release")?;
    symlink("1", &release)?;
    let program = folder.path("demo")?;
    let installed = Installed {
        folder: &release,
        project: PROJECT,
        program: &program,
    };
    let context = || check_file(&installed).err().map(|e| e.context());
    write(Path::new(&program), b"unlisted path")?;
    // Both sets verify, and neither lists this path: the refusal shows that the chain held.
    let end = Some("the signed release lists no program at this path");
    assert_eq!(context(), end);
    let next = folder.0.join("next");
    for turn in 0..40 {
        let target = if turn % 2 == 0 { "2" } else { "1" };
        symlink(target, &next)?;
        let swap = std::thread::spawn({
            let (next, release) = (next.clone(), release.clone());
            move || fs::rename(next, release)
        });
        assert_eq!(context(), end, "turn {turn}");
        swap.join().map_err(|_| "the swap panicked")??;
    }
    Ok(())
}

#[test]
fn names_and_paths_no_release_could_hold_are_refused() -> TestResult {
    let host = Host::new("names")?;
    let good = host.installed();
    let bad = [
        Installed {
            project: "../demo",
            ..good
        },
        Installed {
            project: "",
            ..good
        },
        Installed {
            program: "demo",
            ..good
        },
        Installed {
            program: "/usr/bin/../bin/demo",
            ..good
        },
        Installed {
            folder: "release",
            ..good
        },
        Installed {
            folder: "/",
            ..good
        },
    ];
    for installed in bad {
        let kind = check_file(&installed).err().map(|e| e.kind());
        assert_eq!(kind, Some(ErrorKind::InvalidArgument), "{installed:?}");
    }
    // Not a regular file: refused before it is opened, so a FIFO cannot hold the check up.
    let dev = Installed {
        program: "/dev/zero",
        ..good
    };
    let kind = check_file(&dev).err().map(|e| e.kind());
    assert_eq!(kind, Some(ErrorKind::Platform));
    Ok(())
}

#[test]
fn the_capability_is_available_only_when_the_program_was_checked() -> TestResult {
    let own = Capability::ReleaseIntegrity;
    let mut report = CapabilityReport::baseline();
    assert!(probe(&mut report, None).is_none());
    assert_eq!(
        report.status(own),
        CapabilityStatus::Unavailable(UnavailableReason::NotConfigured)
    );

    let folder = Folder::new("probe")?;
    let release = folder.path("release")?;
    let installed = Installed {
        folder: &release,
        project: PROJECT,
        program: LISTED,
    };
    assert!(probe(&mut report, Some(&installed)).is_none());
    assert_eq!(
        report.status(own),
        CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
    );
    assert_eq!(
        report.reason(own),
        Some("the installed release files are not there")
    );

    install(
        Path::new(&release),
        &[(LISTED, &fs::read(std::env::current_exe()?)?)],
    )?;
    assert!(probe(&mut report, Some(&installed)).is_some());
    assert_eq!(report.status(own), CapabilityStatus::Available);

    // And back: an earlier success does not stay.
    fs::remove_file(folder.0.join("release/BINARIES-demo"))?;
    assert!(probe(&mut report, Some(&installed)).is_none());
    assert!(!report.status(own).is_available());
    Ok(())
}

fn tool(args: &[&str]) -> TestResult<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_asr-release-check"))
        .args(args)
        .output()?)
}

#[test]
fn the_unit_check_allows_refuses_and_rejects_bad_usage() -> TestResult {
    let host = Host::new("cli")?;
    let args = [
        "--folder",
        host.release.as_str(),
        "--project",
        PROJECT,
        host.program.as_str(),
    ];
    let out = tool(&args)?;
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    write(Path::new(&host.program), b"b program")?;
    let out = tool(&args)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let said = String::from_utf8(out.stderr)?;
    assert!(
        said.contains("the program is not the one in the signed release"),
        "{said}"
    );

    let [folder, release, project, name, program] = args;
    let usage: [&[&str]; 7] = [
        &[],
        &[program],
        &[folder, release, program],
        &[folder, release, project, name],
        &[folder, release, project, name, program, program],
        &[folder, release, folder, release, project, name, program],
        &[folder, release, project, name, "--force", program],
    ];
    for args in usage {
        assert_eq!(tool(args)?.status.code(), Some(2), "{args:?}");
    }
    assert_eq!(tool(&["--version"])?.status.code(), Some(0));
    Ok(())
}
