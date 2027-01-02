// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Reading the installed files and the program from a Linux host.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::{SHA384_LEN, Sha384};
use rustix::fs::OFlags;

use crate::chain::{Files, verify};
use crate::format::{MAX_TEXT, program_path, project_name};
use crate::{Checked, Installed};

/// The largest program hashed. A bound, not a target: ours are some tens of megabytes.
const MAX_PROGRAM: u64 = 1 << 30;
/// Larger than any signature here (an SLH-DSA-SHA2-256s one is 29,792 bytes), whose exact length the
/// verification checks.
const MAX_SIGNATURE: usize = 1 << 16;

const fn platform(context: &'static str) -> Error {
    Error::new(ErrorKind::Platform, context)
}

/// Check the program that this process runs.
///
/// It reads `/proc/self/exe`, which is the file that was started, not whatever has its name now.
///
/// # Errors
///
/// As [`check_file`]. [`ErrorKind::Platform`] too for a program installed so that its own user
/// cannot read it (`asr_memory::process` says why one would): it cannot check itself, so its unit
/// does it, as root (`ExecStartPre=+`), with `asr-release-check`.
pub fn check_running(installed: &Installed<'_>) -> Result<Checked> {
    let program = File::open("/proc/self/exe").map_err(|e| {
        platform(if e.kind() == io::ErrorKind::PermissionDenied {
            "the program may not read its own file: its unit has to check it"
        } else {
            "the running program's file cannot be opened"
        })
    })?;
    check(installed, program)
}

/// Check the file at [`Installed::program`], which something else is about to run.
///
/// Between this check and the start, whoever may write that path can still replace it.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a project or program that no Release could name;
/// [`ErrorKind::InvalidState`] if an installed file is missing; [`ErrorKind::PolicyViolation`] if
/// someone other than its owner could write one, its owner is neither root nor the program's, neither
/// owner is known here (a user namespace that maps neither), or the folder is a link to one that is not
/// beside it;
/// [`ErrorKind::Platform`] if a file cannot be read; [`ErrorKind::ResourceLimit`] if one is too
/// large; and what [`verify`] and [`crate::chain::Release::check`] refuse.
pub fn check_file(installed: &Installed<'_>) -> Result<Checked> {
    // Before the open: a path that is not a program's is not touched.
    named(installed)?;
    // Through a link, if it is one: that is what a start would run.
    let program = open_plain(Path::new(installed.program), OFlags::empty());
    let (program, _) = program
        .ok()
        .flatten()
        .ok_or_else(|| platform("the program's file cannot be opened"))?;
    check(installed, program)
}

/// Open the regular file at `path` to read, and say what it is; `None` if it is something else. What is
/// judged is what is read, whatever gets the name meanwhile. Nothing else is opened, not even to look: to
/// open a FIFO can wait, and to open a device can do something. `O_PATH` only names a file.
///
/// It needs `/proc`, as [`check_running`] does.
fn open_plain(path: &Path, how: OFlags) -> io::Result<Option<(File, Metadata)>> {
    let flags = |flags: OFlags| i32::try_from(flags.bits()).map_err(io::Error::other);
    let named = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags(OFlags::PATH | how)?)
        .open(path)?;
    let meta = named.metadata()?;
    #[cfg(test)]
    tests::looked();
    if !meta.is_file() {
        return Ok(None);
    }
    let file = File::open(format!("/proc/self/fd/{}", named.as_raw_fd()))?;
    Ok(Some((file, meta)))
}

fn named(installed: &Installed<'_>) -> Result<()> {
    if project_name(installed.project) && program_path(installed.program) {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::InvalidArgument,
        "not a project's name or a program's path",
    ))
}

fn check(installed: &Installed<'_>, program: File) -> Result<Checked> {
    named(installed)?;
    let meta = program
        .metadata()
        .map_err(|_| platform("the program's file cannot be read"))?;
    let files = read_files(installed, meta.uid())?;
    let release = verify(installed.project, &files)?;
    release.check(installed.program, &digest(program, &meta)?)?;
    Ok(Checked {
        certificate_in_date: today().is_some_and(|day| release.in_date(day)),
    })
}

/// What the kernel answers, in a user namespace, for every owner that the namespace does not map
/// (user_namespaces(7)). `asr-vault-protocol` refuses the same number. `/proc/sys/kernel/overflowuid`
/// could name another, but a unit may hide it.
const UNMAPPED: u32 = 65_534;

/// Only its owner may write it, and that is root or the owner of the program: whoever could change
/// the proof could then change the program as well, so the proof adds no one to trust.
///
/// A program whose owner the kernel cannot name is refused, whoever the files show as theirs: in such a
/// user namespace the files' number does not say whether their owner is the program's, or real root.
const fn check_owner(mode: u32, owner: u32, program_owner: u32) -> Result<()> {
    if program_owner == UNMAPPED {
        return Err(Error::new(
            ErrorKind::PolicyViolation,
            "the program's owner is unknown here: a user namespace does not map it",
        ));
    }
    if mode & 0o022 == 0 && (owner == 0 || owner == program_owner) {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::PolicyViolation,
        "someone other than the program's owner may write the installed release files",
    ))
}

fn read_files(installed: &Installed<'_>, program_owner: u32) -> Result<Files> {
    let missing = Error::new(
        ErrorKind::InvalidState,
        "the installed release files are not there",
    );
    let given = Path::new(installed.folder);
    let parent = given.parent().filter(|_| given.is_absolute());
    let parent = parent.ok_or(Error::new(
        ErrorKind::InvalidArgument,
        "the installed release's folder is not an absolute path",
    ))?;
    // An install replaces the link to the folder. Follow it once, so that all six files are from the
    // same install even if one finishes now.
    let folder = fs::canonicalize(given).map_err(|_| missing)?;
    // The folder it is in is the one that holds the link too, as the installer leaves it. A folder
    // anywhere else is in one that is not looked at here.
    let beside = fs::canonicalize(parent).map_err(|_| missing)?;
    if folder.parent() != Some(beside.as_path()) {
        return Err(Error::new(
            ErrorKind::PolicyViolation,
            "the installed release's folder is not beside the link that names it",
        ));
    }
    let owned = |meta: &Metadata| check_owner(meta.mode(), meta.uid(), program_owner);
    for dir in [parent, &folder] {
        owned(&fs::metadata(dir).map_err(|_| missing)?)?;
    }
    let read = |name: &str, limit: usize| {
        let unreadable = platform("an installed release file cannot be read");
        // Not through a link.
        let (file, meta) = match open_plain(&folder.join(name), OFlags::NOFOLLOW) {
            Ok(Some(opened)) => opened,
            Ok(None) => return Err(missing),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(missing),
            Err(_) => return Err(unreadable),
        };
        owned(&meta)?;
        let mut data = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| unreadable)?;
        if data.len() > limit {
            return Err(Error::new(
                ErrorKind::ResourceLimit,
                "an installed release file is too large",
            ));
        }
        Ok(data)
    };
    let manifest = format!("SHA384SUMS-{}", installed.project);
    Ok(Files {
        root: read("release-root.txt", MAX_TEXT)?,
        certificate: read(&format!("{manifest}.cert"), MAX_TEXT)?,
        certificate_signature: read(&format!("{manifest}.cert.sig"), MAX_SIGNATURE)?,
        manifest_signature: read(&format!("{manifest}.sig"), MAX_SIGNATURE)?,
        manifest: read(&manifest, MAX_TEXT)?,
        binaries: read(&format!("BINARIES-{}", installed.project), MAX_TEXT)?,
    })
}

fn digest(mut program: File, meta: &Metadata) -> Result<[u8; SHA384_LEN]> {
    let too_large = Error::new(ErrorKind::ResourceLimit, "the program's file is too large");
    if !meta.is_file() {
        return Err(platform("the program is not a regular file"));
    }
    if meta.len() > MAX_PROGRAM {
        return Err(too_large);
    }
    let mut hash = Sha384::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = match program.read(&mut buffer) {
            Ok(0) => return Ok(hash.finalize()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(platform("the program's file cannot be read")),
        };
        // A file that grows while it is read is bounded too.
        total = total.saturating_add(n as u64);
        if total > MAX_PROGRAM {
            return Err(too_large);
        }
        hash.update(buffer.get(..n).ok_or(too_large)?);
    }
}

/// Today, as days since 1970-01-01 in UTC. `None` if the clock is before that.
fn today() -> Option<i64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(now.as_secs() / 86_400).ok()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Read;
    use std::path::{Path, PathBuf};

    use rustix::fs::OFlags;

    use super::{UNMAPPED, check_owner, open_plain};

    thread_local! {
        /// Runs once, when [`open_plain`] has looked at a file and not opened it to read.
        static SWAP: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    pub(super) fn looked() {
        if let Some(swap) = SWAP.take() {
            swap();
        }
    }

    /// A folder of its own, removed at the end.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("asr-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&folder);
            std::fs::create_dir(&folder).unwrap();
            Self(folder)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fifo(at: &Path) {
        let made = std::process::Command::new("mkfifo").arg(at).status();
        assert!(made.unwrap().success());
    }

    fn read(at: &Path, how: OFlags) -> Option<String> {
        let (mut file, _) = open_plain(at, how).ok()??;
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        Some(text)
    }

    /// GHSA-p2jp-32cv-f23w.
    /// The file that was judged is the one that is read, whatever has its name by then. A FIFO would make a
    /// second look at the name wait for ever.
    #[test]
    fn a_name_that_changes_after_the_look_changes_nothing() {
        let folder = Folder::new("release-swap");
        let (name, aside) = (folder.0.join("file"), folder.0.join("aside"));
        let other = folder.0.join("other");
        std::fs::write(&other, "another file").unwrap();
        for how in [OFlags::empty(), OFlags::NOFOLLOW] {
            for link in [true, false] {
                let _ = std::fs::remove_file(&name);
                std::fs::write(&name, "the file").unwrap();
                let (name_, aside, other) = (name.clone(), aside.clone(), other.clone());
                SWAP.set(Some(Box::new(move || {
                    std::fs::rename(&name_, aside).unwrap();
                    if link {
                        std::os::unix::fs::symlink(other, &name_).unwrap();
                    } else {
                        fifo(&name_);
                    }
                })));
                assert_eq!(read(&name, how).as_deref(), Some("the file"), "{link}");
                assert!(SWAP.take().is_none(), "the name was not changed");
            }
        }
        // And what is no regular file, or a link where none may be, is not read at all. The FIFO is there
        // from the last turn.
        assert_eq!(read(&name, OFlags::empty()), None);
        assert_eq!(read(Path::new("/dev/null"), OFlags::empty()), None);
        let link = folder.0.join("link");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert_eq!(read(&link, OFlags::NOFOLLOW), None);
        assert_eq!(
            read(&link, OFlags::empty()).as_deref(),
            Some("another file")
        );
    }

    /// The test on a host skips where no user namespace can be made; this one never does.
    #[test]
    fn the_owner_is_root_or_the_programs_and_one_the_kernel_can_name() {
        for (mode, owner, program_owner, good) in [
            (0o644, 0, 0, true),
            (0o644, 0, 1000, true),
            (0o755, 1000, 1000, true),
            (0o644, 1001, 1000, false),
            (0o664, 1000, 1000, false),
            (0o646, 0, 0, false),
            (0o644, 0, UNMAPPED, false),
            (0o644, UNMAPPED, 0, false),
            (0o644, UNMAPPED, 1000, false),
            (0o644, 1000, UNMAPPED, false),
            (0o644, UNMAPPED, UNMAPPED, false),
        ] {
            assert_eq!(
                check_owner(mode, owner, program_owner).is_ok(),
                good,
                "{mode:o} {owner} {program_owner}"
            );
        }
    }
}
