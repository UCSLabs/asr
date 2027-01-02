// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! File operations: whole-file replacement that is atomic and durable where the platform allows,
//! reads with a size limit, owner-only permissions on Unix, and an exclusive lock.
//!
//! Errors carry no path: an `asr_core::Error` holds only a fixed context string.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use asr_core::{Error, ErrorKind, Result};

fn platform(context: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |_| Error::new(ErrorKind::Platform, context)
}

/// Create `dir` and any missing parents. On Unix, the folders it creates are owner-only (0700);
/// an existing folder keeps its mode.
pub(crate) fn create_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(platform("create folder"))
}

/// Options for a new file: owner-only on Unix (0600). On Windows the folder's ACL decides, which
/// is the operator's to set.
#[cfg(unix)]
fn options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.mode(0o600);
    options
}

#[cfg(not(unix))]
fn options() -> OpenOptions {
    OpenOptions::new()
}

/// Replace `dir/name` with `bytes` as one step: a reader sees the old file or the new one, never
/// a mix. The bytes go to a new temporary file in the same folder (owner-only on Unix), which is
/// flushed to disk and then renamed over the target; on Unix the folder is flushed after the
/// rename, so the rename itself survives a power cut. Windows has no safe way to flush a folder,
/// so there the rename may be lost in a power cut (`docs/known-limitations.md`).
///
/// An error before the rename leaves the target as it was, and the temporary file is removed. An
/// error from flushing the folder comes after the rename: the target then holds the new bytes,
/// which may not yet be durable.
pub(crate) fn replace(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tag = u64::from_be_bytes(asr_crypto::random::array()?);
    let temp = dir.join(format!(".{name}.{tag:016x}.tmp"));
    let written = options()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, dir.join(name)));
    if let Err(error) = written {
        // Our own temporary file, never stored data. If it cannot be removed it is left behind,
        // ignored by every reader (its name starts with a dot), for `remove_unfinished`.
        let _ = fs::remove_file(&temp);
        return Err(platform("write file")(error));
    }
    // Safe Rust has no way to flush a folder on Windows (known-limitations.md), so only Unix
    // makes the rename durable here.
    #[cfg(unix)]
    sync_dir(dir)?;
    Ok(())
}

/// The name `replace` was asked to write, from the name of its temporary file
/// (`.<name>.<16 lowercase hex digits>.tmp`), or `None` for any other file name.
fn unfinished_target(file: &str) -> Option<&str> {
    let (name, tag) = file
        .strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')?;
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    (tag.len() == 16 && tag.bytes().all(hex)).then_some(name)
}

/// Remove from `dir` the temporary files of [`replace`] calls that were stopped before their
/// rename, for the names `ours` accepts, and flush the folder (Unix). Call it only while holding
/// the vault folder's lock, so no write is under way. Every other file is left alone, and so is
/// anything of such a name that is not a regular file: this code never made it.
///
/// Removing a file does not overwrite its blocks on the disk, and a backup or snapshot keeps its
/// copy, as for any file `replace` replaces.
///
/// # Errors
///
/// [`ErrorKind::Platform`] if the folder cannot be read, or a file cannot be removed; the others
/// are removed all the same.
pub(crate) fn remove_unfinished(dir: &Path, ours: impl Fn(&str) -> bool) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(platform("read folder")(error)),
    };
    let mut removed = false;
    let mut outcome = Ok(());
    for entry in entries {
        let entry = entry.map_err(platform("read folder"))?;
        let name = entry.file_name();
        if !name.to_str().and_then(unfinished_target).is_some_and(&ours) {
            continue;
        }
        let gone = entry.file_type().and_then(|kind| {
            if kind.is_file() {
                fs::remove_file(entry.path())?;
                removed = true;
            }
            Ok(())
        });
        if let Err(error) = gone {
            outcome = Err(platform("remove an unfinished write")(error));
        }
    }
    #[cfg(unix)]
    if removed {
        sync_dir(dir)?;
    }
    #[cfg(not(unix))]
    let _ = removed;
    outcome
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(platform("flush folder"))
}

/// Read `path` whole, refusing a file larger than `max` bytes before reading it. `None` if there
/// is no such file.
pub(crate) fn read(path: &Path, max: usize) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(platform("read file")(error)),
    };
    let limit = u64::try_from(max).unwrap_or(u64::MAX);
    let len = file.metadata().map_err(platform("read file"))?.len();
    if len > limit {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "stored file too large",
        ));
    }
    let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    // The file may grow between the size check and the read: read one byte more than allowed
    // to see it.
    file.take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(platform("read file"))?;
    if out.len() > max {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "stored file too large",
        ));
    }
    Ok(Some(out))
}

/// Whether `path` exists (as anything). An error reading it counts as existing, so that a caller
/// that must not overwrite stops.
pub(crate) fn exists(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// Whether folder `dir` is missing or holds nothing at all (temporary files count as something).
///
/// # Errors
///
/// [`ErrorKind::Platform`] if it exists and cannot be read, or is not a folder.
pub(crate) fn is_empty_or_missing(dir: &Path) -> Result<bool> {
    match fs::read_dir(dir) {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(platform("read folder")(error)),
    }
}

/// Which file a path names, so that a later look tells whether it still names the same one: a
/// folder that was renamed and replaced by another has other files under the same paths.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

impl FileId {
    /// The open file. Its number is not given to another file while it is open.
    #[cfg(unix)]
    fn of(file: &File) -> Result<Self> {
        file.metadata()
            .map(|found| Self::from(&found))
            .map_err(platform("read file"))
    }

    /// Whether `path` names this file still.
    #[cfg(unix)]
    pub(crate) fn is_at(self, path: &Path) -> bool {
        fs::metadata(path).is_ok_and(|found| Self::from(&found) == self)
    }

    #[cfg(unix)]
    fn from(found: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: found.dev(),
            inode: found.ino(),
        }
    }

    /// Stable Rust gives a file no number here, so nothing is compared (`docs/storage.md`).
    #[cfg(not(unix))]
    fn of(_file: &File) -> Result<Self> {
        Ok(Self {})
    }

    #[cfg(not(unix))]
    pub(crate) fn is_at(self, _path: &Path) -> bool {
        true
    }
}

/// A lock that is held until this is dropped, and which file it is on.
pub(crate) struct Lock {
    pub(crate) id: FileId,
    _file: File,
}

/// Open `path` (creating it, owner-only on Unix) and hold an exclusive lock on it until the
/// returned value is dropped. Another holder, in this process or another, makes it fail at once.
pub(crate) fn lock(path: &Path, context: &'static str) -> Result<Lock> {
    let file = options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(platform("open lock file"))?;
    match file.try_lock() {
        Ok(()) => Ok(Lock {
            id: FileId::of(&file)?,
            _file: file,
        }),
        Err(fs::TryLockError::WouldBlock) => Err(Error::new(ErrorKind::InvalidState, context)),
        Err(fs::TryLockError::Error(error)) => Err(platform("take lock")(error)),
    }
}

/// As [`lock`], but wait for the lock.
pub(crate) fn lock_blocking(path: &Path) -> Result<File> {
    let file = options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(platform("open lock file"))?;
    file.lock().map_err(platform("take lock"))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_temporary_name_of_replace_has_a_target() {
        assert_eq!(
            unfinished_target(".keyring.0123456789abcdef.tmp"),
            Some("keyring")
        );
        assert_eq!(
            unfinished_target(".ab.asro.0123456789abcdef.tmp"),
            Some("ab.asro")
        );
        for other in [
            "",
            ".",
            ".tmp",
            "keyring",
            "keyring.0123456789abcdef.tmp",
            ".keyring.tmp",
            ".keyring.0123456789abcde.tmp",
            ".keyring.0123456789abcdef0.tmp",
            ".keyring.0123456789ABCDEF.tmp",
            ".keyring.0123456789abcdeg.tmp",
            ".keyring.0123456789abcdef.tmp~",
            ".keyring.0123456789abcdef",
            ".0123456789abcdef.tmp",
        ] {
            assert_eq!(unfinished_target(other), None, "{other}");
        }
    }
}
