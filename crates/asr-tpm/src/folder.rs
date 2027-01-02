// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The host's half on disk: one small file in a folder of its own, replaced whole.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use asr_core::{Error, ErrorKind, Result};
use asr_memory::{SecretBuf, SensitiveMemory};
use rustix::fs::OFlags;

const LOCK: &str = "lock";
const HALF: &str = "host-half";
const UNFINISHED: &str = "host-half.new";

/// The error of a folder that is not the one that was taken. Then nothing was written or removed.
pub(crate) const REPLACED: &str = "the TPM folder was replaced";

/// A folder that only this process uses while this value lives.
pub(crate) struct Folder {
    dir: PathBuf,
    lock: File,
}

/// Neither follow a link that is in a file's place, nor wait for the other end of a pipe that is.
fn flags() -> i32 {
    (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed()
}

/// Open one of the folder's files as it is there. Anything but a regular file is refused.
fn open_plain(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    let file = options.custom_flags(flags()).open(path)?;
    if file.metadata()?.is_file() {
        return Ok(file);
    }
    Err(io::ErrorKind::InvalidInput.into())
}

fn failed(context: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |_| Error::new(ErrorKind::Platform, context)
}

impl Folder {
    /// Take the folder, and make it, for its owner only, if `make` says so.
    pub(crate) fn take(dir: &Path, make: bool) -> Result<Self> {
        if make {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(failed("make the TPM folder"))?;
        }
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false).mode(0o600);
        let lock =
            open_plain(&mut options, &dir.join(LOCK)).map_err(failed("open the TPM folder"))?;
        match lock.try_lock() {
            Ok(()) => Ok(Self {
                dir: dir.to_path_buf(),
                lock,
            }),
            Err(TryLockError::WouldBlock) => Err(Error::new(
                ErrorKind::InvalidState,
                "another process has the TPM folder",
            )),
            Err(TryLockError::Error(e)) => Err(failed("lock the TPM folder")(e)),
        }
    }

    /// Refuse a folder that is not the one whose lock this holds: its own was renamed, and another host's
    /// may be in its place. It is looked at just before each use, so a rename between the two is not seen.
    fn in_place(&self) -> Result<()> {
        let held = self
            .lock
            .metadata()
            .map_err(failed("read the TPM folder"))?;
        match std::fs::symlink_metadata(self.dir.join(LOCK)) {
            Ok(there) if (there.dev(), there.ino()) == (held.dev(), held.ino()) => Ok(()),
            _ => Err(Error::new(ErrorKind::InvalidState, REPLACED)),
        }
    }

    /// The file, which holds the host's half, or `None` if there is none.
    pub(crate) fn read(&self, max: usize, memory: &SensitiveMemory) -> Result<Option<SecretBuf>> {
        let form = |context| Error::new(ErrorKind::UnsupportedFormat, context);
        let mut file = match open_plain(OpenOptions::new().read(true), &self.dir.join(HALF)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other.map_err(failed("read the host's half"))?,
        };
        let len = file
            .metadata()
            .map_err(failed("read the host's half"))?
            .len();
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if len > max {
            return Err(form("the host's half is too long"));
        }
        if len == 0 {
            return Err(form("the host's half"));
        }
        // Straight into secret memory. The file is only ever replaced whole, so its length stays.
        let mut bytes = memory.alloc(len)?;
        file.read_exact(bytes.expose_mut())
            .map_err(failed("read the host's half"))?;
        Ok(Some(bytes))
    }

    /// Remove the file, and before it what a stopped [`Self::write`] left, which has the host's half too.
    pub(crate) fn remove(&self) -> Result<()> {
        self.in_place()?;
        self.remove_unfinished()?;
        std::fs::remove_file(self.dir.join(HALF))
            .and_then(|()| File::open(&self.dir)?.sync_all())
            .map_err(failed("remove the host's half"))
    }

    fn remove_unfinished(&self) -> Result<()> {
        match std::fs::remove_file(self.dir.join(UNFINISHED)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(failed("remove an unfinished write")(e))
            }
            _ => Ok(()),
        }
    }

    /// Replace the file. After a stop it is the old one or the new one.
    pub(crate) fn write(&self, parts: [&[u8]; 2]) -> Result<()> {
        self.in_place()?;
        self.remove_unfinished()?;
        let new = self.dir.join(UNFINISHED);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)
            .map_err(failed("write the host's half"))?;
        parts
            .iter()
            .try_for_each(|part| file.write_all(part))
            .and_then(|()| file.sync_all())
            .and_then(|()| std::fs::rename(&new, self.dir.join(HALF)))
            .and_then(|()| File::open(&self.dir)?.sync_all())
            .map_err(failed("write the host's half"))
    }
}
