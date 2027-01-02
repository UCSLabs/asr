// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A user's number, from the host's `/etc/passwd`.
//!
//! The code names its peers by user name, which it can hold as a constant. The number is the host's:
//! the package makes the user, and the number differs between hosts. Only `/etc/passwd` is read. A
//! user that exists elsewhere alone (a directory service, a unit's `DynamicUser=`) is not found.

use asr_core::{Error, ErrorKind, Result};

/// A user of the host, by number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    /// The user's number.
    pub uid: u32,
    /// The number of the user's own group: the one that the list of users has beside it.
    pub gid: u32,
}

/// The numbers of the user `name`.
///
/// # Errors
///
/// [`ErrorKind::Platform`] if `/etc/passwd` cannot be read or is over 1 MiB;
/// [`ErrorKind::InvalidArgument`] if the user is not there exactly once, or is root.
#[cfg(target_os = "linux")]
pub fn user_of(name: &str) -> Result<User> {
    use std::io::Read;
    const MAX: u64 = 1 << 20;
    let platform = || Error::new(ErrorKind::Platform, "/etc/passwd cannot be read");
    let mut text = Vec::new();
    std::fs::File::open("/etc/passwd")
        .and_then(|f| f.take(MAX + 1).read_to_end(&mut text))
        .map_err(|_| platform())?;
    if u64::try_from(text.len()).map_or(true, |len| len > MAX) {
        return Err(platform());
    }
    find(&text, name)
}

/// The numbers of `name` in the text of a passwd file.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if the name is empty, is not there exactly once, lacks a
/// number, or is root: root is never a peer.
pub fn find(passwd: &[u8], name: &str) -> Result<User> {
    let refused = |context| Error::new(ErrorKind::InvalidArgument, context);
    let mut found = None;
    for line in passwd.split(|b| *b == b'\n') {
        let mut fields = line.split(|b| *b == b':');
        if fields.next() != Some(name.as_bytes()) || name.is_empty() {
            continue;
        }
        let mut number = |at| {
            fields
                .nth(at)
                .and_then(|f| core::str::from_utf8(f).ok())
                .filter(|f| f.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|f| f.parse::<u32>().ok())
                .ok_or_else(|| refused("the user or its group has no number"))
        };
        let user = User {
            uid: number(1)?,
            gid: number(0)?,
        };
        if found.replace(user).is_some() {
            return Err(refused("the user is listed twice"));
        }
    }
    match found {
        None => Err(refused("no such user")),
        // The second is what the kernel answers for a user it cannot name.
        Some(User {
            uid: 0 | u32::MAX | 65_534,
            ..
        }) => Err(refused("this user can not be a peer")),
        Some(user) => Ok(user),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/bash\n\
        mail-vault:x:981:981::/:/sbin/nologin\nmail:x:982:985::/:/sbin/nologin\n\
        twice:x:1:1::/:\ntwice:x:2:2::/:\nbad:x:+5:5::/:\nshort:x\nalone:x:7\ngroupless:x:7:g::/:\nnobody:x:65534:65534::/:\n";

    #[test]
    fn a_user_is_found_by_its_whole_name() {
        let numbers = |name| find(PASSWD, name).map(|u| (u.uid, u.gid)).unwrap();
        assert_eq!(numbers("mail"), (982, 985));
        assert_eq!(numbers("mail-vault"), (981, 981));
    }

    #[test]
    fn root_and_whatever_is_not_one_user_are_refused() {
        for name in [
            "root",
            "",
            "mai",
            "twice",
            "bad",
            "short",
            "alone",
            "groupless",
            "nobody",
            "981",
            "mail:x",
        ] {
            let error = find(PASSWD, name).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidArgument, "{name}");
        }
    }
}
