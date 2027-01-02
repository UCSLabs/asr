// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Part 2: the kernel's own list of the programs that it ran (IMA, PCR 10), against the list of what
//! may run.
//!
//! The kernel hashes a file before it runs it, adds a line to its list, and extends PCR 10 with a
//! digest of that line. So a list that comes to the PCR in the TPM's quote is the kernel's, whoever
//! sent it.
//!
//! The host's kernel must measure with SHA-384 (`ima_hash=sha384`) in the form `ima-ng` or `ima-sig`,
//! and its policy decides what is measured. **That policy is usually a file on the host's disk,
//! `/etc/ima/ima-policy`, and no PCR of part 1 shows it.** Whoever can write to the disk could have it
//! leave out a changed program. So part 2 needs one of these, neither of which was tried on a kernel:
//!
//! - `ima_policy=tcb` on the kernel's command line, which part 1 checks. The kernel then puts the policy
//!   file on its list too. Give its digest to [`Programs::allow`] and its path to
//!   [`Programs::require`]: a changed file is unknown, and one that is no longer measured is missing.
//! - A kernel that takes only a signed policy.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use asr_crypto::hash::{SHA384_LEN, sha384};

use crate::bytes::Reader;
use crate::{PROGRAMS_PCR, Pcr};

/// The first line, which the kernel makes of the start-up's PCRs. Part 1 has those.
const FIRST: &str = "boot_aggregate";
/// The longest path that is believed: Linux's own bound.
const MAX_PATH: usize = 4096;
/// How many unknown programs a [`Fault`] names. The host chooses how long its list is.
pub const MAX_NAMED: usize = 32;

/// What may run: the path and the SHA-384 of each program.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Programs {
    known: BTreeMap<String, BTreeSet<Pcr>>,
    must: BTreeSet<String>,
}

/// What is wrong with a list. A path is as the host sent it: [`fmt::Display`] writes it so that it
/// cannot pass for anything else in a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// It is not in the kernel's form, or not of SHA-384.
    Malformed,
    /// It does not come to the PCR that the TPM quoted.
    NotTheKernels,
    /// The kernel could not say what ran: a file was written while it was read.
    Violation,
    /// These programs are not on the list, or are with other contents.
    Unknown {
        /// The first of them, each once and in the order that they ran, up to [`MAX_NAMED`].
        paths: Vec<String>,
        /// How many more there are.
        more: usize,
    },
    /// This program must have run, and did not, so the kernel does not measure what it should.
    Missing(String),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("the kernel's list is not in a form we read"),
            Self::NotTheKernels => f.write_str("the list of programs is not the kernel's"),
            Self::Violation => f.write_str("a program was written to while the kernel read it"),
            Self::Unknown { paths, more } => {
                write!(f, "programs that are not on the list: {paths:?}")?;
                match more {
                    0 => Ok(()),
                    more => write!(f, " and {more} more"),
                }
            }
            Self::Missing(path) => write!(f, "the kernel did not measure {path:?}"),
        }
    }
}

impl Programs {
    /// Let a program run. A second digest for a path, as before and after an update, is one more that
    /// is good.
    pub fn allow(&mut self, path: &str, digest: Pcr) {
        self.known
            .entry(path.to_owned())
            .or_default()
            .insert(digest);
    }

    /// Demand that this program is on the kernel's list: the one that asks for the host's part. Without
    /// one, a kernel that measures nothing would pass.
    pub fn require(&mut self, path: &str) {
        self.must.insert(path.to_owned());
    }

    /// Whether [`Self::require`] was called.
    #[must_use]
    pub fn requires_any(&self) -> bool {
        !self.must.is_empty()
    }

    /// Check the kernel's list (`binary_runtime_measurements`) against the quoted PCR 10. Lines that
    /// came after the quote are not looked at.
    ///
    /// # Errors
    ///
    /// The [`Fault`]. If there are several: all the unknown programs, before a violation, before one that
    /// is missing. The kernel's list only grows, so an unknown program or a violation is there at every
    /// check until the host is rebooted. An unknown program passes sooner if a person allows it.
    pub fn check(&self, list: &[u8], quoted: &Pcr) -> Result<(), Fault> {
        let lines = up_to(list, quoted)?;
        let mut ran = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        let mut paths = Vec::new();
        let mut violation = false;
        for (at, line) in lines.iter().enumerate() {
            let Some((digest, path)) = line else {
                violation = true;
                continue;
            };
            if at == 0 && *path == FIRST {
                continue;
            }
            if self.known.get(*path).is_some_and(|d| d.contains(digest)) {
                ran.insert(*path);
            } else if unknown.insert(*path) && paths.len() < MAX_NAMED {
                paths.push((*path).to_owned());
            }
        }
        if !paths.is_empty() {
            let more = unknown.len().saturating_sub(paths.len());
            return Err(Fault::Unknown { paths, more });
        }
        if violation {
            return Err(Fault::Violation);
        }
        match self.must.iter().find(|path| !ran.contains(path.as_str())) {
            Some(path) => Err(Fault::Missing(path.clone())),
            None => Ok(()),
        }
    }
}

/// A line: the file's digest and path, or `None` for a violation.
type Line<'a> = Option<(Pcr, &'a str)>;

/// The lines up to the one with which the list comes to `quoted`.
fn up_to<'a>(list: &'a [u8], quoted: &Pcr) -> Result<Vec<Line<'a>>, Fault> {
    let mut r = Reader::new(list, "");
    let mut pcr = [0; SHA384_LEN];
    let mut lines = Vec::new();
    while pcr != *quoted {
        if r.is_empty() {
            return Err(Fault::NotTheKernels);
        }
        let (line, extended) = line(&mut r).ok_or(Fault::Malformed)?;
        pcr = sha384(&[pcr, extended].concat());
        lines.push(line);
    }
    Ok(lines)
}

/// One line, and what the kernel extended the SHA-384 bank with for it.
fn line<'a>(r: &mut Reader<'a>) -> Option<(Line<'a>, Pcr)> {
    if r.array().ok()? != u32::from(PROGRAMS_PCR).to_le_bytes() {
        return None;
    }
    // The digest of the line in SHA-1, which nothing here rests on. All zeros marks a violation.
    let violation = r.array::<20>().ok()? == [0; 20];
    let form = r.sized_le().ok()?;
    let data = r.sized_le().ok()?;
    let fields = match form {
        b"ima-ng" => 2,
        b"ima-sig" => 3,
        _ => return None,
    };
    if violation {
        return Some((None, [0xff; SHA384_LEN]));
    }
    let mut f = Reader::new(data, "");
    let digest = f.sized_le().ok()?;
    let path = f.sized_le().ok()?;
    if fields == 3 {
        f.sized_le().ok()?;
    }
    f.end().ok()?;
    let digest = digest.strip_prefix(b"sha384:\0")?.try_into().ok()?;
    let path = core::str::from_utf8(path.strip_suffix(b"\0")?).ok()?;
    if path.is_empty() || path.len() > MAX_PATH || path.contains('\0') {
        return None;
    }
    Some((Some((digest, path)), sha384(data)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn field(bytes: &[u8]) -> Vec<u8> {
        let len = u32::try_from(bytes.len()).unwrap();
        [&len.to_le_bytes(), bytes].concat()
    }

    /// A line as the kernel writes it, and what it extends the PCR with.
    pub(crate) fn entry(form: &str, digest: Option<Pcr>, path: &str) -> (Vec<u8>, Pcr) {
        let named = [&b"sha384:\0"[..], &digest.unwrap_or([0; 48])].concat();
        let mut data = [field(&named), field(&[path.as_bytes(), &[0]].concat())].concat();
        if form == "ima-sig" {
            data.extend(field(b""));
        }
        let sha1 = if digest.is_some() { [1; 20] } else { [0; 20] };
        let line = [
            &10u32.to_le_bytes()[..],
            &sha1,
            &field(form.as_bytes()),
            &field(&data),
        ];
        (line.concat(), digest.map_or([0xff; 48], |_| sha384(&data)))
    }

    fn list(entries: &[(&str, Option<Pcr>, &str)]) -> (Vec<u8>, Pcr) {
        let mut pcr = [0; 48];
        let mut all = Vec::new();
        for (form, digest, path) in entries {
            let (line, extended) = entry(form, *digest, path);
            pcr = sha384(&[pcr, extended].concat());
            all.extend(line);
        }
        (all, pcr)
    }

    /// The fault of these programs, none left out.
    pub(crate) fn unknown(paths: &[&str]) -> Fault {
        let paths = paths.iter().map(|path| (*path).to_owned()).collect();
        Fault::Unknown { paths, more: 0 }
    }

    #[test]
    fn only_known_programs_pass_and_the_required_one_must_have_run() {
        let mut programs = Programs::default();
        programs.allow("/usr/bin/server", [1; 48]);
        programs.allow("/usr/bin/server", [2; 48]);
        programs.allow("/usr/bin/sh", [3; 48]);
        programs.require("/usr/bin/server");
        let start = ("ima-ng", Some([9; 48]), "boot_aggregate");
        let sh = ("ima-sig", Some([3; 48]), "/usr/bin/sh");
        let server = ("ima-ng", Some([2; 48]), "/usr/bin/server");
        let check = |entries: &[_]| {
            let (all, pcr) = list(entries);
            programs.check(&all, &pcr)
        };
        assert_eq!(check(&[start, sh, server]), Ok(()));
        assert_eq!(
            check(&[start, sh]),
            Err(Fault::Missing("/usr/bin/server".into()))
        );
        let changed = ("ima-ng", Some([4; 48]), "/usr/bin/sh");
        assert_eq!(
            check(&[start, server, changed]),
            Err(unknown(&["/usr/bin/sh"]))
        );
        // The first line's name is good in the first line only.
        assert_eq!(check(&[server, start]), Err(unknown(&["boot_aggregate"])));
        let written = ("ima-ng", None, "/usr/bin/sh");
        assert_eq!(check(&[start, server, written]), Err(Fault::Violation));

        // The kernel's list in the order of the PCR, all of it, and no other.
        let (all, pcr) = list(&[start, sh, server]);
        let (more, _) = list(&[start, sh, server, changed]);
        assert_eq!(programs.check(&more, &pcr), Ok(()));
        assert_eq!(
            programs.check(&all[..all.len() - 1], &pcr),
            Err(Fault::Malformed)
        );
        let (hidden, _) = list(&[start, server]);
        assert_eq!(programs.check(&hidden, &pcr), Err(Fault::NotTheKernels));
        assert_eq!(programs.check(&[], &pcr), Err(Fault::NotTheKernels));
        // A kernel that measured nothing.
        assert_eq!(
            programs.check(&[], &[0; 48]),
            Err(Fault::Missing("/usr/bin/server".into()))
        );
        assert_eq!(
            unknown(&["/a\n\u{1b}[2J"]).to_string(),
            "programs that are not on the list: [\"/a\\n\\u{1b}[2J\"]"
        );
    }

    #[test]
    fn every_unknown_program_is_named_once_up_to_a_bound() {
        let mut programs = Programs::default();
        programs.allow("/usr/bin/server", [1; 48]);
        programs.require("/usr/bin/server");
        let check = |entries: &[_]| {
            let (all, pcr) = list(entries);
            programs.check(&all, &pcr)
        };
        // Before the violation and the program that is missing, and in the order that they ran.
        let written = ("ima-ng", None, "/usr/bin/sh");
        let z = ("ima-ng", Some([4; 48]), "/z");
        let z_again = ("ima-ng", Some([5; 48]), "/z");
        let a = ("ima-ng", Some([6; 48]), "/a");
        let fault = check(&[written, z, a, z_again]);
        assert_eq!(fault, Err(unknown(&["/z", "/a"])));

        let names: Vec<_> = (0..MAX_NAMED + 3).map(|n| format!("/{n}")).collect();
        let lines: Vec<_> = names
            .iter()
            .map(|path| ("ima-ng", Some([4; 48]), path.as_str()))
            .collect();
        let fault = check(&lines).unwrap_err();
        assert!(fault.to_string().ends_with(" and 3 more"));
        let Fault::Unknown { paths, more } = fault else {
            panic!("{fault}");
        };
        assert_eq!((paths.as_slice(), more), (&names[..MAX_NAMED], 3));
    }

    /// Each line comes to the quoted PCR, so only its form is wrong.
    #[test]
    fn a_line_in_another_form_is_refused() {
        let mut programs = Programs::default();
        for path in ["/a", "/a\0b", ""] {
            programs.allow(path, [1; 48]);
        }
        let check = |change: &dyn Fn(&mut Vec<u8>), path| {
            let (mut line, extended) = entry("ima-ng", Some([1; 48]), path);
            change(&mut line);
            programs.check(&line, &sha384(&[[0; 48], extended].concat()))
        };
        assert_eq!(check(&|_| (), "/a"), Ok(()));
        // Of another PCR.
        assert_eq!(check(&|line| line[0] = 11, "/a"), Err(Fault::Malformed));
        // A path that would end early for whoever reads it as C does, and none.
        assert_eq!(check(&|_| (), "/a\0b"), Err(Fault::Malformed));
        assert_eq!(check(&|_| (), ""), Err(Fault::Malformed));
    }
}
