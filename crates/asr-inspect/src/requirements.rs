// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Requirements per binary format, read from a requirements file.
//!
//! `asr-policy artefact-requirements` writes this file from a policy's `[build.artefact]` lists;
//! `asr-inspect --requirements` reads it. The two tools stay apart (`crate-boundaries.toml`: the
//! inspector reaches no policy or crypto code, the policy tool no binary parser), so this small
//! text format is the only thing they share. Version 1:
//!
//! ```text
//! asr-artefact-requirements 1
//! # A comment. Blank lines are ignored.
//! elf pie,nx,wx-segments-absent,full-relro
//! pe pie,nx,high-entropy-aslr,wx-segments-absent
//! macho pie,nx,wx-segments-absent
//! ```
//!
//! The first line is exactly the header. Each other line is blank, a comment starting with `#`,
//! or one format (`elf`, `pe`, `macho`), one space and a comma-separated list of property names.
//! A line may end in CR LF. The parser is strict: an unknown format or property, a format given
//! twice, a property listed twice for one format, an empty list, any other whitespace or a file
//! with no format line is refused. A format the file does not list has no requirements, and
//! [`Requirements::for_format`] says so; the caller fails such a binary (an unknown is never a
//! pass).

use std::collections::BTreeMap;

use asr_core::{Error, ErrorKind, Result};

use crate::{Format, Property};

/// The first line of a version-1 requirements file.
pub const REQUIREMENTS_HEADER: &str = "asr-artefact-requirements 1";

/// The largest requirements file [`Requirements::parse`] accepts: 4 KiB. Every property for every
/// format, with comments, fits several times over.
pub const MAX_REQUIREMENTS_BYTES: usize = 4096;

/// Required properties per binary format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirements {
    by_format: BTreeMap<Format, Vec<Property>>,
}

impl Requirements {
    /// Parse a version-1 requirements file.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] for more than [`MAX_REQUIREMENTS_BYTES`] bytes;
    /// [`ErrorKind::InvalidArgument`] for anything that breaks the rules in the module
    /// documentation.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_REQUIREMENTS_BYTES {
            return Err(Error::new(
                ErrorKind::ResourceLimit,
                "requirements file exceeds the size limit",
            ));
        }
        let text = core::str::from_utf8(bytes)
            .map_err(|_| invalid("requirements file is not valid UTF-8"))?;
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        if lines.next() != Some(REQUIREMENTS_HEADER) {
            return Err(invalid(
                "requirements file does not start with the version-1 header",
            ));
        }
        let mut by_format = BTreeMap::new();
        for line in lines {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (format, list) = line
                .split_once(' ')
                .ok_or_else(|| invalid("requirements line is not a format and a list"))?;
            let format = format_from_name(format)
                .ok_or_else(|| invalid("unknown format in the requirements file"))?;
            let properties = parse_list(list)?;
            if by_format.insert(format, properties).is_some() {
                return Err(invalid("format listed twice in the requirements file"));
            }
        }
        if by_format.is_empty() {
            return Err(invalid("requirements file lists no format"));
        }
        Ok(Self { by_format })
    }

    /// The properties required of a binary in `format`, in file order; `None` when the file sets
    /// none for that format.
    #[must_use]
    pub fn for_format(&self, format: Format) -> Option<&[Property]> {
        self.by_format.get(&format).map(Vec::as_slice)
    }
}

fn invalid(context: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, context)
}

fn format_from_name(name: &str) -> Option<Format> {
    [Format::Elf, Format::Pe, Format::MachO]
        .into_iter()
        .find(|f| f.name() == name)
}

fn parse_list(list: &str) -> Result<Vec<Property>> {
    let mut properties = Vec::new();
    for name in list.split(',') {
        let property = Property::from_name(name)
            .ok_or_else(|| invalid("unknown property in the requirements file"))?;
        if properties.contains(&property) {
            return Err(invalid("property listed twice for one format"));
        }
        properties.push(property);
    }
    Ok(properties)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Requirements> {
        Requirements::parse(text.as_bytes())
    }

    fn refused(text: &str) -> &'static str {
        match parse(text) {
            Ok(r) => panic!("accepted: {text:?} as {r:?}"),
            Err(e) => e.context(),
        }
    }

    #[test]
    fn a_full_file_parses_in_order() {
        let r = parse(
            "asr-artefact-requirements 1\n# from example-server v1\n\nelf pie,nx,full-relro\r\n\
             pe nx,pie\nmacho pie\n",
        )
        .unwrap();
        assert_eq!(
            r.for_format(Format::Elf),
            Some(&[Property::Pie, Property::Nx, Property::FullRelro][..])
        );
        assert_eq!(
            r.for_format(Format::Pe),
            Some(&[Property::Nx, Property::Pie][..])
        );
        assert_eq!(r.for_format(Format::MachO), Some(&[Property::Pie][..]));
    }

    #[test]
    fn an_unlisted_format_has_no_requirements() {
        let r = parse("asr-artefact-requirements 1\nelf pie").unwrap();
        assert!(r.for_format(Format::Pe).is_none());
        assert!(r.for_format(Format::MachO).is_none());
    }

    #[test]
    fn every_property_name_is_accepted() {
        let all: Vec<&str> = Property::ALL.iter().map(|p| p.name()).collect();
        let r = parse(&format!(
            "asr-artefact-requirements 1\nelf {}",
            all.join(",")
        ))
        .unwrap();
        assert_eq!(r.for_format(Format::Elf), Some(&Property::ALL[..]));
    }

    /// The names `asr-policy` writes (its `ArtefactProperty`). The same list is checked against
    /// the policy side in `asr-policy-tool`'s tests, so neither vocabulary can drift alone.
    const POLICY_VOCABULARY: [&str; 12] = [
        "pie",
        "nx",
        "wx-segments-absent",
        "full-relro",
        "stack-protector",
        "high-entropy-aslr",
        "control-flow-guard",
        "cet-shadow-stack",
        "indirect-branch-tracking",
        "no-rpath",
        "debug-info-separated",
        "code-signature-blob-present",
    ];

    #[test]
    fn the_vocabulary_matches_the_policy_side() {
        let names: Vec<&str> = Property::ALL.iter().map(|p| p.name()).collect();
        assert_eq!(names, POLICY_VOCABULARY);
    }

    #[test]
    fn malformed_files_are_refused() {
        let h = "asr-artefact-requirements 1\n";
        assert_eq!(
            refused(""),
            "requirements file does not start with the version-1 header"
        );
        assert_eq!(
            refused("asr-artefact-requirements 2\nelf pie"),
            "requirements file does not start with the version-1 header"
        );
        assert_eq!(
            refused("# comment first\nasr-artefact-requirements 1\nelf pie"),
            "requirements file does not start with the version-1 header"
        );
        assert_eq!(refused(h), "requirements file lists no format");
        assert_eq!(
            refused(&format!("{h}# only a comment\n\n")),
            "requirements file lists no format"
        );
        assert_eq!(
            refused(&format!("{h}elf")),
            "requirements line is not a format and a list"
        );
        assert_eq!(
            refused(&format!("{h}elf\tpie")),
            "requirements line is not a format and a list"
        );
        assert_eq!(
            refused(&format!("{h}coff pie")),
            "unknown format in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h}ELF pie")),
            "unknown format in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h} elf pie")),
            "unknown format in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h}elf ")),
            "unknown property in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h}elf pie,")),
            "unknown property in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h}elf pie, nx")),
            "unknown property in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h}elf pie nx")),
            "unknown property in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h}elf pie,aslr")),
            "unknown property in the requirements file"
        );
        assert_eq!(
            refused(&format!("{h}elf pie,nx,pie")),
            "property listed twice for one format"
        );
        assert_eq!(
            refused(&format!("{h}elf pie\nelf nx")),
            "format listed twice in the requirements file"
        );
        assert_eq!(
            refused("asr-artefact-requirements 1\r\r\nelf pie"),
            "requirements file does not start with the version-1 header"
        );
    }

    #[test]
    fn non_utf8_and_oversized_files_are_refused() {
        assert_eq!(
            Requirements::parse(b"asr-artefact-requirements 1\nelf pie\xff")
                .unwrap_err()
                .context(),
            "requirements file is not valid UTF-8"
        );
        let mut big = format!("{REQUIREMENTS_HEADER}\nelf pie\n");
        while big.len() <= MAX_REQUIREMENTS_BYTES {
            big.push_str("# padding\n");
        }
        let err = Requirements::parse(big.as_bytes()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceLimit);
        // Exactly at the limit is still read.
        let mut at = format!("{REQUIREMENTS_HEADER}\nelf pie\n#");
        while at.len() < MAX_REQUIREMENTS_BYTES {
            at.push('x');
        }
        assert!(Requirements::parse(at.as_bytes()).is_ok());
    }
}
