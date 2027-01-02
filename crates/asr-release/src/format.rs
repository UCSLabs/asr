// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The text files of a signed Release that stay on a host, read strictly.
//!
//! All but `BINARIES-<project>` and `release-root.txt` are written by
//! `release-manifest.py` of <https://github.com/UCSLabs/release-verify>, whose rules this module follows. Every file is printable ASCII
//! with LF line ends, a newline at the end and no blank line. One `key: value` a line, in a fixed
//! order, except the manifest, whose lines are `<sha384>  <name>`. An unknown, missing, repeated or
//! misplaced field refuses the file, and so does anything after the last one.
//!
//! **Nothing here is trusted.** These functions read; [`crate::chain`] checks the signatures and is
//! what a caller uses. They are public for the fuzz target `release_files`.

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::{SHA384_LEN, sha384};
use asr_crypto::sign::MlDsa87VerifyingKey;
use asr_crypto::slh_dsa::SlhDsaSha2_256sVerifyingKey;

/// The largest text file read: the release scripts' own limit.
pub const MAX_TEXT: usize = 1 << 20;
/// The longest program path a list may hold.
pub const MAX_PATH: usize = 1024;
/// The longest file name a manifest may list.
const MAX_NAME: usize = 200;

/// What a DER SubjectPublicKeyInfo of an ML-DSA-87 key starts with (RFC 9881): two SEQUENCEs, the
/// algorithm's OID with no parameters, and the header of the BIT STRING that holds the key. Every
/// length in it is fixed, so the prefix and the key's length are the whole format.
const ML_DSA_87_SPKI: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];
/// The same for SLH-DSA-SHA2-256s (RFC 9909).
const SLH_DSA_SHA2_256S_SPKI: [u8; 18] = [
    0x30, 0x50, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18, 0x03,
    0x41, 0x00,
];

const fn malformed(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

/// The lines of a text file, without the last newline.
fn lines<'a>(
    data: &'a [u8],
    context: &'static str,
) -> Result<impl Iterator<Item = &'a str> + use<'a>> {
    let err = malformed(context);
    if data.len() > MAX_TEXT {
        return Err(Error::new(ErrorKind::ResourceLimit, context));
    }
    let text = core::str::from_utf8(data).map_err(|_| err)?;
    let body = text.strip_suffix('\n').ok_or(err)?;
    if body.split('\n').any(str::is_empty)
        || !body
            .bytes()
            .all(|b| b == b'\n' || (0x20..0x7f).contains(&b))
    {
        return Err(err);
    }
    Ok(body.split('\n'))
}

/// The value of a line that must be `<key>: <value>`.
fn value<'a>(line: Option<&'a str>, key: &str, context: &'static str) -> Result<&'a str> {
    line.and_then(|l| l.strip_prefix(key))
        .and_then(|l| l.strip_prefix(": "))
        .filter(|v| !v.is_empty() && v.trim() == *v)
        .ok_or(malformed(context))
}

/// A positive integer of at most nine digits, with no leading zero.
fn number(text: &str, context: &'static str) -> Result<u32> {
    if text.len() > 9 || text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed(context));
    }
    text.parse().map_err(|_| malformed(context))
}

/// 96 lowercase hex digits.
fn digest(text: &str) -> Option<[u8; SHA384_LEN]> {
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != SHA384_LEN || !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; SHA384_LEN];
    for (byte, [hi, lo]) in out.iter_mut().zip(pairs) {
        *byte = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

/// Standard base64 with its padding, in the one encoding a value has: no other character, and no
/// stray bits in the last group.
fn base64(text: &str) -> Option<Vec<u8>> {
    let sextet = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let (groups, rest) = text.as_bytes().as_chunks::<4>();
    if groups.is_empty() || !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(groups.len().saturating_mul(3));
    for (i, group) in groups.iter().enumerate() {
        let padding = group.iter().rev().take_while(|b| **b == b'=').count();
        if padding > 2 || (padding > 0 && i + 1 != groups.len()) {
            return None;
        }
        let mut bits = 0u32;
        for (j, byte) in group.iter().enumerate() {
            let six = if j + padding >= group.len() {
                0
            } else {
                sextet(*byte)?
            };
            bits = (bits << 6) | u32::from(six);
        }
        let [_, a, b, c] = bits.to_be_bytes();
        match padding {
            0 => out.extend([a, b, c]),
            1 if c == 0 => out.extend([a, b]),
            2 if b == 0 && c == 0 => out.push(a),
            _ => return None,
        }
    }
    Some(out)
}

/// The key bytes of the public key in two fields: base64 of its DER, which must start with `prefix`,
/// and the `sha384:<hex>` fingerprint of that DER, which must be right.
fn public_key(
    encoded: &str,
    fingerprint: &str,
    prefix: &[u8],
    context: &'static str,
) -> Result<Vec<u8>> {
    let der = base64(encoded).ok_or(malformed(context))?;
    let named = fingerprint
        .strip_prefix("sha384:")
        .and_then(digest)
        .ok_or(malformed(context))?;
    if sha384(&der) != named {
        return Err(malformed(context));
    }
    der.strip_prefix(prefix)
        .map(<[u8]>::to_vec)
        .ok_or(malformed(context))
}

/// A `YYYY-MM-DD` date, as days since 1970-01-01.
fn day(text: &str, context: &'static str) -> Result<i64> {
    let bad = malformed(context);
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = text.as_bytes() else {
        return Err(bad);
    };
    let decimal = |digits: &[u8]| {
        digits.iter().try_fold(0i64, |n, b| {
            b.is_ascii_digit().then(|| n * 10 + i64::from(b - b'0'))
        })
    };
    let year = decimal(&[*y1, *y2, *y3, *y4]).ok_or(bad)?;
    let month = decimal(&[*m1, *m2]).ok_or(bad)?;
    let day = decimal(&[*d1, *d2]).ok_or(bad)?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad),
    };
    if year == 0 || !(1..=last).contains(&day) {
        return Err(bad);
    }
    // Count from 1 March, so that a leap day is the last day of its year.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + day - 1;
    Ok(days - 719_468)
}

/// `release-root.txt`: the Release root key that the installer checked the Release under.
///
/// ```text
/// format: ucslabs-release-installed-root-v1
/// root-generation: 1
/// root-public-key: <base64 of the DER SubjectPublicKeyInfo>
/// root-fingerprint: sha384:<hex>
/// ```
#[derive(Debug)]
pub struct Root {
    /// Which root this is: 1 for the first, one more after each handover.
    pub generation: u32,
    /// The key.
    pub key: SlhDsaSha2_256sVerifyingKey,
}

impl Root {
    /// Read the file.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] if it is not exactly this format, or
    /// [`ErrorKind::ResourceLimit`] if it is over [`MAX_TEXT`].
    pub fn parse(data: &[u8]) -> Result<Self> {
        const BAD: &str = "the release root's file is malformed";
        let mut lines = lines(data, BAD)?;
        if value(lines.next(), "format", BAD)? != "ucslabs-release-installed-root-v1" {
            return Err(malformed("the release root's file has an unknown format"));
        }
        let generation = number(value(lines.next(), "root-generation", BAD)?, BAD)?;
        let encoded = value(lines.next(), "root-public-key", BAD)?;
        let fingerprint = value(lines.next(), "root-fingerprint", BAD)?;
        if lines.next().is_some() {
            return Err(malformed(BAD));
        }
        let key = public_key(encoded, fingerprint, &SLH_DSA_SHA2_256S_SPKI, BAD)?;
        Ok(Self {
            generation,
            key: SlhDsaSha2_256sVerifyingKey::from_bytes(&key).map_err(|_| malformed(BAD))?,
        })
    }
}

/// `SHA384SUMS-<project>.cert`: the Release signing key, as a root vouches for it.
#[derive(Debug)]
pub struct Certificate {
    /// The generation of the root that signed it.
    pub generation: u32,
    /// The Release signing key.
    pub key: MlDsa87VerifyingKey,
    /// Its first day, as days since 1970-01-01.
    pub not_before: i64,
    /// Its last day.
    pub not_after: i64,
}

impl Certificate {
    /// Read the file.
    ///
    /// # Errors
    ///
    /// As [`Root::parse`].
    pub fn parse(data: &[u8]) -> Result<Self> {
        const BAD: &str = "the release certificate is malformed";
        let mut lines = lines(data, BAD)?;
        if value(lines.next(), "format", BAD)? != "ucslabs-release-cert-v1" {
            return Err(malformed("the release certificate has an unknown format"));
        }
        number(value(lines.next(), "serial", BAD)?, BAD)?;
        let generation = number(value(lines.next(), "root-generation", BAD)?, BAD)?;
        if value(lines.next(), "algorithm", BAD)? != "ML-DSA-87" {
            return Err(malformed("the release certificate is not for ML-DSA-87"));
        }
        let fingerprint = value(lines.next(), "fingerprint", BAD)?;
        let encoded = value(lines.next(), "public-key", BAD)?;
        let not_before = day(value(lines.next(), "not-before", BAD)?, BAD)?;
        let not_after = day(value(lines.next(), "not-after", BAD)?, BAD)?;
        if lines.next().is_some() || not_after < not_before {
            return Err(malformed(BAD));
        }
        let key = public_key(encoded, fingerprint, &ML_DSA_87_SPKI, BAD)?;
        Ok(Self {
            generation,
            key: MlDsa87VerifyingKey::from_bytes(&key).map_err(|_| malformed(BAD))?,
            not_before,
            not_after,
        })
    }
}

/// `SHA384SUMS-<project>`: every file of the Release and its SHA-384, sorted by name.
#[derive(Debug)]
pub struct Manifest<'a> {
    entries: Vec<(&'a str, [u8; SHA384_LEN])>,
}

impl<'a> Manifest<'a> {
    /// Read the file.
    ///
    /// # Errors
    ///
    /// As [`Root::parse`].
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        const BAD: &str = "the release manifest is malformed";
        let mut entries: Vec<(&str, [u8; SHA384_LEN])> = Vec::new();
        for line in lines(data, BAD)? {
            let (hex, name) = line.split_once("  ").ok_or(malformed(BAD))?;
            let digest = digest(hex).ok_or(malformed(BAD))?;
            // Sorted, so a name cannot be there twice.
            if !file_name(name) || entries.last().is_some_and(|(last, _)| *last >= name) {
                return Err(malformed(BAD));
            }
            entries.push((name, digest));
        }
        Ok(Self { entries })
    }

    /// The files and their digests, in the manifest's order.
    #[must_use]
    pub fn entries(&self) -> &[(&'a str, [u8; SHA384_LEN])] {
        &self.entries
    }

    /// The digest of the file `name`, if the manifest lists it.
    #[must_use]
    pub fn digest_of(&self, name: &str) -> Option<&[u8; SHA384_LEN]> {
        self.entries.iter().find(|(n, _)| *n == name).map(|e| &e.1)
    }
}

/// A name a manifest may list: the release scripts' rule.
fn file_name(name: &str) -> bool {
    name.len() <= MAX_NAME
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+~-".contains(&b))
        && !name.contains("..")
        && !name.starts_with("SHA384SUMS-")
}

/// `BINARIES-<project>`: every program in the Release's packages, by the path it is installed at.
///
/// ```text
/// format: ucslabs-release-binaries-v1
/// project: demo
/// binary: <sha384> /usr/bin/demo
/// ```
///
/// One `binary` line for each program, sorted by path and then by digest, none twice. A path is
/// there more than once when packages for different systems each hold their own build of it.
#[derive(Debug)]
pub struct Binaries<'a> {
    project: &'a str,
    entries: Vec<(&'a str, [u8; SHA384_LEN])>,
}

impl<'a> Binaries<'a> {
    /// Read the file.
    ///
    /// # Errors
    ///
    /// As [`Root::parse`].
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        const BAD: &str = "the release's list of programs is malformed";
        let mut lines = lines(data, BAD)?;
        if value(lines.next(), "format", BAD)? != "ucslabs-release-binaries-v1" {
            return Err(malformed(
                "the release's list of programs has an unknown format",
            ));
        }
        let project = value(lines.next(), "project", BAD)?;
        if !project_name(project) {
            return Err(malformed(BAD));
        }
        let mut entries: Vec<(&str, [u8; SHA384_LEN])> = Vec::new();
        for line in lines {
            let entry = value(Some(line), "binary", BAD)?;
            let (hex, path) = entry.split_once(' ').ok_or(malformed(BAD))?;
            let entry = (path, digest(hex).ok_or(malformed(BAD))?);
            if !program_path(path) || entries.last().is_some_and(|last| *last >= entry) {
                return Err(malformed(BAD));
            }
            entries.push(entry);
        }
        if entries.is_empty() {
            return Err(malformed("the release's list of programs is empty"));
        }
        Ok(Self { project, entries })
    }

    /// The project the list is for.
    #[must_use]
    pub const fn project(&self) -> &'a str {
        self.project
    }

    /// The programs and their digests, in the list's order.
    #[must_use]
    pub fn entries(&self) -> &[(&'a str, [u8; SHA384_LEN])] {
        &self.entries
    }
}

/// A project's name, as the release scripts have it: `[a-z0-9][a-z0-9-]{0,63}`.
#[must_use]
pub fn project_name(name: &str) -> bool {
    name.len() <= 64
        && !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A path a list may hold: absolute, of plain characters, with no empty, `.` or `..` part, so that a
/// program has one spelling.
#[must_use]
pub fn program_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+~@%:=,-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_real_days() {
        let d = |s: &str| day(s, "test");
        assert_eq!(d("1970-01-01").unwrap(), 0);
        assert_eq!(d("1969-12-31").unwrap(), -1);
        // `date -u -d 2026-12-30 +%s` / 86400, and the same for the others.
        assert_eq!(d("2026-12-30").unwrap(), 20_817);
        assert_eq!(d("2000-02-29").unwrap(), 11_016);
        assert_eq!(d("2100-03-01").unwrap(), 47_541);
        assert_eq!(d("9999-12-31").unwrap(), 2_932_896);
        for bad in [
            "2026-02-29",
            "2100-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-01-00",
            "0000-01-01",
            "2026-1-01",
            "2026-01-01 ",
            "+026-01-01",
            "",
        ] {
            assert!(d(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn base64_has_one_encoding() {
        // RFC 4648, section 10.
        for (text, bytes) in [
            ("Zg==", &b"f"[..]),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("Zm9vYg==", b"foob"),
            ("Zm9vYmE=", b"fooba"),
            ("Zm9vYmFy", b"foobar"),
            ("+/+/", &[0xfb, 0xff, 0xbf]),
        ] {
            assert_eq!(base64(text).as_deref(), Some(bytes), "{text}");
        }
        for bad in [
            "", "Zg", "Zg=", "Zg===", "Zh==", "Zm9=", "Z===", "====", "Zg==Zg==", "Zm9v\n", "-_-_",
            "Zm 9",
        ] {
            assert_eq!(base64(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_program_has_one_spelling() {
        for good in ["/usr/bin/demo", "/a", "/usr/libexec/x-1.2/y_z+@~"] {
            assert!(program_path(good), "{good}");
        }
        for bad in [
            "",
            "/",
            "usr/bin/demo",
            "//usr/bin/demo",
            "/usr//bin",
            "/usr/./bin",
            "/usr/../bin",
            "/usr/bin/",
            "/usr/bin/a b",
            "/usr/bin/\u{e9}",
            "/usr/bin/a\n",
        ] {
            assert!(!program_path(bad), "{bad:?}");
        }
        assert!(!program_path(&format!("/{}", "a".repeat(MAX_PATH))));
    }

    #[test]
    fn lists_are_sorted_without_repeats_and_nothing_else_fits() {
        let (a, b) = ("0".repeat(96), "1".repeat(96));
        let list = |lines: &str| {
            format!("format: ucslabs-release-binaries-v1\nproject: demo\n{lines}").into_bytes()
        };
        let ok = list(&format!(
            "binary: {a} /bin/x\nbinary: {b} /bin/x\nbinary: {a} /bin/y\n"
        ));
        let parsed = Binaries::parse(&ok).unwrap();
        assert_eq!(parsed.project(), "demo");
        assert_eq!(parsed.entries().len(), 3, "one path, two systems' builds");
        for bad in [
            String::new(),
            format!("binary: {b} /bin/x\nbinary: {a} /bin/x\n"),
            format!("binary: {a} /bin/x\nbinary: {a} /bin/x\n"),
            format!("binary: {a} /bin/y\nbinary: {a} /bin/x\n"),
            format!("binary: {a}  /bin/x\n"),
            format!("binary: {} /bin/x\n", "A".repeat(96)),
            format!("binary: {} /bin/x\n", "0".repeat(95)),
            format!("binary: {a} bin/x\n"),
            format!("binary: {a} /bin/x"),
            format!("binary: {a} /bin/x\n\n"),
            format!("binary: {a} /bin/x\r\n"),
            format!("binary: {a} /bin/x\nnote: hello\n"),
        ] {
            assert!(Binaries::parse(&list(&bad)).is_err(), "{bad:?}");
        }

        let line = |name: &str| format!("{a}  {name}\n");
        let ok = line("a.rpm") + &line("b.rpm");
        let manifest = Manifest::parse(ok.as_bytes()).unwrap();
        assert!(manifest.digest_of("a.rpm").is_some());
        assert!(manifest.digest_of("c.rpm").is_none());
        for bad in [
            line("b.rpm") + &line("a.rpm"),
            line("a.rpm") + &line("a.rpm"),
            line("../a.rpm"),
            line("a..rpm"),
            line("/a.rpm"),
            line("SHA384SUMS-demo"),
            format!("{a} a.rpm\n"),
            "\n".to_owned(),
            String::new(),
        ] {
            assert!(Manifest::parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_file_over_the_limit_is_refused_before_it_is_read() {
        let err = Manifest::parse(&vec![b'a'; MAX_TEXT + 1]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceLimit);
    }
}
