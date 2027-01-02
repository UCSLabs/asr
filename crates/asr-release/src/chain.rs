// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! From the root's public key to the digest of a program, over bytes the caller has read.
//!
//! root key → certificate of the Release signing key → manifest → list of programs. Each step is
//! checked before the next file is read as anything but bytes.

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::{SHA384_LEN, sha384};
use asr_crypto::sign::SignatureContext;

use crate::format::{Binaries, Certificate, Manifest, Root};

/// The FIPS 205 context of a certificate's signature.
const CERTIFICATE_CONTEXT: &[u8] = b"ucslabs-release-cert-v1";
/// The FIPS 204 context of a manifest's signature.
const MANIFEST_CONTEXT: &[u8] = b"ucslabs-release-manifest-v1";

/// The six files that an installer leaves on a host, as bytes.
#[derive(Clone, Debug, Default)]
pub struct Files {
    /// `release-root.txt`.
    pub root: Vec<u8>,
    /// `SHA384SUMS-<project>.cert`.
    pub certificate: Vec<u8>,
    /// `SHA384SUMS-<project>.cert.sig`.
    pub certificate_signature: Vec<u8>,
    /// `SHA384SUMS-<project>`.
    pub manifest: Vec<u8>,
    /// `SHA384SUMS-<project>.sig`.
    pub manifest_signature: Vec<u8>,
    /// `BINARIES-<project>`.
    pub binaries: Vec<u8>,
}

/// A Release's list of programs, every signature above it checked.
#[derive(Debug)]
pub struct Release<'a> {
    binaries: Binaries<'a>,
    not_before: i64,
    not_after: i64,
}

/// Check the whole chain for `project`.
///
/// It says that the holder of the root vouches for the list. It does not say that the root is the
/// right one: that is as good as where the root's file came from and who can write it.
///
/// # Errors
///
/// [`ErrorKind::SignatureInvalid`] if either signature does not verify;
/// [`ErrorKind::IntegrityFailure`] if the manifest does not list this list of programs, or a file is
/// for another root or project; [`ErrorKind::UnsupportedFormat`] or [`ErrorKind::ResourceLimit`] for
/// a file that is not in its format.
pub fn verify<'a>(project: &str, files: &'a Files) -> Result<Release<'a>> {
    let differs = |context| Error::new(ErrorKind::IntegrityFailure, context);
    let unsigned = |context| Error::new(ErrorKind::SignatureInvalid, context);

    let root = Root::parse(&files.root)?;
    root.key
        .verify(
            &files.certificate,
            SignatureContext::new(CERTIFICATE_CONTEXT)?,
            &files.certificate_signature,
        )
        .map_err(|_| unsigned("the release certificate is not signed by the installed root"))?;
    let certificate = Certificate::parse(&files.certificate)?;
    if certificate.generation != root.generation {
        return Err(differs("the release certificate names another root"));
    }
    certificate
        .key
        .verify(
            &files.manifest,
            SignatureContext::new(MANIFEST_CONTEXT)?,
            &files.manifest_signature,
        )
        .map_err(|_| unsigned("the release manifest is not signed by the certified key"))?;
    // One key signs every project's manifest, and a manifest does not name its project. What it
    // lists does: another project's manifest has no `BINARIES-<project>` of this one.
    let listed = Manifest::parse(&files.manifest)?
        .digest_of(&format!("BINARIES-{project}"))
        .copied()
        .ok_or(differs(
            "the release manifest has no list of programs for this product",
        ))?;
    if sha384(&files.binaries) != listed {
        return Err(differs(
            "the list of programs is not the one the release manifest names",
        ));
    }
    let binaries = Binaries::parse(&files.binaries)?;
    if binaries.project() != project {
        return Err(differs("the list of programs is for another product"));
    }
    Ok(Release {
        binaries,
        not_before: certificate.not_before,
        not_after: certificate.not_after,
    })
}

impl Release<'_> {
    /// Whether the Release has a program at `path` with this SHA-384.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::IntegrityFailure`] if no program is listed at `path`, or none there has this
    /// digest. A program of the same Release at another path does not count, so one of a product's
    /// programs cannot stand in for another.
    pub fn check(&self, path: &str, digest: &[u8; SHA384_LEN]) -> Result<()> {
        let mut at_path = self
            .binaries
            .entries()
            .iter()
            .filter(|(p, _)| *p == path)
            .peekable();
        if at_path.peek().is_none() {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "the signed release lists no program at this path",
            ));
        }
        if at_path.any(|(_, listed)| listed == digest) {
            return Ok(());
        }
        Err(Error::new(
            ErrorKind::IntegrityFailure,
            "the program is not the one in the signed release",
        ))
    }

    /// Whether `today`, as days since 1970-01-01, is inside the certificate's dates.
    #[must_use]
    pub fn in_date(&self, today: i64) -> bool {
        (self.not_before..=self.not_after).contains(&today)
    }
}
