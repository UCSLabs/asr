// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Algorithm identifiers.
//!
//! Every encoded object and signed document names its algorithms by these codes, so a reader
//! never guesses. A code is never reused or renumbered; retiring an algorithm means refusing its
//! code, not giving it a new meaning. The codes of retired algorithms are listed in [`RETIRED`].

/// An algorithm ASR implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmId {
    /// AES-256-GCM-SIV (RFC 8452) with a 96-bit nonce and a 128-bit tag.
    Aes256GcmSiv,
    /// SHA-384.
    Sha384,
    /// HMAC-SHA-384.
    HmacSha384,
    /// HKDF-SHA-384 (RFC 5869).
    HkdfSha384,
    /// Argon2id version 0x13 (RFC 9106).
    Argon2id,
    /// ML-DSA-87 (FIPS 204), hedged signing, with a context string.
    MlDsa87,
    /// SLH-DSA-SHA2-256s (FIPS 205), hedged signing, with a context string: for keys that are
    /// roots, such as policy keys.
    SlhDsaSha2_256s,
    /// ML-KEM-1024 (FIPS 203) key encapsulation, and keys wrapped under it (`kem`).
    MlKem1024,
}

/// Codes of algorithms ASR no longer implements. They are never reused and a reader refuses them:
/// [`AlgorithmId::from_code`] returns `None` for each.
///
/// | Code | Algorithm | Retired | Why |
/// |---|---|---|---|
/// | `0x0001` | AES-256-GCM | 2026-12-07 | Replaced by AES-256-GCM-SIV |
/// | `0x0301` | ML-DSA-65 | 2026-12-07 | Replaced by ML-DSA-87 |
pub const RETIRED: [u16; 2] = [0x0001, 0x0301];

impl AlgorithmId {
    /// Every algorithm.
    pub const ALL: [Self; 8] = [
        Self::Aes256GcmSiv,
        Self::Sha384,
        Self::HmacSha384,
        Self::HkdfSha384,
        Self::Argon2id,
        Self::MlDsa87,
        Self::SlhDsaSha2_256s,
        Self::MlKem1024,
    ];

    /// The stable code in binary formats.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Aes256GcmSiv => 0x0002,
            Self::Sha384 => 0x0101,
            Self::HmacSha384 => 0x0102,
            Self::HkdfSha384 => 0x0103,
            Self::Argon2id => 0x0201,
            Self::MlDsa87 => 0x0302,
            Self::SlhDsaSha2_256s => 0x0311,
            Self::MlKem1024 => 0x0401,
        }
    }

    /// The algorithm with this code, if ASR implements it. A retired code ([`RETIRED`]) is not
    /// implemented, so it gives `None`.
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.code() == code)
    }

    /// The algorithm's name in policy files and reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256GcmSiv => "aes-256-gcm-siv",
            Self::Sha384 => "sha-384",
            Self::HmacSha384 => "hmac-sha-384",
            Self::HkdfSha384 => "hkdf-sha-384",
            Self::Argon2id => "argon2id",
            Self::MlDsa87 => "ml-dsa-87",
            Self::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
            Self::MlKem1024 => "ml-kem-1024",
        }
    }

    /// The algorithm with this policy name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_names_round_trip_and_are_unique() {
        let mut codes: Vec<u16> = AlgorithmId::ALL.iter().map(|a| a.code()).collect();
        for a in AlgorithmId::ALL {
            assert_eq!(AlgorithmId::from_code(a.code()), Some(a));
            assert_eq!(AlgorithmId::from_name(a.name()), Some(a));
        }
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), AlgorithmId::ALL.len());
        assert_eq!(AlgorithmId::from_code(0), None);
        assert_eq!(AlgorithmId::from_name("ed25519"), None);
    }

    #[test]
    fn the_codes_ids_were_published_with_have_not_moved() {
        // Ids are never renumbered. These are the values written into stored formats.
        let published = [
            (AlgorithmId::Aes256GcmSiv, 0x0002),
            (AlgorithmId::Sha384, 0x0101),
            (AlgorithmId::HmacSha384, 0x0102),
            (AlgorithmId::HkdfSha384, 0x0103),
            (AlgorithmId::Argon2id, 0x0201),
            (AlgorithmId::MlDsa87, 0x0302),
            (AlgorithmId::SlhDsaSha2_256s, 0x0311),
            (AlgorithmId::MlKem1024, 0x0401),
        ];
        assert_eq!(published.len(), AlgorithmId::ALL.len());
        for (algorithm, code) in published {
            assert_eq!(algorithm.code(), code, "{}", algorithm.name());
        }
    }

    #[test]
    fn retired_codes_stay_reserved_and_are_refused() {
        // 0x0001 (AES-256-GCM) and 0x0301 (ML-DSA-65) were ASR's first ids. Neither may ever
        // come back or be given another meaning, and no reader may accept either.
        assert_eq!(RETIRED, [0x0001, 0x0301]);
        for code in RETIRED {
            assert_eq!(AlgorithmId::from_code(code), None, "{code:#06x}");
            assert!(
                AlgorithmId::ALL.iter().all(|a| a.code() != code),
                "{code:#06x} was reused"
            );
        }
        assert_eq!(AlgorithmId::from_name("aes-256-gcm"), None);
        assert_eq!(AlgorithmId::from_name("ml-dsa-65"), None);
    }
}
