// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Secret classification.
//!
//! The class of a secret is fixed when it is stored, is authenticated in its object header, and
//! decides what may be done with it. Above all, it decides whether its plaintext may ever be
//! released to the caller.

/// What kind of secret an object holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecretClass {
    /// An ML-DSA-87 signing seed. Used only through [`crate::Vault::sign`]; never released.
    NonExportableSigningKey,
    /// A symmetric key used only inside the vault; never released.
    NonExportableEncryptionKey,
    /// A password the user stored to use elsewhere (password manager). Released on explicit
    /// request.
    RecoverablePassword,
    /// A short-lived credential (a one-time code, a session secret). Released on request.
    TemporaryCredential,
    /// An OAuth access token. Released on request.
    OAuthAccessToken,
    /// An OAuth refresh token. Released on request; rotate on use.
    OAuthRefreshToken,
    /// A TOTP seed. Never released: codes are to be generated inside the vault (not implemented
    /// yet).
    TotpSeed,
    /// An SSH private key. Never released: signing operations are to happen inside the vault (not
    /// implemented yet: SSH keys are classical, which needs a recorded exception).
    SshPrivateKey,
    /// Matrix end-to-end encryption keys held by a client. Released to the client's crypto layer
    /// on request.
    MatrixEncryptionKey,
    /// A media session key (SFrame and the like). Released on request.
    MediaSessionKey,
    /// Recovery material. Released on request, for display to the user once.
    RecoveryMaterial,
    /// Public material stored with integrity protection (certificates, public keys).
    PublicMaterial,
}

impl SecretClass {
    /// Every class.
    pub const ALL: [Self; 12] = [
        Self::NonExportableSigningKey,
        Self::NonExportableEncryptionKey,
        Self::RecoverablePassword,
        Self::TemporaryCredential,
        Self::OAuthAccessToken,
        Self::OAuthRefreshToken,
        Self::TotpSeed,
        Self::SshPrivateKey,
        Self::MatrixEncryptionKey,
        Self::MediaSessionKey,
        Self::RecoveryMaterial,
        Self::PublicMaterial,
    ];

    /// The stable code in object headers. Never renumber.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::NonExportableSigningKey => 0x0001,
            Self::NonExportableEncryptionKey => 0x0002,
            Self::RecoverablePassword => 0x0010,
            Self::TemporaryCredential => 0x0011,
            Self::OAuthAccessToken => 0x0012,
            Self::OAuthRefreshToken => 0x0013,
            Self::TotpSeed => 0x0020,
            Self::SshPrivateKey => 0x0021,
            Self::MatrixEncryptionKey => 0x0030,
            Self::MediaSessionKey => 0x0031,
            Self::RecoveryMaterial => 0x0040,
            Self::PublicMaterial => 0x0050,
        }
    }

    /// The class with this code.
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.code() == code)
    }

    /// Whether the plaintext may be released to the caller at all, through
    /// [`crate::Vault::with_plaintext`]. Keys meant to be used through operations are never
    /// released (INV-003).
    #[must_use]
    pub const fn releases_plaintext(self) -> bool {
        !matches!(
            self,
            Self::NonExportableSigningKey
                | Self::NonExportableEncryptionKey
                | Self::TotpSeed
                | Self::SshPrivateKey
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_are_unique() {
        let mut codes: Vec<u16> = SecretClass::ALL.iter().map(|c| c.code()).collect();
        for c in SecretClass::ALL {
            assert_eq!(SecretClass::from_code(c.code()), Some(c));
        }
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), SecretClass::ALL.len());
    }

    #[test]
    fn operation_only_classes_never_release_plaintext() {
        for c in [
            SecretClass::NonExportableSigningKey,
            SecretClass::NonExportableEncryptionKey,
            SecretClass::TotpSeed,
            SecretClass::SshPrivateKey,
        ] {
            assert!(!c.releases_plaintext(), "{c:?}");
        }
        assert!(SecretClass::RecoverablePassword.releases_plaintext());
    }
}
