// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Trust domains and security scopes.
//!
//! Every key ASR derives or wraps is bound to a [`SecurityScope`]: one trust domain and one
//! product. The scope goes into key derivation and into the authenticated header of every
//! encrypted object, so a key or object from one product or domain cannot be used in another
//! (INV-014, INV-019, INV-022). There is no scope that spans products: ASR has no universal key.

use core::fmt;

use crate::error::{Error, ErrorKind, Result};

/// The independent trust domains. Compromise of one must not grant
/// another's keys, credentials or authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TrustDomain {
    /// Identity: an identity server's signing keys and credentials.
    Identity,
    /// Infrastructure and workload identity.
    Infrastructure,
    /// Communications: messages, calls and their keys.
    Communications,
    /// Network access.
    NetworkAccess,
    /// Privileged management.
    PrivilegedManagement,
    /// Personal secrets: what a person keeps in a vault.
    PersonalSecrets,
}

impl TrustDomain {
    /// Every domain.
    pub const ALL: [Self; 6] = [
        Self::Identity,
        Self::Infrastructure,
        Self::Communications,
        Self::NetworkAccess,
        Self::PrivilegedManagement,
        Self::PersonalSecrets,
    ];

    /// The domain's name in policy files, key derivation labels and object headers.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Infrastructure => "infrastructure",
            Self::Communications => "communications",
            Self::NetworkAccess => "network-access",
            Self::PrivilegedManagement => "privileged-management",
            Self::PersonalSecrets => "personal-secrets",
        }
    }

    /// The stable one-byte code used in binary formats. Never renumber.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Identity => 1,
            Self::Infrastructure => 2,
            Self::Communications => 3,
            Self::NetworkAccess => 4,
            Self::PrivilegedManagement => 5,
            Self::PersonalSecrets => 6,
        }
    }

    /// The domain with this policy name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.name() == name)
    }

    /// The domain with this binary code.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.code() == code)
    }
}

/// The longest identifier ASR accepts (product, vault, policy and object names).
pub const MAX_IDENTIFIER_LEN: usize = 64;

/// A validated identifier: 1 to 64 bytes of `a`-`z`, `0`-`9` and `-`, not starting or ending
/// with `-`. Used for product, vault and policy names, which reach key-derivation labels and
/// binary headers, so the alphabet is closed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identifier(String);

impl Identifier {
    /// Validate and wrap an identifier.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is empty, too long, or uses another character.
    pub fn new(value: &str) -> Result<Self> {
        let bytes = value.as_bytes();
        let valid_chars = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        let valid_ends = !value.starts_with('-') && !value.ends_with('-');
        if bytes.is_empty() || bytes.len() > MAX_IDENTIFIER_LEN || !valid_chars || !valid_ends {
            return Err(Error::new(ErrorKind::InvalidArgument, "identifier"));
        }
        Ok(Self(value.to_owned()))
    }

    /// The identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One product in one trust domain: the unit every key is scoped to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SecurityScope {
    domain: TrustDomain,
    product: Identifier,
}

impl SecurityScope {
    /// A scope for `product` in `domain`.
    #[must_use]
    pub const fn new(domain: TrustDomain, product: Identifier) -> Self {
        Self { domain, product }
    }

    /// The trust domain.
    #[must_use]
    pub const fn domain(&self) -> TrustDomain {
        self.domain
    }

    /// The product.
    #[must_use]
    pub const fn product(&self) -> &Identifier {
        &self.product
    }

    /// An unambiguous byte encoding for key-derivation labels and authenticated data:
    /// the domain code, the product's length as one byte, then the product.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let product = self.product.as_str().as_bytes();
        let mut out = Vec::with_capacity(product.len().saturating_add(2));
        out.push(self.domain.code());
        // An identifier is at most 64 bytes, so its length fits in one byte.
        out.push(u8::try_from(product.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(product);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_validated() {
        for ok in ["a", "example-server", "example-server-2", &"a".repeat(64)] {
            assert!(Identifier::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "a-",
            "A",
            "a_b",
            "a b",
            "é",
            &"a".repeat(65),
            "a/../b",
            "a\0",
        ] {
            assert!(Identifier::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn domain_codes_and_names_round_trip() {
        for d in TrustDomain::ALL {
            assert_eq!(TrustDomain::from_code(d.code()), Some(d));
            assert_eq!(TrustDomain::from_name(d.name()), Some(d));
        }
        assert_eq!(TrustDomain::from_code(0), None);
    }

    /// Every domain with its pinned code and name. Both reach key-derivation labels and
    /// authenticated headers, so changing one invalidates every existing object and key. The
    /// `match` has no wildcard: a new variant fails to compile until it is pinned here.
    #[test]
    fn every_trust_domain_has_its_pinned_code_and_name() {
        fn pinned(domain: TrustDomain) -> (u8, &'static str) {
            match domain {
                TrustDomain::Identity => (1, "identity"),
                TrustDomain::Infrastructure => (2, "infrastructure"),
                TrustDomain::Communications => (3, "communications"),
                TrustDomain::NetworkAccess => (4, "network-access"),
                TrustDomain::PrivilegedManagement => (5, "privileged-management"),
                TrustDomain::PersonalSecrets => (6, "personal-secrets"),
            }
        }
        assert_eq!(TrustDomain::ALL.len(), 6);
        for domain in TrustDomain::ALL {
            let (code, name) = pinned(domain);
            assert_eq!(domain.code(), code, "{domain:?}");
            assert_eq!(domain.name(), name, "{domain:?}");
        }
        let codes: Vec<u8> = TrustDomain::ALL.iter().map(|d| d.code()).collect();
        assert_eq!(codes, vec![1, 2, 3, 4, 5, 6]);
        let p = Identifier::new("x").unwrap();
        let enc = SecurityScope::new(TrustDomain::PersonalSecrets, p).encode();
        assert_eq!(enc, vec![6, 1, b'x']);
    }

    #[test]
    fn scope_encodings_differ_across_products_and_domains() {
        let p = |s: &str| Identifier::new(s).unwrap();
        let a = SecurityScope::new(TrustDomain::Identity, p("example-server")).encode();
        let b = SecurityScope::new(TrustDomain::Communications, p("example-server")).encode();
        let c = SecurityScope::new(TrustDomain::Identity, p("example-serve")).encode();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.first(), Some(&1));
    }
}
