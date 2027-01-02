// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR's C ABI, `include/asr.h`. For products in C, C++ and Go; a
//! product in Rust uses the crates directly, and nothing in the workspace depends on this one.
//!
//! - `abi.rs`: the exported functions and the only unsafe code (`UNSAFE-0002`): reading the
//!   caller's pointers and calling the caller's callbacks, each checked first.
//! - `ops.rs`: what each function does, on plain Rust values. No unsafe code.
//! - `table.rs`: the objects, handles and output buffers handed out, by number. No unsafe code.
//!
//! The contract is `docs/c-abi.md` and the header.

mod abi;
mod ops;
mod table;

#[cfg(test)]
mod testing;

#[cfg(test)]
mod header {
    //! `include/asr.h` is written by hand: these tests hold it to the code. The C test program
    //! (tests/c/run.sh) also compares it with the library's exported symbols.

    use std::collections::BTreeSet;

    use asr_core::{ABI_VERSION, ErrorKind, State, TrustDomain};
    use asr_secrets::{OBJECT_ID_LEN, SecretClass};

    const HEADER: &str = include_str!("../include/asr.h");
    const ABI: &str = include_str!("abi.rs");

    /// The value of `#define NAME value` in the header.
    fn define(name: &str) -> Option<i64> {
        HEADER.lines().find_map(|line| {
            let rest = line.strip_prefix("#define ")?.strip_prefix(name)?;
            let value = rest.strip_prefix(' ')?.trim().trim_end_matches('u');
            match value.strip_prefix("0x") {
                Some(hex) => i64::from_str_radix(hex, 16).ok(),
                None => value.parse().ok(),
            }
        })
    }

    /// Every `asr_*` function the text declares or defines, by the word before `(`.
    fn functions(text: &str, marker: &str) -> BTreeSet<String> {
        text.lines()
            .filter_map(|line| line.trim_start().strip_prefix(marker))
            .filter_map(|rest| rest.split('(').next())
            .map(|name| name.trim().to_owned())
            .filter(|name| name.starts_with("asr_"))
            .collect()
    }

    #[test]
    fn the_header_declares_exactly_the_exported_functions() {
        let declared = functions(HEADER, "int32_t ");
        let exported = functions(ABI, "unsafe extern \"C\" fn ");
        assert_eq!(declared, exported);
        assert_eq!(exported.len(), 28);
    }

    #[test]
    fn the_headers_numbers_are_the_codes() {
        assert_eq!(define("ASR_ABI_MAJOR"), Some(i64::from(ABI_VERSION.major)));
        assert_eq!(define("ASR_ABI_MINOR"), Some(i64::from(ABI_VERSION.minor)));
        assert_eq!(
            define("ASR_OBJECT_ID_LEN"),
            i64::try_from(OBJECT_ID_LEN).ok()
        );
        assert_eq!(define("ASR_OK"), Some(0));
        for (code, kind) in (1..).zip(ERRORS) {
            let name = format!("ASR_E_{}", kind.name().to_uppercase().replace(' ', "_"));
            assert_eq!(define(&name), Some(code), "{name}");
            assert_eq!(i64::from(kind.code()), code, "{name}");
        }
        for state in STATES {
            let name = format!("ASR_STATE_{}", state.name().to_uppercase());
            assert_eq!(
                define(&name),
                Some(i64::from(crate::ops::state_code(state))),
                "{name}"
            );
        }
        for domain in TrustDomain::ALL {
            let name = format!(
                "ASR_DOMAIN_{}",
                domain.name().to_uppercase().replace('-', "_")
            );
            assert_eq!(define(&name), Some(i64::from(domain.code())), "{name}");
        }
        for code in 0..=u16::MAX {
            if SecretClass::from_code(code).is_some() {
                let found = HEADER
                    .lines()
                    .filter(|l| l.starts_with("#define ASR_CLASS_"))
                    .any(|l| l.ends_with(&format!(" 0x{code:04X}")));
                assert!(found, "class {code:#06x} is missing from the header");
            }
        }
        let classes = HEADER
            .lines()
            .filter(|l| l.starts_with("#define ASR_CLASS_"))
            .count();
        let known = (0..=u16::MAX)
            .filter(|c| SecretClass::from_code(*c).is_some())
            .count();
        assert_eq!(classes, known);
        assert_eq!(
            define("ASR_HARDEN_SUPPRESS_CORE_DUMPS"),
            Some(i64::from(crate::ops::HARDEN_SUPPRESS_CORE_DUMPS))
        );
        assert_eq!(
            define("ASR_HARDEN_LOCK_ALL_MEMORY"),
            Some(i64::from(crate::ops::HARDEN_LOCK_ALL_MEMORY))
        );
        assert_eq!(
            define("ASR_HARDEN_PROTECT_FROM_DEBUGGERS"),
            Some(i64::from(crate::ops::HARDEN_PROTECT_FROM_DEBUGGERS))
        );
        assert_eq!(
            define("ASR_CAPABILITY_AVAILABLE"),
            Some(i64::from(crate::ops::STATUS_AVAILABLE))
        );
        assert_eq!(
            define("ASR_CAPABILITY_UNAVAILABLE"),
            Some(i64::from(crate::ops::STATUS_UNAVAILABLE))
        );
        assert_eq!(
            define("ASR_CAPABILITY_NOT_IMPLEMENTED"),
            Some(i64::from(crate::ops::STATUS_NOT_IMPLEMENTED))
        );
    }

    const ERRORS: [ErrorKind; 14] = [
        ErrorKind::InvalidArgument,
        ErrorKind::CapabilityUnavailable,
        ErrorKind::PolicyViolation,
        ErrorKind::PolicyInvalid,
        ErrorKind::SignatureInvalid,
        ErrorKind::AuthenticationFailed,
        ErrorKind::IntegrityFailure,
        ErrorKind::InvalidState,
        ErrorKind::HandleInvalid,
        ErrorKind::ResourceLimit,
        ErrorKind::CryptoFailure,
        ErrorKind::Platform,
        ErrorKind::NotImplemented,
        ErrorKind::UnsupportedFormat,
    ];

    const STATES: [State; 7] = [
        State::Uninitialised,
        State::Initialising,
        State::Sealed,
        State::Authenticating,
        State::Operational,
        State::Quarantined,
        State::Shutdown,
    ];
}
