// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The test binary itself as a real artefact, and `check`.

use asr_core::ErrorKind;
use asr_inspect::{
    Arch, Failure, FailureReason, Finding, Format, MAX_INPUT_BYTES, Property, Report, check,
    inspect,
};
use std::collections::BTreeMap;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn own_report() -> Result<Report, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(std::env::current_exe()?)?;
    Ok(inspect(&bytes)?)
}

#[test]
fn current_exe_is_detected_and_hardened() -> TestResult {
    let report = own_report()?;
    let expected = if cfg!(windows) {
        Format::Pe
    } else if cfg!(target_vendor = "apple") {
        Format::MachO
    } else {
        Format::Elf
    };
    assert_eq!(report.format(), expected);
    if cfg!(target_arch = "x86_64") {
        assert_eq!(report.arch(), Arch::X86_64);
    }
    if cfg!(target_arch = "aarch64") {
        assert_eq!(report.arch(), Arch::Aarch64);
    }
    assert_eq!(report.finding(Property::Pie), Finding::Present);
    assert_eq!(report.finding(Property::Nx), Finding::Present);
    // Every property has a finding, none of them a panic.
    assert_eq!(report.findings().len(), Property::ALL.len());
    for property in Property::ALL {
        let _ = report.finding(property);
    }
    Ok(())
}

#[test]
fn format_specific_properties_are_not_applicable_elsewhere() -> TestResult {
    let report = own_report()?;
    if report.format() == Format::Pe {
        for p in [
            Property::FullRelro,
            Property::NoRpath,
            Property::IndirectBranchTracking,
        ] {
            assert_eq!(report.finding(p), Finding::NotApplicable, "{p}");
        }
        assert_ne!(
            report.finding(Property::HighEntropyAslr),
            Finding::NotApplicable
        );
        assert_ne!(
            report.finding(Property::ControlFlowGuard),
            Finding::NotApplicable
        );
    } else {
        assert_eq!(
            report.finding(Property::HighEntropyAslr),
            Finding::NotApplicable
        );
        assert_eq!(
            report.finding(Property::ControlFlowGuard),
            Finding::NotApplicable
        );
    }
    Ok(())
}

#[test]
fn property_names_round_trip_and_are_kebab_case() {
    for property in Property::ALL {
        assert_eq!(Property::from_name(property.name()), Some(property));
        assert!(
            property
                .name()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'-')
        );
    }
    assert_eq!(Property::from_name("Pie"), None);
    assert_eq!(Property::from_name("no-such-thing"), None);
    assert_eq!(Property::from_name(""), None);
}

fn synthetic(entries: &[(Property, Finding)]) -> Report {
    let map: BTreeMap<Property, Finding> = entries.iter().copied().collect();
    Report::new(Format::Elf, Arch::Other, map)
}

#[test]
fn check_passes_only_present() {
    let report = synthetic(&[
        (Property::Pie, Finding::Present),
        (Property::Nx, Finding::Absent),
        (Property::FullRelro, Finding::NotApplicable),
        (Property::StackProtector, Finding::NotInspectable),
    ]);
    assert!(check(&report, &[Property::Pie]).is_empty());
    assert!(check(&report, &[]).is_empty());
    let failures = check(
        &report,
        &[
            Property::Pie,
            Property::Nx,
            Property::FullRelro,
            Property::StackProtector,
            Property::NoRpath,
        ],
    );
    assert_eq!(
        failures,
        vec![
            Failure {
                property: Property::Nx,
                reason: FailureReason::Absent
            },
            Failure {
                property: Property::FullRelro,
                reason: FailureReason::NotApplicable
            },
            Failure {
                property: Property::StackProtector,
                reason: FailureReason::NotInspectable
            },
            // A property the report has no entry for is an unknown, not a pass.
            Failure {
                property: Property::NoRpath,
                reason: FailureReason::NotInspectable
            },
        ]
    );
}

#[test]
fn check_reports_a_repeated_requirement_once() {
    let report = synthetic(&[(Property::Nx, Finding::Absent)]);
    assert_eq!(check(&report, &[Property::Nx, Property::Nx]).len(), 1);
}

#[test]
fn failure_reasons_have_distinct_text() {
    let a = FailureReason::Absent.describe();
    let b = FailureReason::NotApplicable.describe();
    let c = FailureReason::NotInspectable.describe();
    assert!(a != b && b != c && a != c);
}

#[test]
fn size_limit_constant_is_one_gibibyte() {
    assert_eq!(MAX_INPUT_BYTES, 1 << 30);
}

#[test]
fn unknown_formats_are_unsupported() {
    for bytes in [
        &b"MZ"[..],
        b"#!/bin/sh\necho hi\n",
        b"!<arch>\n",
        &[0u8; 4096],
    ] {
        let kind = inspect(bytes).err().map(|e| e.kind());
        assert!(
            matches!(
                kind,
                Some(ErrorKind::UnsupportedFormat | ErrorKind::InvalidArgument)
            ),
            "{kind:?}"
        );
    }
}

#[test]
fn truncated_real_binary_never_panics() -> TestResult {
    let bytes = std::fs::read(std::env::current_exe()?)?;
    for len in (0..4096).chain([8192, 65_536, bytes.len() / 2, bytes.len() - 1]) {
        let _ = inspect(bytes.get(..len).unwrap_or(&bytes));
    }
    Ok(())
}
