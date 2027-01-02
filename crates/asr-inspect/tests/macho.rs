// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Mach-O verdicts on synthetic images, on every platform.

use asr_core::ErrorKind;
use asr_inspect::{Arch, Finding, Format, Property, inspect};

#[path = "support/macho.rs"]
mod support;

use support::{MH_PIE, MachoSpec, Seg, build};

const MH_OBJECT: u32 = 1;
const MH_DYLIB: u32 = 6;
const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;

type TestResult = Result<(), String>;

fn expect(spec: &MachoSpec, property: Property, want: Finding) -> TestResult {
    let bytes = build(spec)?;
    let report = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(report.format(), Format::MachO);
    let got = report.finding(property);
    if got == want {
        Ok(())
    } else {
        Err(format!("{property}: got {got}, want {want}"))
    }
}

#[test]
fn hardened_image_has_every_macho_property() -> TestResult {
    let bytes = build(&MachoSpec::hardened())?;
    let report = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(report.arch(), Arch::X86_64);
    for property in [
        Property::Pie,
        Property::Nx,
        Property::WxSegmentsAbsent,
        Property::StackProtector,
        Property::DebugInfoSeparated,
        Property::CodeSignatureBlobPresent,
    ] {
        assert_eq!(report.finding(property), Finding::Present, "{property}");
    }
    for property in [
        Property::FullRelro,
        Property::HighEntropyAslr,
        Property::ControlFlowGuard,
        Property::CetShadowStack,
        Property::IndirectBranchTracking,
        Property::NoRpath,
    ] {
        assert_eq!(
            report.finding(property),
            Finding::NotApplicable,
            "{property}"
        );
    }
    Ok(())
}

#[test]
fn pie_follows_mh_pie_for_executables_only() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.flags &= !MH_PIE;
    expect(&spec, Property::Pie, Finding::Absent)?;
    let mut spec = MachoSpec::hardened();
    spec.filetype = MH_DYLIB;
    expect(&spec, Property::Pie, Finding::NotApplicable)?;
    spec.flags &= !MH_PIE;
    expect(&spec, Property::Pie, Finding::NotApplicable)
}

#[test]
fn nx_fails_when_stack_execution_is_allowed() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.flags |= MH_ALLOW_STACK_EXECUTION;
    expect(&spec, Property::Nx, Finding::Absent)
}

#[test]
fn writable_executable_segment_breaks_wx() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.segments.push(Seg {
        name: "__RWX",
        initprot: 7,
        sections: Vec::new(),
    });
    expect(&spec, Property::WxSegmentsAbsent, Finding::Absent)?;
    // Execute-only or writable-only are fine.
    let mut spec = MachoSpec::hardened();
    spec.segments.push(Seg {
        name: "__X",
        initprot: 5,
        sections: Vec::new(),
    });
    expect(&spec, Property::WxSegmentsAbsent, Finding::Present)
}

#[test]
fn code_signature_blob_is_presence_only() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.code_signature = false;
    expect(&spec, Property::CodeSignatureBlobPresent, Finding::Absent)
}

#[test]
fn dwarf_segment_or_debug_section_is_embedded_debug_info() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.segments.push(Seg {
        name: "__DWARF",
        initprot: 1,
        sections: Vec::new(),
    });
    expect(&spec, Property::DebugInfoSeparated, Finding::Absent)?;
    let mut spec = MachoSpec::hardened();
    spec.segments.push(Seg {
        name: "__EXTRA",
        initprot: 1,
        sections: vec!["__debug_info"],
    });
    expect(&spec, Property::DebugInfoSeparated, Finding::Absent)
}

#[test]
fn stack_protector_states() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.symbols = Some(vec!["_printf"]);
    expect(&spec, Property::StackProtector, Finding::Absent)?;
    spec.symbols = Some(vec!["___stack_chk_guard"]);
    expect(&spec, Property::StackProtector, Finding::Present)?;
    spec.symbols = Some(Vec::new());
    expect(&spec, Property::StackProtector, Finding::Absent)?;
    // No symbol table at all: cannot tell.
    spec.symbols = None;
    expect(&spec, Property::StackProtector, Finding::NotInspectable)
}

#[test]
fn symbols_sharing_one_long_name_cannot_multiply_the_work() -> TestResult {
    // 3,000 undefined symbols name one 64 KiB string. Without a budget the scan finds no guard
    // and says absent; with it, the table proves nothing.
    let mut spec = MachoSpec::hardened();
    // A static, not a leaked String: LeakSanitizer reports a leak nobody points to at exit.
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let name: &'static str = NAME.get_or_init(|| "x".repeat(64 * 1024));
    let symbols: Vec<&'static str> = std::iter::once(name)
        .chain(std::iter::repeat_n("_s", 2999))
        .collect();
    spec.symbols = Some(symbols.clone());
    spec.shared_names = true;
    expect(&spec, Property::StackProtector, Finding::NotInspectable)?;
    spec.symbols = Some(symbols.into_iter().take(3).collect());
    expect(&spec, Property::StackProtector, Finding::Absent)
}

#[test]
fn relocatable_and_foreign_files_are_unsupported() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.filetype = MH_OBJECT;
    let bytes = build(&spec)?;
    let err = inspect(&bytes).err().ok_or("object file accepted")?;
    assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
    Ok(())
}

#[test]
fn truncated_images_are_errors_or_findings_never_panics() -> TestResult {
    let bytes = build(&MachoSpec::hardened())?;
    // Cut in the header and in the load commands: an error, not a verdict.
    for len in [4, 16, 31, 40, 100, 200] {
        let cut = bytes.get(..len).ok_or("slice")?;
        let err = inspect(cut)
            .err()
            .ok_or(format!("{len}-byte prefix accepted"))?;
        assert!(
            matches!(
                err.kind(),
                ErrorKind::InvalidArgument | ErrorKind::UnsupportedFormat
            ),
            "{len}: {err}"
        );
    }
    for len in 0..bytes.len() {
        let _ = inspect(bytes.get(..len).ok_or("slice")?);
    }
    for index in 0..bytes.len() {
        let mut copy = bytes.clone();
        if let Some(b) = copy.get_mut(index) {
            *b ^= 0xff;
        }
        let _ = inspect(&copy);
    }
    Ok(())
}

/// `spec` with the 32-bit magic and the 28-byte header that goes with it, and the same commands.
fn with_32_bit_header(spec: &MachoSpec) -> Result<Vec<u8>, String> {
    let mut bytes = build(spec)?;
    bytes
        .get_mut(..4)
        .ok_or("short")?
        .copy_from_slice(&0xfeed_face_u32.to_le_bytes());
    bytes.drain(28..32); // the 64-bit header's last field, `reserved`
    Ok(bytes)
}

/// The kernel goes by the CPU type, as Linux goes by an ELF's machine.
#[test]
fn header_that_does_not_fit_the_cpu_type_is_refused() -> TestResult {
    const CPU_X86: u32 = 7;
    const CPU_ARM64_32: u32 = 0x0200_000c;
    let mut spec = MachoSpec::hardened();
    spec.symbols = None;
    spec.code_signature = false;
    spec.segments.push(Seg {
        name: "__RWX",
        initprot: 7,
        sections: Vec::new(),
    });
    let refused = |bytes: &[u8]| -> TestResult {
        let err = inspect(bytes).err().ok_or("accepted")?;
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat, "{err}");
        assert!(err.to_string().contains("CPU type"), "{err}");
        Ok(())
    };
    refused(&with_32_bit_header(&spec)?)?;
    let mut other = spec.clone();
    other.cputype = CPU_X86;
    refused(&build(&other)?)?;

    // The 32-bit header is right for these two. The 64-bit segment commands are not, so no segment is
    // seen, and nothing is said of them.
    for cputype in [CPU_X86, CPU_ARM64_32] {
        spec.cputype = cputype;
        let r = inspect(&with_32_bit_header(&spec)?).map_err(|e| e.to_string())?;
        assert_eq!(
            r.finding(Property::WxSegmentsAbsent),
            Finding::NotInspectable
        );
    }
    Ok(())
}

/// With no segment to judge, there is no evidence.
#[test]
fn image_without_segments_is_no_evidence_of_wx() -> TestResult {
    let mut spec = MachoSpec::hardened();
    spec.segments.clear();
    expect(&spec, Property::WxSegmentsAbsent, Finding::NotInspectable)
}

/// GHSA-9v8h-94c8-9whm.
/// As in `pe.rs`: musl's loader looks at the two bytes at offset 16 alone. Here they are the number of load
/// commands, and two or three of them are an ELF's type.
#[test]
fn an_image_that_reads_as_elf_too_is_refused() -> TestResult {
    let hardened = MachoSpec::hardened();
    let mut x86 = hardened.clone();
    x86.cputype = 7;
    for base in [build(&hardened)?, with_32_bit_header(&x86)?] {
        assert!(inspect(&base).is_ok());
        for commands in [2_u32, 3] {
            let mut bytes = base.clone();
            bytes
                .get_mut(16..20)
                .ok_or("short")?
                .copy_from_slice(&commands.to_le_bytes());
            let err = inspect(&bytes).err().ok_or("accepted")?;
            assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{err}");
            assert!(err.to_string().contains("as an ELF image"), "{err}");
        }
    }
    Ok(())
}
