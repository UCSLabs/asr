// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! PE verdicts on synthetic images, on every platform.

use asr_core::ErrorKind;
use asr_inspect::{Arch, Finding, Format, Property, inspect};
use object::pe::{
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
    IMAGE_FILE_LARGE_ADDRESS_AWARE, IMAGE_FILE_RELOCS_STRIPPED,
};

#[path = "support/pe.rs"]
mod support;

use support::{DebugEntry, PeSpec, build, reloc_block};

type TestResult = Result<(), String>;

fn finding(spec: &PeSpec, property: Property) -> Result<Finding, String> {
    let bytes = build(spec)?;
    let report = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(report.format(), Format::Pe);
    Ok(report.finding(property))
}

fn expect(spec: &PeSpec, property: Property, want: Finding) -> TestResult {
    let got = finding(spec, property)?;
    if got == want {
        Ok(())
    } else {
        Err(format!("{property}: got {got}, want {want}"))
    }
}

#[test]
fn hardened_image_has_every_pe_property() -> TestResult {
    let spec = PeSpec::hardened();
    let bytes = build(&spec)?;
    let report = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(report.arch(), Arch::X86_64);
    for property in [
        Property::Pie,
        Property::Nx,
        Property::WxSegmentsAbsent,
        Property::StackProtector,
        Property::HighEntropyAslr,
        Property::ControlFlowGuard,
        Property::CetShadowStack,
        Property::DebugInfoSeparated,
        Property::CodeSignatureBlobPresent,
    ] {
        assert_eq!(report.finding(property), Finding::Present, "{property}");
    }
    for property in [
        Property::FullRelro,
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
fn pie_needs_dynamic_base_relocs_not_stripped_and_a_reloc_directory() -> TestResult {
    expect(&PeSpec::hardened(), Property::Pie, Finding::Present)?;

    let mut spec = PeSpec::hardened();
    spec.dll &= !IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0;
    expect(&spec, Property::Pie, Finding::Absent)?;

    // DYNAMIC_BASE without relocation data cannot be moved.
    let mut spec = PeSpec::hardened();
    spec.relocs = None;
    expect(&spec, Property::Pie, Finding::Absent)?;

    let mut spec = PeSpec::hardened();
    spec.file_flags |= IMAGE_FILE_RELOCS_STRIPPED.0;
    expect(&spec, Property::Pie, Finding::Absent)
}

#[test]
fn nx_follows_nx_compat() -> TestResult {
    expect(&PeSpec::hardened(), Property::Nx, Finding::Present)?;
    let mut spec = PeSpec::hardened();
    spec.dll &= !IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0;
    expect(&spec, Property::Nx, Finding::Absent)
}

#[test]
fn high_entropy_aslr_and_cfg_need_dynamic_base() -> TestResult {
    for (property, flag) in [
        (
            Property::HighEntropyAslr,
            IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0,
        ),
        (
            Property::ControlFlowGuard,
            IMAGE_DLLCHARACTERISTICS_GUARD_CF.0,
        ),
    ] {
        expect(&PeSpec::hardened(), property, Finding::Present)?;
        let mut spec = PeSpec::hardened();
        spec.dll &= !flag;
        expect(&spec, property, Finding::Absent)?;
        // The flag alone is ignored by the loader.
        let mut spec = PeSpec::hardened();
        spec.dll &= !IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0;
        expect(&spec, property, Finding::Absent)?;
    }
    Ok(())
}

#[test]
fn high_entropy_aslr_is_not_applicable_to_pe32() -> TestResult {
    let mut spec = PeSpec::hardened();
    spec.pe64 = false;
    spec.machine = 0x14c;
    spec.cookie = Some(0x1234_5678);
    let bytes = build(&spec)?;
    let report = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(report.arch(), Arch::X86);
    assert_eq!(
        report.finding(Property::HighEntropyAslr),
        Finding::NotApplicable
    );
    assert_eq!(
        report.finding(Property::CetShadowStack),
        Finding::NotApplicable
    );
    assert_eq!(report.finding(Property::ControlFlowGuard), Finding::Present);
    assert_eq!(report.finding(Property::Pie), Finding::Present);
    Ok(())
}

#[test]
fn writable_executable_section_breaks_wx() -> TestResult {
    expect(
        &PeSpec::hardened(),
        Property::WxSegmentsAbsent,
        Finding::Present,
    )?;
    let mut spec = PeSpec::hardened();
    spec.sections.push((*b".rwx\0\0\0\0", 0xE000_0020));
    expect(&spec, Property::WxSegmentsAbsent, Finding::Absent)?;
    // Writable alone is fine.
    let mut spec = PeSpec::hardened();
    spec.sections.push((*b".data\0\0\0", 0xC000_0040));
    expect(&spec, Property::WxSegmentsAbsent, Finding::Present)
}

#[test]
fn code_signature_blob_is_presence_only() -> TestResult {
    expect(
        &PeSpec::hardened(),
        Property::CodeSignatureBlobPresent,
        Finding::Present,
    )?;
    let mut spec = PeSpec::hardened();
    spec.signature = false;
    expect(&spec, Property::CodeSignatureBlobPresent, Finding::Absent)
}

#[test]
fn debug_info_states() -> TestResult {
    let embedded = |kind| {
        let mut spec = PeSpec::hardened();
        spec.debug = Some(vec![DebugEntry {
            kind,
            payload: None,
        }]);
        spec
    };
    // CodeView (a PDB reference) is separate; COFF and embedded portable PDB are embedded.
    expect(&embedded(2), Property::DebugInfoSeparated, Finding::Present)?;
    expect(&embedded(1), Property::DebugInfoSeparated, Finding::Absent)?;
    expect(&embedded(17), Property::DebugInfoSeparated, Finding::Absent)?;

    let mut spec = PeSpec::hardened();
    spec.debug = None;
    expect(&spec, Property::DebugInfoSeparated, Finding::Present)?;

    let mut spec = PeSpec::hardened();
    spec.sections.push((*b".debug_i", 0x4200_0040));
    expect(&spec, Property::DebugInfoSeparated, Finding::Absent)?;

    // An unreadable debug directory is not a clean bill.
    let mut spec = PeSpec::hardened();
    spec.debug_bad = true;
    expect(&spec, Property::DebugInfoSeparated, Finding::NotInspectable)?;
    expect(&spec, Property::CetShadowStack, Finding::NotInspectable)
}

#[test]
fn unreadable_section_name_is_not_inspectable() -> TestResult {
    // "/99999": a long name through a string table the image does not have.
    let mut spec = PeSpec::hardened();
    spec.sections.push((*b"/99999\0\0", 0x4200_0040));
    expect(&spec, Property::DebugInfoSeparated, Finding::NotInspectable)?;
    // A debug section that can be read still wins over an unreadable neighbour.
    spec.sections.push((*b".debug_i", 0x4200_0040));
    expect(&spec, Property::DebugInfoSeparated, Finding::Absent)
}

#[test]
fn cet_shadow_stack_states() -> TestResult {
    let with = |payload: Option<u32>| {
        let mut spec = PeSpec::hardened();
        spec.debug = Some(vec![DebugEntry { kind: 20, payload }]);
        spec
    };
    expect(&with(Some(1)), Property::CetShadowStack, Finding::Present)?;
    expect(&with(Some(0)), Property::CetShadowStack, Finding::Absent)?;
    // An extended characteristics entry whose data is missing cannot be read.
    expect(
        &with(None),
        Property::CetShadowStack,
        Finding::NotInspectable,
    )?;
    let mut spec = PeSpec::hardened();
    spec.debug = None;
    expect(&spec, Property::CetShadowStack, Finding::Absent)?;
    // Other architectures have no CET.
    let mut spec = PeSpec::hardened();
    spec.machine = 0xAA64;
    expect(&spec, Property::CetShadowStack, Finding::NotApplicable)
}

#[test]
fn stack_protector_states() -> TestResult {
    // An import of the check function: code calls it.
    expect(
        &PeSpec::hardened(),
        Property::StackProtector,
        Finding::Present,
    )?;

    // A cookie alone proves a cookie was set up, not that any function checks it.
    let mut spec = PeSpec::hardened();
    spec.import_check = false;
    expect(&spec, Property::StackProtector, Finding::NotInspectable)?;

    // A zero cookie and no import: nothing uses the guard.
    spec.cookie = Some(0);
    expect(&spec, Property::StackProtector, Finding::Absent)?;
    spec.cookie = None;
    expect(&spec, Property::StackProtector, Finding::Absent)?;

    // An unreadable load configuration cannot be judged.
    let mut spec = PeSpec::hardened();
    spec.import_check = false;
    spec.loadcfg_bad = true;
    expect(&spec, Property::StackProtector, Finding::NotInspectable)
}

#[test]
fn truncated_and_damaged_images_are_errors_or_findings_never_panics() -> TestResult {
    let bytes = build(&PeSpec::hardened())?;
    for len in 0..bytes.len() {
        let _ = inspect(bytes.get(..len).ok_or("slice")?);
    }
    let cut = bytes.get(..0x80).ok_or("slice")?;
    let err = inspect(cut)
        .err()
        .ok_or("truncated headers were accepted")?;
    assert!(
        matches!(
            err.kind(),
            ErrorKind::InvalidArgument | ErrorKind::UnsupportedFormat
        ),
        "{err}"
    );
    // Every single-byte corruption of the headers is handled.
    for index in 0..0x200 {
        let mut copy = bytes.clone();
        if let Some(b) = copy.get_mut(index) {
            *b ^= 0xff;
        }
        let _ = inspect(&copy);
    }
    Ok(())
}

#[test]
fn mingw_stack_chk_fail_import_counts_but_a_cookie_alone_does_not() -> TestResult {
    let mut spec = PeSpec::hardened();
    spec.mingw_import = true;
    // The image imports `__stack_chk_fail` and nothing else.
    let bytes = build(&spec)?;
    assert!(bytes.windows(17).any(|w| w == b"__stack_chk_fail\0"));
    assert!(!bytes.windows(23).any(|w| w == b"__security_check_cookie"));
    expect(&spec, Property::StackProtector, Finding::Present)?;
    // With no cookie, the import alone decides.
    spec.cookie = None;
    expect(&spec, Property::StackProtector, Finding::Present)?;
    spec.cookie = Some(0x0000_2b99_2ddf_a232);
    // The same cookie with no import, as in every MSVC-linked image: not proof.
    spec.import_check = false;
    expect(&spec, Property::StackProtector, Finding::NotInspectable)
}

#[test]
fn descriptors_sharing_one_thunk_list_cannot_multiply_the_work() -> TestResult {
    // 4,000 descriptors share one list of 4,000 ordinal thunks before the guard import: 16
    // million thunk reads without a budget. With it, the walk stops and proves nothing. No
    // cookie, so a walk that finished and found nothing would say absent.
    let mut spec = PeSpec::hardened();
    spec.cookie = None;
    spec.shared_imports = Some((4000, 4000));
    expect(&spec, Property::StackProtector, Finding::NotInspectable)?;
    // A few descriptors sharing a short list stay within the budget, and the guard is found.
    spec.shared_imports = Some((4, 4));
    expect(&spec, Property::StackProtector, Finding::Present)?;
    spec.import_check = false;
    expect(&spec, Property::StackProtector, Finding::Absent)
}

#[test]
fn section_alignment_below_a_page_is_not_wx_evidence() -> TestResult {
    // An executable and a writable section, neither both. With page-aligned sections the loader
    // keeps them apart; with `SectionAlignment` 0x200 they share pages, and the section flags no
    // longer say what protection the loader applies.
    let mut spec = PeSpec::hardened();
    spec.sections = vec![
        (*b".text\0\0\0", 0x6000_0020),
        (*b".data\0\0\0", 0xC000_0040),
    ];
    expect(&spec, Property::WxSegmentsAbsent, Finding::Present)?;
    spec.section_alignment = 0x200;
    expect(&spec, Property::WxSegmentsAbsent, Finding::NotInspectable)?;
    // Not even with no writable section.
    let mut spec = PeSpec::hardened();
    spec.section_alignment = 0x200;
    expect(&spec, Property::WxSegmentsAbsent, Finding::NotInspectable)?;
    // A section that is both stays absent, whatever the alignment.
    spec.sections = vec![(*b".rwx\0\0\0\0", 0xE000_0020)];
    expect(&spec, Property::WxSegmentsAbsent, Finding::Absent)?;
    // The rest of the report still stands.
    expect(&spec, Property::Nx, Finding::Present)?;
    expect(&spec, Property::CetShadowStack, Finding::Present)
}

#[test]
fn high_entropy_aslr_needs_large_address_aware() -> TestResult {
    // Without the flag Windows keeps the whole process below 2 GB (run on Windows 11, 2026-12-29).
    let mut spec = PeSpec::hardened();
    spec.file_flags &= !IMAGE_FILE_LARGE_ADDRESS_AWARE.0;
    expect(&spec, Property::HighEntropyAslr, Finding::Absent)?;
    // The image still moves.
    expect(&spec, Property::Pie, Finding::Present)?;
    expect(&spec, Property::ControlFlowGuard, Finding::Present)
}

#[test]
fn relocations_the_loader_cannot_use_are_not_evidence_of_aslr() -> TestResult {
    const ASLR: [Property; 3] = [
        Property::Pie,
        Property::HighEntropyAslr,
        Property::ControlFlowGuard,
    ];
    let all = |edit: &dyn Fn(&mut PeSpec), want: Finding| -> TestResult {
        let mut spec = PeSpec::hardened();
        edit(&mut spec);
        for property in ASLR {
            expect(&spec, property, want)?;
        }
        Ok(())
    };
    let table = |bytes: Vec<u8>, want: Finding| -> TestResult {
        all(&|spec| spec.relocs = Some(bytes.clone()), want)
    };
    let dir64 = 10 << 12 | 0x18;
    let good = reloc_block(0x1000, 12, &[dir64, 0]);
    table(good.clone(), Finding::Present)?;
    table(
        [good.clone(), reloc_block(0x2000, 12, &[3 << 12, 0])].concat(),
        Finding::Present,
    )?;

    // The directory's own address and size. Windows ran images with the first three, and with a first
    // block of size 0, at their preferred address on every start (Windows 11, 2026-12-29).
    all(&|spec| spec.reloc_bad = true, Finding::NotInspectable)?;
    for size in [1, 7, 4, u32::MAX, 0x7fff_ffff] {
        all(
            &|spec| spec.reloc_size = Some(size),
            Finding::NotInspectable,
        )?;
    }
    all(&|spec| spec.reloc_size = Some(0), Finding::Absent)?;

    // Blocks that do not fill the table: of size 0, too small, odd, past its end, and a second one.
    for size in [0, 4, 7, 10, 16, u32::MAX] {
        table(
            reloc_block(0x1000, size, &[dir64, 0]),
            Finding::NotInspectable,
        )?;
    }
    // It fills the table, but the next block could not start on a 32-bit boundary.
    table(reloc_block(0x1000, 10, &[dir64]), Finding::NotInspectable)?;
    table(
        [good.clone(), reloc_block(0x2000, 0, &[])].concat(),
        Finding::NotInspectable,
    )?;
    table([good, vec![0; 4]].concat(), Finding::NotInspectable)?;

    // A page inside a page, one past the image, and an entry type x64 does not have.
    table(reloc_block(0x1004, 8, &[]), Finding::NotInspectable)?;
    table(reloc_block(0x7000_0000, 8, &[]), Finding::NotInspectable)?;
    table(
        reloc_block(0x1000, 12, &[5 << 12, 0]),
        Finding::NotInspectable,
    )?;

    // Section data that does not start on a 512-byte boundary.
    all(
        &|spec| {
            spec.raw_shift = 8;
            // The same table 8 bytes further on, where the shifted section now starts.
            spec.relocs = Some([reloc_block(0x1000, 8, &[]), reloc_block(0x1000, 8, &[])].concat());
            spec.reloc_size = Some(8);
        },
        Finding::NotInspectable,
    )?;

    // Stripped relocations stay absent, whatever the table says.
    all(
        &|spec| {
            spec.file_flags |= IMAGE_FILE_RELOCS_STRIPPED.0;
            spec.reloc_bad = true;
        },
        Finding::Absent,
    )
}

/// GHSA-9v8h-94c8-9whm.
/// musl's loader takes a file for an ELF library by the two bytes at offset 16 alone. An image that is judged as
/// PE must not be one that it maps.
#[test]
fn an_image_that_reads_as_elf_too_is_refused() -> TestResult {
    for pe64 in [true, false] {
        let mut spec = PeSpec::hardened();
        if !pe64 {
            spec.pe64 = false;
            spec.machine = 0x14c; // i386
            spec.cookie = Some(0x10_2030);
        }
        let mut bytes = build(&spec)?;
        // `ET_EXEC` and `ET_DYN` in either byte order, and what linkers write there.
        for (etype, good) in [
            ([2, 0], false),
            ([3, 0], false),
            ([0, 2], false),
            ([0, 3], false),
            ([0xb8, 0], true),
        ] {
            bytes
                .get_mut(16..18)
                .ok_or("short")?
                .copy_from_slice(&etype);
            match inspect(&bytes) {
                Ok(_) => assert!(good, "{pe64} {etype:?}"),
                Err(e) => {
                    assert!(!good, "{pe64} {etype:?} {e}");
                    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
                    assert!(e.to_string().contains("as an ELF image"), "{e}");
                }
            }
        }
    }
    Ok(())
}
