// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Mach-O inspection. Header flags, load commands, segments and the symbol table.

use std::collections::BTreeMap;

use asr_core::Result;
use object::read::macho::{MachHeader, MachOFile};
use object::{Endianness, Object, ObjectSection, ObjectSegment, macho};

use crate::{Arch, Budget, Finding, Property, Walk, imported, malformed, unsupported};

const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

pub(crate) fn inspect<Mach>(data: &[u8], out: &mut BTreeMap<Property, Finding>) -> Result<Arch>
where
    Mach: MachHeader<Endian = Endianness>,
{
    let file =
        MachOFile::<Mach, &[u8]>::parse(data).map_err(|_| malformed("malformed Mach-O image"))?;
    let endian = file.endian();
    let header = file.macho_header();
    let filetype = header.filetype(endian);
    let flags = header.flags(endian);
    let arch = Arch::from_object(file.architecture());
    // By its published source, XNU takes only the header's size from the magic, and everything else,
    // the kind of segment command included, from the CPU type. arm64_32 has another bit and the 32-bit
    // header.
    if (header.cputype(endian).0 & macho::CPU_ARCH_ABI64 != 0) != header.is_type_64() {
        return Err(unsupported("Mach-O header does not fit the CPU type"));
    }
    let executable = filetype == macho::MH_EXECUTE;
    if !executable && filetype != macho::MH_DYLIB && filetype != macho::MH_BUNDLE {
        return Err(unsupported("Mach-O is not an executable or shared library"));
    }

    out.insert(
        Property::Pie,
        if executable {
            Finding::from_bool(flags.0 & macho::MH_PIE.0 != 0)
        } else {
            Finding::NotApplicable
        },
    );
    out.insert(
        Property::Nx,
        Finding::from_bool(flags.0 & macho::MH_ALLOW_STACK_EXECUTION.0 == 0),
    );

    let mut signed = false;
    let mut has_symtab = false;
    let mut commands = file
        .macho_load_commands()
        .map_err(|_| malformed("malformed Mach-O load commands"))?;
    loop {
        match commands.next() {
            Ok(Some(command)) => {
                signed |= command.cmd() == macho::LC_CODE_SIGNATURE;
                has_symtab |= command.cmd() == macho::LC_SYMTAB;
            }
            Ok(None) => break,
            Err(_) => return Err(malformed("malformed Mach-O load command")),
        }
    }
    out.insert(
        Property::CodeSignatureBlobPresent,
        Finding::from_bool(signed),
    );

    let mut wx = false;
    let mut segments = false;
    let mut debug_info = false;
    for segment in file.segments() {
        segments = true;
        if let object::SegmentFlags::MachO {
            initprot: object::macho::VmProt(initprot),
            ..
        } = segment.flags()
        {
            wx |= initprot & VM_PROT_WRITE != 0 && initprot & VM_PROT_EXECUTE != 0;
        }
        debug_info |= segment
            .name_bytes()
            .is_ok_and(|n| n == Some(b"__DWARF".as_slice()));
    }
    for section in file.sections() {
        debug_info |= section
            .name_bytes()
            .is_ok_and(|n| n.starts_with(b"__debug_"));
    }
    out.insert(
        Property::WxSegmentsAbsent,
        if segments {
            Finding::from_bool(!wx)
        } else {
            // Nothing was judged, so nothing is shown.
            Finding::NotInspectable
        },
    );
    out.insert(
        Property::DebugInfoSeparated,
        Finding::from_bool(!debug_info),
    );

    // The undefined `___stack_chk_fail` stays in the symbol table of a stripped image (dyld
    // needs it), so a symbol table without it means the guard is not used. An image with no
    // `LC_SYMTAB` command (its imports may then live only in the fixups) cannot be judged, nor can
    // a table with an unreadable name or names that do not fit the work budget.
    const NAMES: [&[u8]; 2] = [b"___stack_chk_fail", b"___stack_chk_guard"];
    let stack = if has_symtab {
        match imported(file.symbols(), &NAMES, &mut Budget::new(data)) {
            Walk::Found => Finding::Present,
            Walk::NotFound => Finding::Absent,
            Walk::Unreadable => Finding::NotInspectable,
        }
    } else {
        Finding::NotInspectable
    };
    out.insert(Property::StackProtector, stack);

    out.insert(Property::FullRelro, Finding::NotApplicable);
    out.insert(Property::HighEntropyAslr, Finding::NotApplicable);
    out.insert(Property::ControlFlowGuard, Finding::NotApplicable);
    out.insert(Property::CetShadowStack, Finding::NotApplicable);
    out.insert(Property::IndirectBranchTracking, Finding::NotApplicable);
    out.insert(Property::NoRpath, Finding::NotApplicable);
    Ok(arch)
}
