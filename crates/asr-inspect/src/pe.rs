// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! PE inspection. Optional-header DLL characteristics, data directories and sections.

use std::collections::BTreeMap;

use asr_core::Result;
use object::read::pe::{
    DelayLoadImportTable, ImageNtHeaders, ImageOptionalHeader, Import, ImportTable,
    ImportThunkList, PeFile, SectionTable,
};
use object::{LittleEndian as LE, Object, ObjectSection, pe};

use crate::{Arch, Budget, Finding, Property, Walk, le_u32, le_u64, malformed};

const DEBUG_ENTRY_SIZE: usize = 28;
const DEBUG_TYPE_COFF: u32 = 1;
const DEBUG_TYPE_EMBEDDED_PORTABLE_PDB: u32 = 17;
const DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
const EX_DLLCHARACTERISTICS_CET_COMPAT: u32 = 1;
/// The smallest page of any Windows architecture (x86, x64, ARM64).
const MIN_PAGE: u32 = 0x1000;
/// Imports that show code calls a stack-protector check: MSVC's and mingw's (GCC and Clang).
const GUARD_IMPORTS: [&[u8]; 2] = [b"__security_check_cookie", b"__stack_chk_fail"];

pub(crate) fn inspect<Pe: ImageNtHeaders>(
    data: &[u8],
    out: &mut BTreeMap<Property, Finding>,
) -> Result<Arch> {
    let file = PeFile::<Pe, &[u8]>::parse(data).map_err(|_| malformed("malformed PE image"))?;
    let arch = Arch::from_object(file.architecture());
    let nt = file.nt_headers();
    let dll = nt.optional_header().dll_characteristics().0;
    let file_flags = nt.file_header().characteristics.get(LE).0;
    let has = |flag: u16| dll & flag != 0;
    // ASLR needs relocation data to move the image: relocations not stripped, and a base-relocation
    // table the loader can use. With a table it cannot use, Windows runs the image at its preferred
    // address, whatever the flags say.
    let relocations = file
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
        .filter(|d| d.virtual_address.get(LE) != 0 && d.size.get(LE) != 0);
    let movable = match relocations {
        Some(directory)
            if has(pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0)
                && file_flags & pe::IMAGE_FILE_RELOCS_STRIPPED.0 == 0 =>
        {
            let image_size = nt.optional_header().size_of_image();
            if relocation_table(data, &file.section_table(), directory)
                .is_some_and(|table| usable_relocations(table, arch, image_size))
            {
                Finding::Present
            } else {
                Finding::NotInspectable
            }
        }
        _ => Finding::Absent,
    };
    // The loader ignores HIGH_ENTROPY_VA and GUARD_CF on an image that it cannot move, so both count
    // only together with that.
    let with_aslr = |flags: bool| if flags { movable } else { Finding::Absent };

    out.insert(Property::Pie, movable);
    out.insert(
        Property::Nx,
        Finding::from_bool(has(pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0)),
    );
    out.insert(
        Property::HighEntropyAslr,
        if file.is_64() {
            // Without LARGE_ADDRESS_AWARE the whole process stays below 2 GB, so there is little
            // room for high-entropy addresses.
            with_aslr(
                has(pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0)
                    && file_flags & pe::IMAGE_FILE_LARGE_ADDRESS_AWARE.0 != 0,
            )
        } else {
            Finding::NotApplicable
        },
    );
    out.insert(
        Property::ControlFlowGuard,
        with_aslr(has(pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF.0)),
    );

    let wx = file.section_table().iter().any(|s| {
        let c = s.characteristics.get(LE).0;
        c & pe::IMAGE_SCN_MEM_WRITE.0 != 0 && c & pe::IMAGE_SCN_MEM_EXECUTE.0 != 0
    });
    // Section flags say what the loader applies only when it maps each section on its own pages.
    // Below a page of `SectionAlignment` it does not: sections share pages, and what protection
    // the loader then gives the image is not shown by anything in the file.
    let own_pages = nt.optional_header().section_alignment() >= MIN_PAGE;
    out.insert(
        Property::WxSegmentsAbsent,
        if wx {
            Finding::Absent
        } else if own_pages {
            Finding::Present
        } else {
            Finding::NotInspectable
        },
    );

    let sections = file.section_table();
    let directory = |index: usize| file.data_directory(index);

    // Security directory: its address is a file offset, not an RVA. Presence only.
    let signed = directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .is_some_and(|d| d.virtual_address.get(LE) != 0 && d.size.get(LE) != 0);
    out.insert(
        Property::CodeSignatureBlobPresent,
        Finding::from_bool(signed),
    );

    // Debug directory: embedded debug data, and the extended DLL characteristics (CET).
    let mut debug_embedded = false;
    let mut cet = Finding::Absent;
    let mut debug_readable = true;
    if let Some(dir) = directory(pe::IMAGE_DIRECTORY_ENTRY_DEBUG).filter(|d| d.size.get(LE) != 0) {
        match dir.data(data, &sections) {
            Ok(entries) => {
                let (records, _) = entries.as_chunks::<DEBUG_ENTRY_SIZE>();
                for record in records {
                    let entry = record.as_slice();
                    let kind = le_u32(entry, 12).unwrap_or(0);
                    let size = le_u32(entry, 16).unwrap_or(0);
                    let offset = le_u32(entry, 24).unwrap_or(0);
                    if kind == DEBUG_TYPE_COFF || kind == DEBUG_TYPE_EMBEDDED_PORTABLE_PDB {
                        debug_embedded = true;
                    } else if kind == DEBUG_TYPE_EX_DLLCHARACTERISTICS {
                        let value = usize::try_from(offset)
                            .ok()
                            .filter(|_| size >= 4)
                            .and_then(|o| le_u32(data, o));
                        cet = match value {
                            Some(v) => {
                                Finding::from_bool(v & EX_DLLCHARACTERISTICS_CET_COMPAT != 0)
                            }
                            None => Finding::NotInspectable,
                        };
                    }
                }
            }
            Err(_) => debug_readable = false,
        }
    }
    let mut dwarf_sections = false;
    let mut section_name_error = false;
    // A long section name ("/123") is read from the COFF string table, and every long name may
    // point at one long, unterminated string: long names are charged to a budget, and after the
    // first that cannot be read, or does not fit, no more are read. A short name sits in the
    // section header itself, costs nothing to read and is always read, so a readable debug section
    // still counts next to an unreadable neighbour.
    let mut names = Budget::new(data);
    let mut long_names_stopped = false;
    for (section, header) in file.sections().zip(file.section_table().iter()) {
        let long = header.name.first() == Some(&b'/');
        if long && long_names_stopped {
            continue;
        }
        match section.name_bytes() {
            Ok(name) if !long || names.spend(name.len().saturating_add(1)) => {
                dwarf_sections |= name.starts_with(b".debug_");
            }
            _ => {
                section_name_error = true;
                long_names_stopped |= long;
            }
        }
    }
    out.insert(
        Property::DebugInfoSeparated,
        if debug_embedded || dwarf_sections {
            Finding::Absent
        } else if !debug_readable || section_name_error {
            Finding::NotInspectable
        } else {
            Finding::Present
        },
    );
    out.insert(
        Property::CetShadowStack,
        if arch == Arch::X86_64 {
            if debug_readable {
                cet
            } else {
                Finding::NotInspectable
            }
        } else {
            Finding::NotApplicable
        },
    );

    out.insert(Property::StackProtector, stack_protector(&file, data));
    out.insert(Property::FullRelro, Finding::NotApplicable);
    out.insert(Property::IndirectBranchTracking, Finding::NotApplicable);
    out.insert(Property::NoRpath, Finding::NotApplicable);
    Ok(arch)
}

/// The base-relocation table, whole, as the loader maps it: inside the file data of one section. That
/// section's data must start on a 512-byte boundary, as the format requires: a loader that rounds
/// another start down would map other bytes than the ones read here.
fn relocation_table<'data>(
    data: &'data [u8],
    sections: &SectionTable<'data>,
    directory: &pe::ImageDataDirectory,
) -> Option<&'data [u8]> {
    const SECTOR: u32 = 0x200;
    let section = sections.section_containing(directory.virtual_address.get(LE))?;
    if !section.pointer_to_raw_data.get(LE).is_multiple_of(SECTOR) {
        return None;
    }
    let bytes = section.pe_data_at(data, directory.virtual_address.get(LE))?;
    bytes.get(..usize::try_from(directory.size.get(LE)).ok()?)
}

/// The base-relocation table is a run of whole blocks that fills it exactly, each for a page inside
/// the image and with only the entry types that `arch` defines. A block with no entries is fine: the
/// loader moves such an image. `object`'s own iterator is not used, because it refuses that block.
fn usable_relocations(mut table: &[u8], arch: Arch, image_size: u32) -> bool {
    const HEADER: usize = 8;
    if table.is_empty() {
        return false;
    }
    while !table.is_empty() {
        let (Some(page), Some(size)) = (
            le_u32(table, 0),
            le_u32(table, 4).and_then(|size| usize::try_from(size).ok()),
        ) else {
            return false;
        };
        if size < HEADER
            || !size.is_multiple_of(4)
            || !page.is_multiple_of(MIN_PAGE)
            || page >= image_size
        {
            return false;
        }
        let (Some(entries), Some(rest)) = (table.get(HEADER..size), table.get(size..)) else {
            return false;
        };
        let (entries, _) = entries.as_chunks::<2>();
        if !entries
            .iter()
            .all(|entry| relocation_type_ok(u16::from_le_bytes(*entry) >> 12, arch))
        {
            return false;
        }
        table = rest;
    }
    true
}

/// A base-relocation type linkers write for `arch`: padding (0), the high, low or whole 32 bits (1,
/// 2, 3) and 64 bits (10) of an address, and 32-bit ARM's two instruction forms (5, 7).
const fn relocation_type_ok(kind: u16, arch: Arch) -> bool {
    matches!(kind, 0..=3 | 10) || (matches!(arch, Arch::Arm) && matches!(kind, 5 | 7))
}

/// A PE image carries no marker of which functions were built with `/GS`. A non-zero
/// `SecurityCookie` in the load configuration only shows that a cookie was set up (the C runtime
/// does that for every image it links), not that any function checks it, so it is reported as
/// [`Finding::NotInspectable`], never present. An import of `__stack_chk_fail` (mingw: the GCC
/// and Clang protector) or `__security_check_cookie` is present: code calls the check. MSVC links
/// `__security_check_cookie` statically from its C runtime rather than importing it, so an MSVC
/// `/GS` build reads as not inspectable, never present. An image with a zero or no cookie and no
/// such import is absent. An unreadable load configuration or import table is not inspectable.
fn stack_protector<'a, Pe: ImageNtHeaders>(
    file: &PeFile<'a, Pe, &'a [u8]>,
    data: &'a [u8],
) -> Finding {
    let wide = file.is_64();
    let mut cookie_only = false;
    let (cookie_offset, cookie_width) = if wide { (88_usize, 8_usize) } else { (60, 4) };
    if let Some(dir) = file
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
        .filter(|d| d.size.get(LE) != 0)
    {
        let Ok(config) = dir.data(data, &file.section_table()) else {
            return Finding::NotInspectable;
        };
        let declared = le_u32(config, 0)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        if declared >= cookie_offset + cookie_width {
            let cookie = if wide {
                le_u64(config, cookie_offset)
            } else {
                le_u32(config, cookie_offset).map(u64::from)
            };
            match cookie {
                Some(0) => {}
                Some(_) => cookie_only = true,
                None => return Finding::NotInspectable,
            }
        }
    }
    // An import table that cannot be read proves nothing either way: not inspectable, never Absent.
    let (Ok(table), Ok(delayed)) = (file.import_table(), file.delay_load_import_table()) else {
        return Finding::NotInspectable;
    };
    let descriptors = table.as_ref().map(ImportTable::descriptors).transpose();
    let delayed_descriptors = delayed
        .as_ref()
        .map(DelayLoadImportTable::descriptors)
        .transpose();
    let (Ok(descriptors), Ok(delayed_descriptors)) = (descriptors, delayed_descriptors) else {
        return Finding::NotInspectable;
    };
    // One budget for both tables: every descriptor may share one long thunk list or name.
    let mut budget = Budget::new(data);
    let mut walk = Walk::NotFound;
    if let (Some(table), Some(descriptors)) = (&table, descriptors) {
        let entries = descriptors.map(|d| {
            d.map(|d| {
                // The loader reads the names from the lookup table, else from the address table.
                let lookup = d.original_first_thunk.get(LE);
                let thunks = if lookup == 0 {
                    d.first_thunk.get(LE)
                } else {
                    lookup
                };
                (d.name.get(LE), thunks)
            })
            .ok()
        });
        walk = imports_guard::<Pe, _>(table, entries, &mut budget);
    }
    if walk == Walk::NotFound
        && let (Some(table), Some(descriptors)) = (&delayed, delayed_descriptors)
    {
        let entries = descriptors.map(|d| match d {
            Ok(d) if d.attributes.get(LE) & pe::IMAGE_DELAYLOAD_RVA_BASED != 0 => {
                Some((d.dll_name_rva.get(LE), d.import_name_table_rva.get(LE)))
            }
            _ => None,
        });
        walk = imports_guard::<Pe, _>(table, entries, &mut budget);
    }
    match walk {
        Walk::Found => Finding::Present,
        Walk::Unreadable => Finding::NotInspectable,
        Walk::NotFound if cookie_only => Finding::NotInspectable,
        Walk::NotFound => Finding::Absent,
    }
}

/// An import table, ordinary or delay-load: the two have the same shape.
trait Imports<'data> {
    fn library(&self, rva: u32) -> object::Result<&'data [u8]>;
    fn thunks(&self, rva: u32) -> object::Result<ImportThunkList<'data>>;
    fn import<Pe: ImageNtHeaders>(
        &self,
        thunk: Pe::ImageThunkData,
    ) -> object::Result<Import<'data>>;
}

impl<'data> Imports<'data> for ImportTable<'data> {
    fn library(&self, rva: u32) -> object::Result<&'data [u8]> {
        self.name(rva)
    }
    fn thunks(&self, rva: u32) -> object::Result<ImportThunkList<'data>> {
        Self::thunks(self, rva)
    }
    fn import<Pe: ImageNtHeaders>(
        &self,
        thunk: Pe::ImageThunkData,
    ) -> object::Result<Import<'data>> {
        Self::import::<Pe>(self, thunk)
    }
}

impl<'data> Imports<'data> for DelayLoadImportTable<'data> {
    fn library(&self, rva: u32) -> object::Result<&'data [u8]> {
        self.name(rva)
    }
    fn thunks(&self, rva: u32) -> object::Result<ImportThunkList<'data>> {
        Self::thunks(self, rva)
    }
    fn import<Pe: ImageNtHeaders>(
        &self,
        thunk: Pe::ImageThunkData,
    ) -> object::Result<Import<'data>> {
        Self::import::<Pe>(self, thunk)
    }
}

/// Walk one import table's descriptors, each `(library name RVA, thunk list RVA)` or `None` when
/// it cannot be read, for a guard import.
///
/// `object`'s own import iterator is not used: it resolves every library name by scanning to a
/// NUL and walks every thunk, and many 20-byte descriptors can share one long thunk list or one
/// unterminated name, so the work would grow with the product of the two counts. Here every
/// library name, thunk and import name read is charged to `budget`, and the first read that fails
/// or does not fit ends the walk as [`Walk::Unreadable`].
fn imports_guard<'data, Pe: ImageNtHeaders, T: Imports<'data>>(
    table: &T,
    descriptors: impl Iterator<Item = Option<(u32, u32)>>,
    budget: &mut Budget,
) -> Walk {
    let thunk_size = size_of::<Pe::ImageThunkData>();
    for descriptor in descriptors {
        let Some((library, first_thunk)) = descriptor else {
            return Walk::Unreadable;
        };
        // An unreadable library name stops the loader, so it is not passed over here either.
        let Ok(library) = table.library(library) else {
            return Walk::Unreadable;
        };
        if !budget.spend(library.len().saturating_add(1)) {
            return Walk::Unreadable;
        }
        let Ok(mut thunks) = table.thunks(first_thunk) else {
            return Walk::Unreadable;
        };
        loop {
            let thunk = match thunks.next::<Pe>() {
                Ok(Some(thunk)) => thunk,
                Ok(None) => break,
                Err(_) => return Walk::Unreadable,
            };
            if !budget.spend(thunk_size) {
                return Walk::Unreadable;
            }
            match table.import::<Pe>(thunk) {
                Ok(Import::Ordinal(_)) => {}
                Ok(Import::Name(_, name)) => {
                    // The two-byte hint, the name and its NUL.
                    if !budget.spend(name.len().saturating_add(3)) {
                        return Walk::Unreadable;
                    }
                    if GUARD_IMPORTS.contains(&name) {
                        return Walk::Found;
                    }
                }
                Err(_) => return Walk::Unreadable,
            }
        }
    }
    Walk::NotFound
}
