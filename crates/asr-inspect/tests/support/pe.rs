// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A builder for small synthetic PE images, test-only. `FileAlignment` is 0x200 and
//! `SectionAlignment` is a page (0x1000), as linkers write them, so an RVA is not its file offset;
//! a spec may lower `SectionAlignment` to 0x200, where they are equal. All directory data sits in
//! one `.rdata` section after the headers. Extra sections are empty (no raw data).

/// `FileAlignment`.
const ALIGN: usize = 0x200;
/// `SectionAlignment` of the hardened image: one page.
pub const PAGE: u32 = 0x1000;
const DLL_DYNAMIC_BASE: u16 = 0x0040;
const DLL_HIGH_ENTROPY_VA: u16 = 0x0020;
const DLL_NX_COMPAT: u16 = 0x0100;
const DLL_GUARD_CF: u16 = 0x4000;
const SCN_RDATA: u32 = 0x4000_0040;
/// An RVA that no section covers.
const BAD_RVA: u32 = 0x7000_0000;

/// One debug directory entry. `payload` is a `u32` stored in the file at the entry's
/// `PointerToRawData` (the extended DLL characteristics for type 20).
#[derive(Clone)]
pub struct DebugEntry {
    pub kind: u32,
    pub payload: Option<u32>,
}

/// Description of a minimal PE image.
#[derive(Clone)]
pub struct PeSpec {
    pub pe64: bool,
    pub machine: u16,
    /// `IMAGE_FILE_HEADER.Characteristics`.
    pub file_flags: u16,
    /// `DllCharacteristics`.
    pub dll: u16,
    /// A base-relocation directory with this table. `None`: no such directory.
    pub relocs: Option<Vec<u8>>,
    /// The size the directory claims, if not the table's.
    pub reloc_size: Option<u32>,
    /// The directory points outside every section.
    pub reloc_bad: bool,
    /// Added to `.rdata`'s `PointerToRawData`.
    pub raw_shift: u32,
    /// Extra empty sections: raw 8-byte name and characteristics.
    pub sections: Vec<([u8; 8], u32)>,
    /// A load configuration directory with this `SecurityCookie`. `None`: no such directory.
    pub cookie: Option<u64>,
    /// A load configuration directory that points outside every section.
    pub loadcfg_bad: bool,
    /// A debug directory with these entries. `None`: no such directory.
    pub debug: Option<Vec<DebugEntry>>,
    /// A debug directory that points outside every section.
    pub debug_bad: bool,
    /// An import of `__security_check_cookie`.
    pub import_check: bool,
    /// Import `__stack_chk_fail` (mingw) instead of `__security_check_cookie`; needs `import_check`.
    pub mingw_import: bool,
    /// Before the guard import: this many descriptors that all share one list of this many
    /// ordinal thunks, as a crafted image may.
    pub shared_imports: Option<(usize, usize)>,
    /// A security (Authenticode) directory entry.
    pub signature: bool,
    /// `SectionAlignment`: [`PAGE`], or 0x200 (`FileAlignment`), below a page.
    pub section_alignment: u32,
}

impl PeSpec {
    /// A fully hardened x86_64 image.
    pub fn hardened() -> Self {
        Self {
            pe64: true,
            machine: 0x8664,
            file_flags: 0x0022,
            dll: DLL_DYNAMIC_BASE | DLL_HIGH_ENTROPY_VA | DLL_NX_COMPAT | DLL_GUARD_CF,
            // One block for the first page, with no entries.
            relocs: Some(reloc_block(0x1000, 8, &[])),
            reloc_size: None,
            reloc_bad: false,
            raw_shift: 0,
            sections: vec![(*b".text\0\0\0", 0x6000_0020)],
            cookie: Some(0x0000_2b99_2ddf_a232),
            loadcfg_bad: false,
            debug: Some(vec![
                DebugEntry {
                    kind: 2,
                    payload: None,
                },
                DebugEntry {
                    kind: 20,
                    payload: Some(1),
                },
            ]),
            debug_bad: false,
            import_check: true,
            mingw_import: false,
            shared_imports: None,
            signature: true,
            section_alignment: PAGE,
        }
    }
}

/// A base-relocation block for `page`, with a Block Size of `size`, holding `entries`.
pub fn reloc_block(page: u32, size: u32, entries: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, page);
    put_u32(&mut out, size);
    for entry in entries {
        put_u16(&mut out, *entry);
    }
    out
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn to_u32(n: usize) -> Result<u32, String> {
    u32::try_from(n).map_err(|_| "length overflow".to_owned())
}

fn align_up(n: usize) -> usize {
    n.div_ceil(ALIGN) * ALIGN
}

fn align_to(n: usize, align: usize) -> usize {
    n.div_ceil(align) * align
}

/// Build the image.
pub fn build(spec: &PeSpec) -> Result<Vec<u8>, String> {
    let opt_size: usize = if spec.pe64 { 240 } else { 224 };
    let nsections = spec.sections.len() + 1;
    let headers = align_up(0x40 + 4 + 20 + opt_size + 40 * nsections);
    let wide = if spec.pe64 { 8 } else { 4 };
    let section_align = usize::try_from(spec.section_alignment).map_err(|_| "alignment")?;
    if section_align < ALIGN && section_align != 0 {
        return Err("SectionAlignment below FileAlignment".to_owned());
    }
    // .rdata is the first section: at the headers' end in the file, at the next section boundary
    // in memory.
    let rdata_va = align_to(headers, section_align.max(1));

    // The .rdata payload: `at` gives the RVA of the next byte, `file_at` its file offset.
    let mut data: Vec<u8> = Vec::new();
    let at = |data: &Vec<u8>| rdata_va + data.len();
    let file_at = |data: &Vec<u8>| headers + data.len();
    let mut dirs: [(u32, u32); 16] = [(0, 0); 16];

    if let Some(table) = &spec.relocs {
        let rva = if spec.reloc_bad {
            BAD_RVA
        } else {
            to_u32(at(&data))?
        };
        dirs[5] = (
            rva,
            spec.reloc_size.map_or_else(|| to_u32(table.len()), Ok)?,
        );
        data.extend_from_slice(table);
    }
    if spec.cookie.is_some() || spec.loadcfg_bad {
        let mut config = vec![0_u8; if spec.pe64 { 0xA0 } else { 0x60 }];
        let declared = to_u32(config.len())?;
        config
            .get_mut(0..4)
            .ok_or("config")?
            .copy_from_slice(&declared.to_le_bytes());
        if let Some(cookie) = spec.cookie {
            if spec.pe64 {
                config
                    .get_mut(88..96)
                    .ok_or("config")?
                    .copy_from_slice(&cookie.to_le_bytes());
            } else {
                let narrow = u32::try_from(cookie).map_err(|_| "cookie too wide")?;
                config
                    .get_mut(60..64)
                    .ok_or("config")?
                    .copy_from_slice(&narrow.to_le_bytes());
            }
        }
        let rva = if spec.loadcfg_bad {
            BAD_RVA
        } else {
            to_u32(at(&data))?
        };
        dirs[10] = (rva, declared);
        data.extend_from_slice(&config);
    }
    if let Some(entries) = &spec.debug {
        // Payloads first, then the directory.
        let mut payload_at = Vec::new();
        for entry in entries {
            // `PointerToRawData` is a file offset.
            payload_at.push(entry.payload.map(|p| (file_at(&data), p)));
            if let Some(p) = entry.payload {
                put_u32(&mut data, p);
            }
        }
        let rva = if spec.debug_bad {
            BAD_RVA
        } else {
            to_u32(at(&data))?
        };
        dirs[6] = (rva, to_u32(28 * entries.len())?);
        for (entry, payload) in entries.iter().zip(payload_at) {
            put_u32(&mut data, 0); // characteristics
            put_u32(&mut data, 0); // timestamp
            put_u16(&mut data, 0); // major
            put_u16(&mut data, 0); // minor
            put_u32(&mut data, entry.kind);
            put_u32(&mut data, if payload.is_some() { 4 } else { 0 });
            put_u32(&mut data, 0); // address of raw data
            put_u32(&mut data, payload.map_or(Ok(0), |(o, _)| to_u32(o))?);
        }
    } else if spec.debug_bad {
        dirs[6] = (BAD_RVA, 28);
    }
    if spec.import_check || spec.shared_imports.is_some() {
        let (shared, ordinals) = spec.shared_imports.unwrap_or((0, 0));
        let count = shared + usize::from(spec.import_check);
        let descriptors = at(&data);
        let shared_thunks = descriptors + 20 * (count + 1);
        // The shared list, then its terminating thunk, only when there is one.
        let thunks = shared_thunks + spec.shared_imports.map_or(0, |_| wide * (ordinals + 1));
        let by_name = thunks + 2 * wide;
        let symbol: &[u8] = if spec.mingw_import {
            b"__stack_chk_fail\0"
        } else {
            b"__security_check_cookie\0"
        };
        let dll_name = by_name + 2 + symbol.len();
        dirs[1] = (to_u32(descriptors)?, to_u32(20 * (count + 1))?);
        let descriptor = |data: &mut Vec<u8>, first: usize| -> Result<(), String> {
            put_u32(data, to_u32(first)?); // OriginalFirstThunk
            put_u32(data, 0);
            put_u32(data, 0);
            put_u32(data, to_u32(dll_name)?);
            put_u32(data, to_u32(first)?); // FirstThunk
            Ok(())
        };
        for _ in 0..shared {
            descriptor(&mut data, shared_thunks)?;
        }
        if spec.import_check {
            descriptor(&mut data, thunks)?;
        }
        data.extend_from_slice(&[0; 20]); // terminating descriptor
        let thunk = |data: &mut Vec<u8>, value: u64| -> Result<(), String> {
            if spec.pe64 {
                put_u64(data, value);
            } else {
                put_u32(data, u32::try_from(value).map_err(|_| "thunk")?);
            }
            Ok(())
        };
        // Import by ordinal 1: the top bit of the thunk set.
        let by_ordinal = if spec.pe64 { 1 << 63 | 1 } else { 1 << 31 | 1 };
        if spec.shared_imports.is_some() {
            for _ in 0..ordinals {
                thunk(&mut data, by_ordinal)?;
            }
            thunk(&mut data, 0)?;
        }
        thunk(&mut data, u64::try_from(by_name).map_err(|_| "thunk")?)?;
        thunk(&mut data, 0)?;
        put_u16(&mut data, 0); // hint
        data.extend_from_slice(symbol);
        data.extend_from_slice(b"vcruntime.dll\0");
    }
    if spec.signature {
        // The security directory's address is a file offset.
        dirs[4] = (to_u32(file_at(&data))?, 8);
        data.extend_from_slice(&[0; 8]);
    }
    let raw_size = align_up(data.len().max(1));
    // The extra sections follow .rdata in memory, one section boundary apart.
    let step = section_align.max(ALIGN);
    let after = rdata_va + align_to(raw_size, step);

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"MZ");
    out.resize(0x3c, 0);
    put_u32(&mut out, 0x40); // e_lfanew
    out.extend_from_slice(b"PE\0\0");
    put_u16(&mut out, spec.machine);
    put_u16(&mut out, u16::try_from(nsections).map_err(|_| "sections")?);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0); // no symbol table
    put_u32(&mut out, 0);
    put_u16(&mut out, u16::try_from(opt_size).map_err(|_| "opt")?);
    put_u16(&mut out, spec.file_flags);
    // Optional header.
    put_u16(&mut out, if spec.pe64 { 0x20b } else { 0x10b });
    out.extend_from_slice(&[14, 0]);
    put_u32(&mut out, 0); // SizeOfCode
    put_u32(&mut out, to_u32(raw_size)?);
    put_u32(&mut out, 0);
    put_u32(&mut out, to_u32(rdata_va)?); // entry
    put_u32(&mut out, to_u32(rdata_va)?); // BaseOfCode
    if spec.pe64 {
        put_u64(&mut out, 0x1_4000_0000);
    } else {
        put_u32(&mut out, to_u32(rdata_va)?); // BaseOfData
        put_u32(&mut out, 0x40_0000);
    }
    put_u32(&mut out, spec.section_alignment);
    put_u32(&mut out, to_u32(ALIGN)?);
    for v in [6_u16, 0, 0, 0, 6, 0] {
        put_u16(&mut out, v); // OS, image and subsystem versions
    }
    put_u32(&mut out, 0); // Win32VersionValue
    put_u32(&mut out, to_u32(after + step * spec.sections.len())?);
    put_u32(&mut out, to_u32(headers)?);
    put_u32(&mut out, 0); // checksum
    put_u16(&mut out, 3); // console
    put_u16(&mut out, spec.dll);
    for v in [0x10_0000_u64, 0x1000, 0x10_0000, 0x1000] {
        if spec.pe64 {
            put_u64(&mut out, v);
        } else {
            put_u32(&mut out, u32::try_from(v).map_err(|_| "stack")?);
        }
    }
    put_u32(&mut out, 0); // LoaderFlags
    put_u32(&mut out, 16);
    for (rva, size) in dirs {
        put_u32(&mut out, rva);
        put_u32(&mut out, size);
    }
    // Section table.
    out.extend_from_slice(b".rdata\0\0");
    put_u32(&mut out, to_u32(data.len())?);
    put_u32(&mut out, to_u32(rdata_va)?);
    put_u32(&mut out, to_u32(raw_size)?);
    put_u32(&mut out, to_u32(headers)? + spec.raw_shift); // PointerToRawData
    out.extend_from_slice(&[0; 12]);
    put_u32(&mut out, SCN_RDATA);
    for (index, (name, flags)) in spec.sections.iter().enumerate() {
        out.extend_from_slice(name);
        put_u32(&mut out, 0x100);
        put_u32(&mut out, to_u32(after + step * index)?);
        put_u32(&mut out, 0);
        put_u32(&mut out, 0);
        out.extend_from_slice(&[0; 12]);
        put_u32(&mut out, *flags);
    }
    out.resize(headers, 0);
    out.extend_from_slice(&data);
    // The shifted section's data still lies inside the file.
    out.resize(
        headers + raw_size + if spec.raw_shift == 0 { 0 } else { ALIGN },
        0,
    );
    Ok(out)
}
