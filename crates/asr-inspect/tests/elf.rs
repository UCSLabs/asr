// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ELF behaviour on synthetic images built here, plus robustness against damaged ones.

use asr_core::ErrorKind;
use asr_inspect::{Arch, Finding, Format, Property, inspect};

type TestResult = Result<(), String>;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_PHDR: u32 = 6;
const PT_TLS: u32 = 7;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_386: u16 = 3;
const DT_NEEDED: i64 = 1;
const DT_TEXTREL: i64 = 22;
const DF_TEXTREL: u64 = 4;
const EM_AARCH64: u16 = 183;
const EM_ARM: u16 = 40;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 8;
const DF_1_NOW: u64 = 1;
const DF_1_PIE: u64 = 0x0800_0000;
const DT_PLTRELSZ: i64 = 2;
const DT_PLTGOT: i64 = 3;
const DT_RELA: i64 = 7;
const DT_REL: i64 = 17;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
/// Each `PT_LOAD` is mapped at its index times this, from file offset 0. The first holds the whole
/// file; the others stop before the program header table, which is at the file's end, so that one
/// segment maps the table, as in linker output.
const LOAD_SPACING: u64 = 0x4_0000;
/// The memory size of each `PT_LOAD` that is not executable: its file bytes, then zero-filled pages. An
/// executable one has file bytes only.
const LOAD_MEMSZ: u64 = 0x2_0000;
/// The `PT_GNU_RELRO` range: the first 64 KiB of the data segment, one whole page on every
/// architecture (aarch64 counts in 64 KiB pages).
const RELRO_SIZE: u64 = 0x1_0000;
/// Where the hardened image's data segment (its second `PT_LOAD`) is mapped.
const DATA_BASE: u64 = LOAD_SPACING;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;
const SHF_ALLOC: u64 = 2;

/// Description of a minimal ELF64 little-endian image.
#[derive(Clone)]
struct Spec {
    /// ELF32 instead of ELF64.
    class32: bool,
    /// Big-endian instead of little-endian.
    big: bool,
    etype: u16,
    machine: u16,
    interp: bool,
    /// The interpreter's path; `None` for glibc's loader of the machine.
    interp_path: Option<&'static str>,
    /// With an interpreter and a dynamic section: a `DT_NEEDED`, as every program that is linked with a
    /// shared C library has (the builder adds it in front of `dynamic`'s).
    needed: bool,
    /// Flags of the `PT_GNU_STACK` header, if there is one.
    stack: Option<u32>,
    relro: bool,
    /// A GOT and one PLT relocation, in the data segment, named by `DT_PLTGOT` and `DT_JMPREL`
    /// (the builder adds those entries in front of `dynamic`'s).
    got: bool,
    /// More PLT relocations after that one: `r_offset` and the raw `r_info` of each.
    more_plt_rels: Vec<(u64, u64)>,
    /// Dynamic entries (tag, value). `None`: no `PT_DYNAMIC`.
    dynamic: Option<Vec<(i64, u64)>>,
    /// Flags of each `PT_LOAD`.
    loads: Vec<u32>,
    /// Contents of a `PT_NOTE` segment.
    note: Option<Vec<u8>>,
    /// Undefined dynamic symbols, in a `.dynsym` section.
    dynsyms: Vec<&'static str>,
    /// Defined (not imported) dynamic symbols, in the same `.dynsym` section.
    defined_dynsyms: Vec<&'static str>,
    /// Extra sections: name, type, flags.
    sections: Vec<(&'static str, u32, u64)>,
    /// Every extra section's name, and every dynamic symbol's name, points at the first one's
    /// string, as a crafted image may.
    shared_names: bool,
}

impl Spec {
    /// A fully hardened x86_64 PIE.
    fn hardened() -> Self {
        Self {
            class32: false,
            big: false,
            etype: ET_DYN,
            machine: EM_X86_64,
            interp: true,
            interp_path: None,
            needed: true,
            stack: Some(PF_R | PF_W),
            relro: true,
            got: true,
            more_plt_rels: Vec::new(),
            dynamic: Some(vec![
                (DT_FLAGS, DF_BIND_NOW),
                (DT_FLAGS_1, DF_1_NOW | DF_1_PIE),
                (0, 0),
            ]),
            loads: vec![PF_R | PF_X, PF_R | PF_W],
            note: Some(gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 3)),
            dynsyms: vec!["__stack_chk_fail"],
            defined_dynsyms: Vec::new(),
            sections: Vec::new(),
            shared_names: false,
        }
    }

    /// The same, as a 32-bit x86 image (`class32`) or a big-endian one (`big`).
    fn variant(class32: bool, big: bool) -> Self {
        let mut spec = Self::hardened();
        spec.class32 = class32;
        spec.big = big;
        if class32 {
            spec.machine = EM_386;
        }
        spec.note = Some(gnu_property_note_for(
            class32,
            big,
            GNU_PROPERTY_X86_FEATURE_1_AND,
            3,
        ));
        spec
    }
}

/// Byte order and word size of the image being built.
#[derive(Clone, Copy)]
struct Enc {
    big: bool,
    wide: bool,
}

impl Enc {
    fn u16(self, out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        });
    }
    fn u32(self, out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        });
    }
    fn u64(self, out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        });
    }
    /// A pointer-sized word: 8 bytes in ELF64, 4 in ELF32.
    fn word(self, out: &mut Vec<u8>, v: u64) -> TestResult {
        if self.wide {
            self.u64(out, v);
        } else {
            self.u32(out, u32::try_from(v).map_err(|_| "word overflow")?);
        }
        Ok(())
    }
}

fn usize_to_u64(n: usize) -> Result<u64, String> {
    u64::try_from(n).map_err(|_| "length overflow".to_owned())
}

fn gnu_property_note(pr_type: u32, value: u32) -> Vec<u8> {
    gnu_property_note_for(false, false, pr_type, value)
}

/// One `NT_GNU_PROPERTY_TYPE_0` note. ELF64 pads the property to 8 bytes, ELF32 to 4.
fn gnu_property_note_for(class32: bool, big: bool, pr_type: u32, value: u32) -> Vec<u8> {
    let e = Enc {
        big,
        wide: !class32,
    };
    let mut note = Vec::new();
    e.u32(&mut note, 4); // namesz
    e.u32(&mut note, if class32 { 12 } else { 16 }); // descsz
    e.u32(&mut note, 5); // NT_GNU_PROPERTY_TYPE_0
    note.extend_from_slice(b"GNU\0");
    e.u32(&mut note, pr_type);
    e.u32(&mut note, 4); // pr_datasz
    e.u32(&mut note, value);
    if !class32 {
        e.u32(&mut note, 0); // padding to 8
    }
    note
}

struct Ph {
    ptype: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn build(spec: &Spec) -> Result<Vec<u8>, String> {
    let e = Enc {
        big: spec.big,
        wide: !spec.class32,
    };
    let (ehsize, phentsize, shentsize, symsize) = if spec.class32 {
        (52_usize, 32_usize, 40_usize, 16_usize)
    } else {
        (64, 56, 64, 24)
    };
    let mut phs: Vec<Ph> = Vec::new();
    let mut count = 0_usize;
    count += 2 * usize::from(spec.interp); // PT_PHDR and PT_INTERP
    count += spec.loads.len();
    count += usize::from(spec.dynamic.is_some());
    count += usize::from(spec.stack.is_some());
    count += usize::from(spec.relro);
    count += usize::from(spec.note.is_some());
    // The file is the ELF header, the payload and the program header table.
    let mut payload: Vec<u8> = Vec::new();
    let at = |payload: &Vec<u8>| -> Result<u64, String> { usize_to_u64(ehsize + payload.len()) };

    if spec.interp {
        let off = at(&payload)?;
        let path = spec.interp_path.unwrap_or(match spec.machine {
            EM_386 => "/lib/ld-linux.so.2",
            EM_ARM => "/lib/ld-linux-armhf.so.3",
            EM_AARCH64 => "/lib/ld-linux-aarch64.so.1",
            _ => "/lib64/ld-linux-x86-64.so.2",
        });
        let text = [path.as_bytes(), b"\0"].concat();
        payload.extend_from_slice(&text);
        phs.push(Ph {
            ptype: PT_INTERP,
            flags: PF_R,
            offset: off,
            vaddr: off,
            filesz: usize_to_u64(text.len())?,
            memsz: usize_to_u64(text.len())?,
            align: 1,
        });
    }
    // The data segment: the last writable `PT_LOAD` (else the last one). The dynamic section, the
    // GOT and the RELRO range are mapped there; the interpreter and the notes in the first.
    let data_index = spec
        .loads
        .iter()
        .rposition(|flags| flags & PF_W != 0)
        .or_else(|| spec.loads.len().checked_sub(1))
        .unwrap_or(0);
    let data_base = usize_to_u64(data_index)? * LOAD_SPACING;
    let word = if spec.class32 { 4_u64 } else { 8 };
    let mut got_entries: Vec<(i64, u64)> = Vec::new();
    if spec.got && spec.dynamic.is_some() {
        while !payload.len().is_multiple_of(8) {
            payload.push(0);
        }
        // Three reserved words, then one PLT slot.
        let got = data_base + at(&payload)?;
        for _ in 0..4 {
            e.word(&mut payload, 0)?;
        }
        let rel = data_base + at(&payload)?;
        let slot = got + 3 * word;
        // JUMP_SLOT, symbol 0, then the others.
        let rels = [&[(slot, 7)], spec.more_plt_rels.as_slice()].concat();
        for (r_offset, r_info) in &rels {
            e.word(&mut payload, *r_offset)?;
            e.word(&mut payload, *r_info)?;
            if !spec.class32 {
                e.word(&mut payload, 0)?; // r_addend
            }
        }
        got_entries = vec![
            (DT_PLTGOT, got),
            (DT_JMPREL, rel),
            (
                DT_PLTRELSZ,
                usize_to_u64(rels.len())? * if spec.class32 { 8 } else { 24 },
            ),
            (
                DT_PLTREL,
                u64::try_from(if spec.class32 { DT_REL } else { DT_RELA }).map_err(|_| "tag")?,
            ),
        ];
    }
    if let Some(entries) = &spec.dynamic {
        while !payload.len().is_multiple_of(8) {
            payload.push(0);
        }
        let off = at(&payload)?;
        let needed = (spec.interp && spec.needed).then_some((DT_NEEDED, 1));
        let added = needed.iter().chain(&got_entries);
        let entries: Vec<(i64, u64)> = added.chain(entries).copied().collect();
        for (tag, value) in &entries {
            e.word(
                &mut payload,
                u64::try_from(*tag).map_err(|_| "negative tag")?,
            )?;
            e.word(&mut payload, *value)?;
        }
        let size = usize_to_u64(entries.len() * 2 * if spec.class32 { 4 } else { 8 })?;
        phs.push(Ph {
            ptype: PT_DYNAMIC,
            flags: PF_R | PF_W,
            offset: off,
            vaddr: data_base + off,
            filesz: size,
            memsz: size,
            align: 8,
        });
    }
    if let Some(note) = &spec.note {
        while !payload.len().is_multiple_of(8) {
            payload.push(0);
        }
        let off = at(&payload)?;
        payload.extend_from_slice(note);
        phs.push(Ph {
            ptype: PT_NOTE,
            flags: PF_R,
            offset: off,
            vaddr: off,
            filesz: usize_to_u64(note.len())?,
            memsz: usize_to_u64(note.len())?,
            align: if spec.class32 { 4 } else { 8 },
        });
    }

    // Sections, if any are requested.
    let want_sections =
        !spec.dynsyms.is_empty() || !spec.defined_dynsyms.is_empty() || !spec.sections.is_empty();
    let mut shdrs: Vec<u8> = Vec::new();
    let mut shnum = 0_u16;
    let mut shoff = 0_u64;
    let mut shstrndx = 0_u16;
    if want_sections {
        let mut shstr: Vec<u8> = vec![0];
        let mut name_of = |name: &str| -> Result<u32, String> {
            let at = u32::try_from(shstr.len()).map_err(|_| "overflow".to_owned())?;
            shstr.extend_from_slice(name.as_bytes());
            shstr.push(0);
            Ok(at)
        };
        // (name offset, type, flags, file offset, size, link, entsize)
        let mut rows: Vec<(u32, u32, u64, u64, u64, u32, u64)> = vec![(0, 0, 0, 0, 0, 0, 0)];
        let dynsym_name = name_of(".dynsym")?;
        let dynstr_name = name_of(".dynstr")?;
        let mut extra: Vec<(u32, u32, u64)> = spec
            .sections
            .iter()
            .map(|(n, t, f)| name_of(n).map(|o| (o, *t, *f)))
            .collect::<Result<_, _>>()?;
        if spec.shared_names {
            let first = extra.first().map_or(0, |row| row.0);
            for row in &mut extra {
                row.0 = first;
            }
        }
        let shstr_name = name_of(".shstrtab")?;

        if !spec.dynsyms.is_empty() || !spec.defined_dynsyms.is_empty() {
            let mut dynstr: Vec<u8> = vec![0];
            let mut dynsym: Vec<u8> = vec![0; symsize];
            let all = spec
                .dynsyms
                .iter()
                .map(|s| (*s, false))
                .chain(spec.defined_dynsyms.iter().map(|s| (*s, true)));
            for (index, (sym, defined)) in all.enumerate() {
                let name = if spec.shared_names && index > 0 {
                    1
                } else {
                    u32::try_from(dynstr.len()).map_err(|_| "overflow")?
                };
                let shndx = u16::from(defined);
                let value = if defined { 0x1000 } else { 0 };
                if spec.class32 {
                    e.u32(&mut dynsym, name);
                    e.u32(&mut dynsym, value);
                    e.u32(&mut dynsym, 0);
                    dynsym.push(0x12); // GLOBAL FUNC
                    dynsym.push(0);
                    e.u16(&mut dynsym, shndx);
                } else {
                    e.u32(&mut dynsym, name);
                    dynsym.push(0x12); // GLOBAL FUNC
                    dynsym.push(0);
                    e.u16(&mut dynsym, shndx);
                    e.u64(&mut dynsym, u64::from(value));
                    e.u64(&mut dynsym, 0);
                }
                dynstr.extend_from_slice(sym.as_bytes());
                dynstr.push(0);
            }
            let sym_off = at(&payload)?;
            payload.extend_from_slice(&dynsym);
            let str_off = at(&payload)?;
            payload.extend_from_slice(&dynstr);
            rows.push((
                dynsym_name,
                SHT_DYNSYM,
                SHF_ALLOC,
                sym_off,
                usize_to_u64(dynsym.len())?,
                2,
                usize_to_u64(symsize)?,
            ));
            rows.push((
                dynstr_name,
                SHT_STRTAB,
                SHF_ALLOC,
                str_off,
                usize_to_u64(dynstr.len())?,
                0,
                0,
            ));
        }
        for (name, sh_type, flags) in extra {
            rows.push((name, sh_type, flags, 0, 0, 0, 0));
        }
        let str_off = at(&payload)?;
        payload.extend_from_slice(&shstr);
        rows.push((
            shstr_name,
            SHT_STRTAB,
            0,
            str_off,
            usize_to_u64(shstr.len())?,
            0,
            0,
        ));

        while !payload.len().is_multiple_of(8) {
            payload.push(0);
        }
        shoff = at(&payload)?;
        shnum = u16::try_from(rows.len()).map_err(|_| "overflow")?;
        shstrndx = shnum - 1;
        for (name, sh_type, flags, offset, size, link, entsize) in rows {
            e.u32(&mut shdrs, name);
            e.u32(&mut shdrs, sh_type);
            e.word(&mut shdrs, flags)?;
            e.word(&mut shdrs, 0)?; // addr
            e.word(&mut shdrs, offset)?;
            e.word(&mut shdrs, size)?;
            e.u32(&mut shdrs, link);
            e.u32(&mut shdrs, 0); // info
            e.word(&mut shdrs, 1)?; // addralign
            e.word(&mut shdrs, entsize)?;
        }
    }
    payload.extend_from_slice(&shdrs);
    while !payload.len().is_multiple_of(8) {
        payload.push(0);
    }
    let phoff = at(&payload)?;
    let table_size = usize_to_u64(phentsize * count)?;
    if spec.interp {
        phs.insert(
            0,
            Ph {
                ptype: PT_PHDR,
                flags: PF_R,
                offset: phoff,
                vaddr: phoff,
                filesz: table_size,
                memsz: table_size,
                align: 8,
            },
        );
    }

    for (index, flags) in spec.loads.iter().enumerate() {
        let filesz = if index == 0 {
            phoff + table_size
        } else {
            phoff
        };
        phs.push(Ph {
            ptype: PT_LOAD,
            flags: *flags,
            offset: 0,
            vaddr: usize_to_u64(index)? * LOAD_SPACING,
            filesz,
            memsz: if flags & PF_X == 0 {
                LOAD_MEMSZ.max(filesz)
            } else {
                filesz
            },
            align: 0x1000,
        });
    }
    if let Some(flags) = spec.stack {
        phs.push(Ph {
            ptype: PT_GNU_STACK,
            flags,
            offset: 0,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: 16,
        });
    }
    if spec.relro {
        phs.push(Ph {
            ptype: PT_GNU_RELRO,
            flags: PF_R,
            offset: 0,
            vaddr: data_base,
            filesz: phoff,
            memsz: RELRO_SIZE,
            align: 1,
        });
    }

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        if spec.class32 { 1 } else { 2 },
        if spec.big { 2 } else { 1 },
        1,
        0,
    ]);
    out.extend_from_slice(&[0; 8]);
    e.u16(&mut out, spec.etype);
    e.u16(&mut out, spec.machine);
    e.u32(&mut out, 1);
    e.word(&mut out, 0)?; // entry
    e.word(&mut out, phoff)?;
    e.word(&mut out, shoff)?;
    e.u32(&mut out, 0); // flags
    e.u16(&mut out, u16::try_from(ehsize).map_err(|_| "overflow")?);
    e.u16(&mut out, u16::try_from(phentsize).map_err(|_| "overflow")?);
    e.u16(&mut out, u16::try_from(phs.len()).map_err(|_| "overflow")?);
    e.u16(&mut out, u16::try_from(shentsize).map_err(|_| "overflow")?);
    e.u16(&mut out, shnum);
    e.u16(&mut out, shstrndx);
    if out.len() != ehsize || phs.len() != count {
        return Err("header size or count".to_owned());
    }
    out.extend_from_slice(&payload);
    for ph in &phs {
        if spec.class32 {
            e.u32(&mut out, ph.ptype);
            e.word(&mut out, ph.offset)?;
            e.word(&mut out, ph.vaddr)?;
            e.word(&mut out, ph.vaddr)?; // paddr
            e.word(&mut out, ph.filesz)?;
            e.word(&mut out, ph.memsz)?;
            e.u32(&mut out, ph.flags);
            e.word(&mut out, ph.align)?;
        } else {
            e.u32(&mut out, ph.ptype);
            e.u32(&mut out, ph.flags);
            e.u64(&mut out, ph.offset);
            e.u64(&mut out, ph.vaddr);
            e.u64(&mut out, ph.vaddr); // paddr
            e.u64(&mut out, ph.filesz);
            e.u64(&mut out, ph.memsz);
            e.u64(&mut out, ph.align);
        }
    }
    Ok(out)
}

fn findings(spec: &Spec) -> Result<asr_inspect::Report, String> {
    let bytes = build(spec)?;
    inspect(&bytes).map_err(|e| e.to_string())
}

fn patch(bytes: &mut [u8], offset: usize, value: &[u8]) -> TestResult {
    let end = offset.checked_add(value.len()).ok_or("overflow")?;
    bytes
        .get_mut(offset..end)
        .ok_or("patch out of range")?
        .copy_from_slice(value);
    Ok(())
}

/// The file offset of each program header of a 64-bit little-endian image, in order.
fn phdrs(bytes: &[u8]) -> Result<Vec<usize>, String> {
    let table = to_usize(u64_at(bytes, E_PHOFF)?)?;
    let count = usize::from(u16::from_le_bytes(
        bytes
            .get(E_PHNUM..E_PHNUM + 2)
            .ok_or("short")?
            .try_into()
            .map_err(|_| "short")?,
    ));
    Ok((0..count).map(|i| table + PH_SIZE * i).collect())
}

/// The program headers of type `ptype`, in order.
fn phdrs_of(bytes: &[u8], ptype: u32) -> Result<Vec<usize>, String> {
    Ok(phdrs(bytes)?
        .into_iter()
        .filter(|&at| bytes.get(at..at + 4) == Some(&ptype.to_le_bytes()[..]))
        .collect())
}

fn find_phdr(bytes: &[u8], ptype: u32) -> Result<usize, String> {
    phdrs_of(bytes, ptype)?
        .first()
        .copied()
        .ok_or_else(|| "no such program header".to_owned())
}

/// The image with its program header table moved to the end of the file, `extra` headers added and the
/// first `PT_LOAD` grown to map it all.
fn with_more_headers(mut bytes: Vec<u8>, extra: &[u8]) -> Result<Vec<u8>, String> {
    let old = phdrs(&bytes)?;
    let start = *old.first().ok_or("no headers")?;
    let own = bytes
        .get(start..start + PH_SIZE * old.len())
        .ok_or("short")?
        .to_vec();
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
    let table = bytes.len();
    bytes.extend_from_slice(&own);
    bytes.extend_from_slice(extra);
    let count = old.len() + extra.len() / PH_SIZE;
    patch(&mut bytes, E_PHOFF, &usize_to_u64(table)?.to_le_bytes())?;
    patch(
        &mut bytes,
        E_PHNUM,
        &u16::try_from(count).map_err(|_| "overflow")?.to_le_bytes(),
    )?;
    let len = usize_to_u64(bytes.len())?;
    let first = find_phdr(&bytes, PT_LOAD)?;
    patch(&mut bytes, first + PH_FILESZ, &len.to_le_bytes())?;
    patch(&mut bytes, first + PH_MEMSZ, &len.to_le_bytes())?;
    if let Ok(phdr) = find_phdr(&bytes, PT_PHDR) {
        let at = usize_to_u64(table)?;
        let size = usize_to_u64(PH_SIZE * count)?;
        for (field, value) in [
            (PH_OFFSET, at),
            (PH_VADDR, at),
            (PH_FILESZ, size),
            (PH_MEMSZ, size),
        ] {
            patch(&mut bytes, phdr + field, &value.to_le_bytes())?;
        }
    }
    Ok(bytes)
}

/// One ELF64 little-endian program header.
fn raw_phdr(ptype: u32, flags: u32, values: [u64; 6]) -> Vec<u8> {
    let mut out = [ptype.to_le_bytes(), flags.to_le_bytes()].concat();
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

#[test]
fn builder_output_parses_with_object() -> TestResult {
    let mut spec = Spec::hardened();
    spec.sections = vec![(".text", SHT_PROGBITS, SHF_ALLOC)];
    let bytes = build(&spec)?;
    let file = object::read::elf::ElfFile64::<object::Endianness>::parse(bytes.as_slice())
        .map_err(|e| e.to_string())?;
    assert_eq!(file.elf_program_headers().len(), 8);
    use object::{Object, ObjectSymbol};
    assert_eq!(file.dynamic_symbols().count(), 1);
    assert!(
        file.dynamic_symbols()
            .any(|s| s.name_bytes() == Ok(b"__stack_chk_fail".as_slice()))
    );
    Ok(())
}

#[test]
fn hardened_pie_has_every_elf_property() -> TestResult {
    let report = findings(&Spec::hardened())?;
    assert_eq!(report.format(), Format::Elf);
    assert_eq!(report.arch(), Arch::X86_64);
    for (property, want) in [
        (Property::Pie, Finding::Present),
        (Property::Nx, Finding::Present),
        (Property::WxSegmentsAbsent, Finding::Present),
        (Property::FullRelro, Finding::Present),
        (Property::StackProtector, Finding::Present),
        (Property::CetShadowStack, Finding::Present),
        (Property::IndirectBranchTracking, Finding::Present),
        (Property::NoRpath, Finding::Present),
        (Property::DebugInfoSeparated, Finding::Present),
        (Property::HighEntropyAslr, Finding::NotApplicable),
        (Property::ControlFlowGuard, Finding::NotApplicable),
        (Property::CodeSignatureBlobPresent, Finding::NotApplicable),
    ] {
        assert_eq!(report.finding(property), want, "{property}");
    }
    assert_eq!(report.findings().len(), Property::ALL.len());
    Ok(())
}

#[test]
fn executable_stack_is_not_nx() -> TestResult {
    let mut spec = Spec::hardened();
    spec.stack = Some(PF_R | PF_W | PF_X);
    assert_eq!(findings(&spec)?.finding(Property::Nx), Finding::Absent);
    Ok(())
}

#[test]
fn missing_gnu_stack_is_not_nx() -> TestResult {
    let mut spec = Spec::hardened();
    spec.stack = None;
    assert_eq!(findings(&spec)?.finding(Property::Nx), Finding::Absent);
    Ok(())
}

#[test]
fn rwx_load_segment_fails_wx() -> TestResult {
    let mut spec = Spec::hardened();
    spec.loads = vec![PF_R | PF_W | PF_X];
    assert_eq!(
        findings(&spec)?.finding(Property::WxSegmentsAbsent),
        Finding::Absent
    );
    Ok(())
}

#[test]
fn rwx_section_fails_wx() -> TestResult {
    let mut spec = Spec::hardened();
    spec.sections = vec![(".jit", SHT_PROGBITS, SHF_ALLOC | 1 | 4)];
    assert_eq!(
        findings(&spec)?.finding(Property::WxSegmentsAbsent),
        Finding::Absent
    );
    Ok(())
}

#[test]
fn partial_relro_is_not_full() -> TestResult {
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![(0, 0)]);
    assert_eq!(
        findings(&spec)?.finding(Property::FullRelro),
        Finding::Absent
    );
    // BIND_NOW without a RELRO segment is not full either.
    let mut spec = Spec::hardened();
    spec.relro = false;
    assert_eq!(
        findings(&spec)?.finding(Property::FullRelro),
        Finding::Absent
    );
    Ok(())
}

#[test]
fn full_relro_by_either_flag() -> TestResult {
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![(DT_FLAGS_1, DF_1_NOW | DF_1_PIE), (0, 0)]);
    assert_eq!(
        findings(&spec)?.finding(Property::FullRelro),
        Finding::Present
    );
    spec.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW), (0, 0)]);
    assert_eq!(
        findings(&spec)?.finding(Property::FullRelro),
        Finding::Present
    );
    Ok(())
}

#[test]
fn runpath_and_rpath_fail_no_rpath() -> TestResult {
    for tag in [DT_RUNPATH, DT_RPATH] {
        let mut spec = Spec::hardened();
        spec.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW), (tag, 1), (0, 0)]);
        assert_eq!(findings(&spec)?.finding(Property::NoRpath), Finding::Absent);
    }
    Ok(())
}

#[test]
fn dynamic_entries_after_dt_null_are_ignored() -> TestResult {
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW), (0, 0), (DT_RUNPATH, 1)]);
    assert_eq!(
        findings(&spec)?.finding(Property::NoRpath),
        Finding::Present
    );
    Ok(())
}

#[test]
fn et_exec_is_not_pie() -> TestResult {
    let mut spec = Spec::hardened();
    spec.etype = ET_EXEC;
    assert_eq!(findings(&spec)?.finding(Property::Pie), Finding::Absent);
    Ok(())
}

#[test]
fn shared_library_is_not_a_pie_question() -> TestResult {
    let mut spec = Spec::hardened();
    spec.interp = false;
    spec.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW), (0, 0)]);
    assert_eq!(
        findings(&spec)?.finding(Property::Pie),
        Finding::NotApplicable
    );
    // DF_1_PIE alone (a static-pie) counts.
    spec.dynamic = Some(vec![(DT_FLAGS_1, DF_1_PIE), (0, 0)]);
    assert_eq!(findings(&spec)?.finding(Property::Pie), Finding::Present);
    Ok(())
}

#[test]
fn cet_notes_are_read_individually() -> TestResult {
    let mut spec = Spec::hardened();
    spec.note = Some(gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 1)); // IBT only
    let r = findings(&spec)?;
    assert_eq!(
        r.finding(Property::IndirectBranchTracking),
        Finding::Present
    );
    assert_eq!(r.finding(Property::CetShadowStack), Finding::Absent);
    spec.note = Some(gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 2)); // SHSTK only
    let r = findings(&spec)?;
    assert_eq!(r.finding(Property::IndirectBranchTracking), Finding::Absent);
    assert_eq!(r.finding(Property::CetShadowStack), Finding::Present);
    spec.note = None;
    let r = findings(&spec)?;
    assert_eq!(r.finding(Property::IndirectBranchTracking), Finding::Absent);
    assert_eq!(r.finding(Property::CetShadowStack), Finding::Absent);
    Ok(())
}

#[test]
fn garbled_note_is_not_inspectable_not_absent() -> TestResult {
    let mut spec = Spec::hardened();
    spec.note = Some(vec![0xff; 20]);
    let r = findings(&spec)?;
    assert_eq!(
        r.finding(Property::IndirectBranchTracking),
        Finding::NotInspectable
    );
    assert_eq!(r.finding(Property::CetShadowStack), Finding::NotInspectable);
    // The rest of the report still stands.
    assert_eq!(r.finding(Property::Nx), Finding::Present);
    Ok(())
}

/// `spec` built, with its `PT_NOTE` header turned into a `PT_GNU_PROPERTY` one.
fn with_property_segment(spec: &Spec) -> Result<Vec<u8>, String> {
    let mut bytes = build(spec)?;
    let note = find_phdr(&bytes, PT_NOTE)?;
    patch(&mut bytes, note, &PT_GNU_PROPERTY.to_le_bytes())?;
    Ok(bytes)
}

#[test]
fn aarch64_bti_counts_as_branch_tracking() -> TestResult {
    let mut spec = Spec::hardened();
    spec.machine = EM_AARCH64;
    spec.note = Some(gnu_property_note(GNU_PROPERTY_AARCH64_FEATURE_1_AND, 1));
    let r = inspect(&with_property_segment(&spec)?).map_err(|e| e.to_string())?;
    assert_eq!(r.arch(), Arch::Aarch64);
    assert_eq!(
        r.finding(Property::IndirectBranchTracking),
        Finding::Present
    );
    assert_eq!(r.finding(Property::CetShadowStack), Finding::NotApplicable);
    spec.note = Some(gnu_property_note(GNU_PROPERTY_AARCH64_FEATURE_1_AND, 2)); // PAC only
    assert_eq!(
        inspect(&with_property_segment(&spec)?)
            .map_err(|e| e.to_string())?
            .finding(Property::IndirectBranchTracking),
        Finding::Absent
    );
    Ok(())
}

#[test]
fn aarch64_bti_in_a_plain_note_segment_does_not_count() -> TestResult {
    // The kernel and the loader turn BTI on from `PT_GNU_PROPERTY` only.
    let mut spec = Spec::hardened();
    spec.machine = EM_AARCH64;
    spec.note = Some(gnu_property_note(GNU_PROPERTY_AARCH64_FEATURE_1_AND, 1));
    assert_eq!(
        findings(&spec)?.finding(Property::IndirectBranchTracking),
        Finding::Absent
    );
    Ok(())
}

#[test]
fn other_arch_has_no_cet_or_ibt() -> TestResult {
    let mut spec = Spec::variant(true, false);
    spec.machine = EM_ARM;
    let r = findings(&spec)?;
    assert_eq!(r.arch(), Arch::Arm);
    assert_eq!(r.finding(Property::CetShadowStack), Finding::NotApplicable);
    assert_eq!(
        r.finding(Property::IndirectBranchTracking),
        Finding::NotApplicable
    );
    Ok(())
}

#[test]
fn stack_protector_symbol_states() -> TestResult {
    let mut spec = Spec::hardened();
    spec.dynsyms = vec!["printf"];
    assert_eq!(
        findings(&spec)?.finding(Property::StackProtector),
        Finding::Absent
    );
    spec.dynsyms = vec!["__stack_chk_fail_local"];
    assert_eq!(
        findings(&spec)?.finding(Property::StackProtector),
        Finding::Present
    );
    // No symbol table at all: cannot tell.
    spec.dynsyms = Vec::new();
    assert_eq!(
        findings(&spec)?.finding(Property::StackProtector),
        Finding::NotInspectable
    );
    Ok(())
}

#[test]
fn embedded_debug_sections_are_reported() -> TestResult {
    let mut spec = Spec::hardened();
    spec.sections = vec![(".debug_info", SHT_PROGBITS, 0)];
    assert_eq!(
        findings(&spec)?.finding(Property::DebugInfoSeparated),
        Finding::Absent
    );
    spec.sections = vec![(".zdebug_line", SHT_PROGBITS, 0)];
    assert_eq!(
        findings(&spec)?.finding(Property::DebugInfoSeparated),
        Finding::Absent
    );
    spec.sections = vec![(".comment", SHT_PROGBITS, 0)];
    assert_eq!(
        findings(&spec)?.finding(Property::DebugInfoSeparated),
        Finding::Present
    );
    Ok(())
}

/// A name of 64 KiB that is not a stack-protector or debug name, for the work-budget tests. It
/// lives in a static, so LeakSanitizer finds it still reachable: a leaked `String` nobody points
/// to at exit is a report.
fn long_name() -> &'static str {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| "x".repeat(64 * 1024))
}

#[test]
fn sections_sharing_one_long_name_cannot_multiply_the_work() -> TestResult {
    // 2,000 section names point at one 64 KiB string: 128 MiB of scanning without a budget. With
    // it, reading names stops, and the answer is not inspectable rather than present.
    let mut spec = Spec::hardened();
    let name = long_name();
    spec.sections = std::iter::once((name, SHT_PROGBITS, 0))
        .chain(std::iter::repeat_n(("s", SHT_PROGBITS, 0), 1999))
        .collect();
    spec.shared_names = true;
    assert_eq!(
        findings(&spec)?.finding(Property::DebugInfoSeparated),
        Finding::NotInspectable
    );
    // A few sections sharing it stay within the budget.
    spec.sections.truncate(3);
    assert_eq!(
        findings(&spec)?.finding(Property::DebugInfoSeparated),
        Finding::Present
    );
    Ok(())
}

#[test]
fn symbols_sharing_one_long_name_cannot_multiply_the_work() -> TestResult {
    // 2,000 undefined dynamic symbols name one 64 KiB string. Without a budget the scan finds no
    // guard and says absent; with it, the table proves nothing.
    let mut spec = Spec::hardened();
    let name = long_name();
    spec.dynsyms = std::iter::once(name)
        .chain(std::iter::repeat_n("s", 1999))
        .collect();
    spec.shared_names = true;
    assert_eq!(
        findings(&spec)?.finding(Property::StackProtector),
        Finding::NotInspectable
    );
    spec.dynsyms.truncate(3);
    assert_eq!(
        findings(&spec)?.finding(Property::StackProtector),
        Finding::Absent
    );
    Ok(())
}

#[test]
fn overlapping_program_headers_hit_the_work_limit() -> TestResult {
    // A new program header table: the image's own headers, then 2,000 `PT_NOTE` headers that
    // each cover the whole file. Reading every one would scan it 2,000 times. (A second
    // `PT_DYNAMIC` is refused outright: `second_dynamic_segment_is_refused`.)
    let image = build(&Spec::hardened())?;
    let covered = usize_to_u64(image.len() / 16 * 16)?;
    let note = raw_phdr(PT_NOTE, PF_R, [0, 0, 0, covered, covered, 8]);
    let bytes = with_more_headers(image, &note.repeat(2000))?;
    let err = inspect(&bytes).err().ok_or("expected an error")?;
    assert_eq!(err.kind(), ErrorKind::ResourceLimit, "{err}");
    Ok(())
}

#[test]
fn static_image_without_dynamic_section() -> TestResult {
    let mut spec = Spec::hardened();
    spec.etype = ET_EXEC;
    spec.interp = false;
    spec.dynamic = None;
    spec.note = Some(abi_tag(0));
    // Such an image has PLT slots too, and nothing in its headers says where.
    let r = findings(&spec)?;
    assert_eq!(r.finding(Property::FullRelro), Finding::NotInspectable);
    assert_eq!(r.finding(Property::NoRpath), Finding::Present);
    // Nor for a program with an interpreter.
    let mut spec = Spec::hardened();
    spec.dynamic = None;
    let r = findings(&spec)?;
    assert_eq!(r.finding(Property::FullRelro), Finding::NotInspectable);
    Ok(())
}

#[test]
fn relocatable_and_core_files_are_refused() -> TestResult {
    for etype in [1_u16, 4] {
        let mut spec = Spec::hardened();
        spec.etype = etype;
        let err = inspect(&build(&spec)?).err().ok_or("accepted")?;
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
    }
    Ok(())
}

// ----- robustness -----

fn fixtures() -> Result<Vec<Vec<u8>>, String> {
    let mut with_sections = Spec::hardened();
    with_sections.sections = vec![
        (".text", SHT_PROGBITS, SHF_ALLOC),
        (".debug_info", SHT_PROGBITS, 0),
    ];
    Ok(vec![build(&Spec::hardened())?, build(&with_sections)?])
}

/// A small deterministic generator, so a failure repeats.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }
}

#[test]
fn empty_and_tiny_inputs_are_errors() {
    assert_eq!(
        inspect(&[]).err().map(|e| e.kind()),
        Some(ErrorKind::InvalidArgument)
    );
    for len in 1..64 {
        assert!(inspect(&vec![0x7f; len]).is_err());
    }
    assert_eq!(
        inspect(b"definitely not a binary").err().map(|e| e.kind()),
        Some(ErrorKind::UnsupportedFormat)
    );
}

#[test]
fn every_prefix_of_a_fixture_is_handled() -> TestResult {
    for fixture in fixtures()? {
        for len in 0..=fixture.len() {
            let result = inspect(fixture.get(..len).ok_or("range")?);
            if len < 64 {
                assert!(result.is_err(), "prefix {len}");
            }
        }
        assert!(inspect(&fixture).is_ok());
    }
    Ok(())
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3000 {
        let len = rng.below(600);
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
        // Half the time start from a plausible ELF header so the parser gets further.
        if rng.below(2) == 0 && bytes.len() > 8 {
            bytes[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        }
        let _ = inspect(&bytes);
    }
}

#[test]
fn mutated_fixtures_never_panic() -> TestResult {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for fixture in fixtures()? {
        for _ in 0..4000 {
            let mut bytes = fixture.clone();
            for _ in 0..=rng.below(4) {
                let at = rng.below(bytes.len());
                let value = rng.next().to_le_bytes()[0];
                patch(&mut bytes, at, &[value])?;
            }
            let _ = inspect(&bytes);
        }
    }
    Ok(())
}

#[test]
fn absurd_counts_and_offsets_are_errors() -> TestResult {
    let base = build(&Spec::hardened())?;

    // Program header count far beyond the file.
    let mut bytes = base.clone();
    patch(&mut bytes, 56, &0xfffe_u16.to_le_bytes())?;
    assert!(inspect(&bytes).is_err());

    // Program header table offset past the end.
    let mut bytes = base.clone();
    patch(&mut bytes, 32, &u64::MAX.to_le_bytes())?;
    assert!(inspect(&bytes).is_err());

    // Section header count and offset beyond the file.
    let mut bytes = base.clone();
    patch(&mut bytes, 40, &0x7fff_ffff_ffff_u64.to_le_bytes())?;
    patch(&mut bytes, 60, &0xffff_u16.to_le_bytes())?;
    assert!(inspect(&bytes).is_err());

    // Dynamic segment pointing outside the file, and with an absurd size.
    let dynamic = find_phdr(&base, PT_DYNAMIC)?;
    let mut bytes = base.clone();
    patch(&mut bytes, dynamic + 8, &u64::MAX.to_le_bytes())?;
    assert!(inspect(&bytes).is_err());
    let mut bytes = base.clone();
    patch(&mut bytes, dynamic + 32, &u64::MAX.to_le_bytes())?;
    assert!(inspect(&bytes).is_err());

    // Interpreter segment past the end.
    let interp = find_phdr(&base, PT_INTERP)?;
    let mut bytes = base.clone();
    patch(&mut bytes, interp + 8, &(1_u64 << 62).to_le_bytes())?;
    assert!(inspect(&bytes).is_err());

    // A bad program header entry size.
    let mut bytes = base;
    patch(&mut bytes, 54, &7_u16.to_le_bytes())?;
    assert!(inspect(&bytes).is_err());
    Ok(())
}

#[test]
fn absurd_note_segment_is_not_inspectable_not_a_panic() -> TestResult {
    let base = build(&Spec::hardened())?;
    let note = find_phdr(&base, PT_NOTE)?;
    let mut bytes = base;
    patch(&mut bytes, note + 8, &(1_u64 << 62).to_le_bytes())?;
    let outcome = inspect(&bytes);
    // Either refused, or reported as not inspectable; never Present or Absent.
    if let Ok(r) = outcome {
        assert_eq!(
            r.finding(Property::IndirectBranchTracking),
            Finding::NotInspectable
        );
    }
    Ok(())
}

// ---- Fuzz seeds -------------------------------------------------------------------------

#[path = "support/macho.rs"]
mod macho_support;
#[path = "support/pe.rs"]
mod pe_support;

/// The seed images, by file name: one hardened image per format, and an ELF image with a `NONE` PLT
/// relocation outside RELRO for each other architecture whose types are known, because the fuzzer
/// does not find its way from x86_64 to those.
fn seed_images() -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let with_none = |mut spec: Spec, machine| {
        spec.machine = machine;
        spec.more_plt_rels = vec![(0, 0)];
        build(&spec)
    };
    Ok(vec![
        ("elf-hardened", build(&Spec::hardened())?),
        (
            "elf-aarch64-none-relocation",
            with_none(Spec::hardened(), EM_AARCH64)?,
        ),
        (
            "elf-x86-none-relocation",
            with_none(Spec::variant(true, false), EM_386)?,
        ),
        (
            "elf-arm-none-relocation",
            with_none(Spec::variant(true, false), EM_ARM)?,
        ),
        (
            "pe-hardened",
            pe_support::build(&pe_support::PeSpec::hardened())?,
        ),
        (
            "macho-hardened",
            macho_support::build(&macho_support::MachoSpec::hardened())?,
        ),
    ])
}

fn seed_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/artefact_inspect")
}

/// Regenerates the committed fuzz seeds for the `artefact_inspect` target from the synthetic
/// image builders. Run it with
/// `cargo test -p ucslabs-asr-inspect --test elf -- --ignored write_fuzz_seeds`, and commit the files.
#[test]
#[ignore = "writes files into fuzz/corpus/artefact_inspect; run on purpose to regenerate"]
fn write_fuzz_seeds() -> TestResult {
    let dir = seed_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for (name, bytes) in seed_images()? {
        std::fs::write(dir.join(name), bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[test]
fn committed_fuzz_seeds_are_current_and_hardened() -> TestResult {
    let other_elf: &[Property] = &[
        Property::Pie,
        Property::Nx,
        Property::WxSegmentsAbsent,
        Property::FullRelro,
        Property::StackProtector,
        Property::NoRpath,
        Property::DebugInfoSeparated,
    ];
    let expected_present: [(&str, Format, &[Property]); 6] = [
        ("elf-aarch64-none-relocation", Format::Elf, other_elf),
        ("elf-x86-none-relocation", Format::Elf, other_elf),
        ("elf-arm-none-relocation", Format::Elf, other_elf),
        (
            "elf-hardened",
            Format::Elf,
            &[
                Property::Pie,
                Property::Nx,
                Property::WxSegmentsAbsent,
                Property::FullRelro,
                Property::StackProtector,
                Property::CetShadowStack,
                Property::IndirectBranchTracking,
                Property::NoRpath,
                Property::DebugInfoSeparated,
            ],
        ),
        (
            "pe-hardened",
            Format::Pe,
            &[
                Property::Pie,
                Property::Nx,
                Property::WxSegmentsAbsent,
                Property::StackProtector,
                Property::HighEntropyAslr,
                Property::ControlFlowGuard,
                Property::CetShadowStack,
                Property::DebugInfoSeparated,
                Property::CodeSignatureBlobPresent,
            ],
        ),
        (
            "macho-hardened",
            Format::MachO,
            &[
                Property::Pie,
                Property::Nx,
                Property::WxSegmentsAbsent,
                Property::StackProtector,
                Property::DebugInfoSeparated,
                Property::CodeSignatureBlobPresent,
            ],
        ),
    ];
    let built = seed_images()?;
    assert_eq!(built.len(), expected_present.len(), "a seed is not checked");
    for (name, format, present) in expected_present {
        let committed = std::fs::read(seed_dir().join(name))
            .map_err(|e| format!("{name}: {e} (regenerate with write_fuzz_seeds)"))?;
        assert!(
            committed.len() < 8192,
            "{name} is {} bytes",
            committed.len()
        );
        let current = built
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, b)| b)
            .ok_or("missing builder")?;
        assert_eq!(&committed, current, "{name} is stale; regenerate it");
        let report = inspect(&committed).map_err(|e| format!("{name}: {e}"))?;
        assert_eq!(report.format(), format, "{name}");
        for property in present {
            assert_eq!(
                report.finding(*property),
                Finding::Present,
                "{name} {property}"
            );
        }
    }
    Ok(())
}

// ---- Text relocations, imported canary, ELF32 and big-endian --------------------------------

#[test]
fn text_relocations_break_wx_segments_absent() -> TestResult {
    let wx = |spec: &Spec| -> Result<Finding, String> {
        Ok(findings(spec)?.finding(Property::WxSegmentsAbsent))
    };
    assert_eq!(wx(&Spec::hardened())?, Finding::Present);

    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![(DT_TEXTREL, 0), (0, 0)]);
    assert_eq!(wx(&spec)?, Finding::Absent);

    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW | DF_TEXTREL), (0, 0)]);
    assert_eq!(wx(&spec)?, Finding::Absent);

    // DT_TEXTREL after DT_NULL is not part of the dynamic section.
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![(0, 0), (DT_TEXTREL, 0)]);
    assert_eq!(wx(&spec)?, Finding::Present);
    Ok(())
}

#[test]
fn only_an_imported_canary_handler_counts() -> TestResult {
    let stack = |spec: &Spec| -> Result<Finding, String> {
        Ok(findings(spec)?.finding(Property::StackProtector))
    };
    // Defined here (a C library's own handler): says nothing about this image's code.
    let mut spec = Spec::hardened();
    spec.dynsyms = Vec::new();
    spec.defined_dynsyms = vec!["__stack_chk_fail", "__stack_chk_fail_local"];
    assert_eq!(stack(&spec)?, Finding::Absent);
    // Defined and imported: the import counts.
    spec.dynsyms = vec!["__stack_chk_fail"];
    assert_eq!(stack(&spec)?, Finding::Present);
    Ok(())
}

fn variants() -> [(bool, bool); 3] {
    [(true, false), (false, true), (true, true)]
}

#[test]
fn elf32_and_big_endian_images_get_the_same_verdicts() -> TestResult {
    for (class32, big) in variants() {
        let label = format!("class32={class32} big={big}");
        let spec = Spec::variant(class32, big);
        let report = findings(&spec)?;
        assert_eq!(report.format(), Format::Elf, "{label}");
        assert_eq!(
            report.arch(),
            if class32 { Arch::X86 } else { Arch::X86_64 },
            "{label}"
        );
        for property in [
            Property::Pie,
            Property::Nx,
            Property::WxSegmentsAbsent,
            Property::FullRelro,
            Property::StackProtector,
            Property::CetShadowStack,
            Property::IndirectBranchTracking,
            Property::NoRpath,
            Property::DebugInfoSeparated,
        ] {
            assert_eq!(
                report.finding(property),
                Finding::Present,
                "{label} {property}"
            );
        }

        let absent = |edit: &dyn Fn(&mut Spec), property: Property| -> TestResult {
            let mut spec = Spec::variant(class32, big);
            edit(&mut spec);
            let got = findings(&spec)?.finding(property);
            assert_eq!(got, Finding::Absent, "{label} {property}");
            Ok(())
        };
        absent(&|s| s.relro = false, Property::FullRelro)?;
        absent(&|s| s.stack = Some(PF_R | PF_W | PF_X), Property::Nx)?;
        absent(
            &|s| s.loads = vec![PF_R | PF_W | PF_X],
            Property::WxSegmentsAbsent,
        )?;
        absent(&|s| s.dynsyms = vec!["printf"], Property::StackProtector)?;
        absent(
            &|s| s.dynamic = Some(vec![(DT_RUNPATH, 1), (0, 0)]),
            Property::NoRpath,
        )?;
        absent(
            &|s| s.dynamic = Some(vec![(DT_TEXTREL, 0), (0, 0)]),
            Property::WxSegmentsAbsent,
        )?;
        absent(
            &|s| s.sections = vec![(".debug_info", SHT_PROGBITS, 0)],
            Property::DebugInfoSeparated,
        )?;
        absent(
            &|s| {
                s.note = Some(gnu_property_note_for(
                    class32,
                    big,
                    GNU_PROPERTY_X86_FEATURE_1_AND,
                    1,
                ));
            },
            Property::CetShadowStack,
        )?;
    }
    Ok(())
}

#[test]
fn elf32_and_big_endian_pie_rules() -> TestResult {
    for (class32, big) in variants() {
        let mut spec = Spec::variant(class32, big);
        spec.etype = ET_EXEC;
        assert_eq!(
            findings(&spec)?.finding(Property::Pie),
            Finding::Absent,
            "class32={class32} big={big}"
        );
    }
    Ok(())
}

#[test]
fn damaged_elf32_and_big_endian_images_never_panic() -> TestResult {
    for (class32, big) in variants() {
        let bytes = build(&Spec::variant(class32, big))?;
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
    }
    Ok(())
}

// ---- The loader's view: dynamic section and notes at their addresses, RELRO coverage --------

/// Offsets of fields in the ELF64 header.
const E_PHOFF: usize = 32;
const E_PHNUM: usize = 56;
/// The size of an ELF64 program header, and offsets of fields in it.
const PH_SIZE: usize = 56;
const PH_OFFSET: usize = 8;
const PH_VADDR: usize = 16;
const PH_FILESZ: usize = 32;
const PH_MEMSZ: usize = 40;
const PH_ALIGN: usize = 48;

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("overflow")?;
    Ok(u32::from_le_bytes(
        bytes
            .get(at..end)
            .ok_or("short")?
            .try_into()
            .map_err(|_| "short")?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, String> {
    let end = at.checked_add(8).ok_or("overflow")?;
    Ok(u64::from_le_bytes(
        bytes
            .get(at..end)
            .ok_or("short")?
            .try_into()
            .map_err(|_| "short")?,
    ))
}

fn to_usize(v: u64) -> Result<usize, String> {
    usize::try_from(v).map_err(|_| "overflow".to_owned())
}

/// The file offset of the value of the first `tag` entry in an ELF64 LE image's dynamic section.
fn dynamic_value_at(bytes: &[u8], tag: i64) -> Result<usize, String> {
    let ph = find_phdr(bytes, PT_DYNAMIC)?;
    let offset = to_usize(u64_at(bytes, ph + PH_OFFSET)?)?;
    let size = to_usize(u64_at(bytes, ph + PH_FILESZ)?)?;
    let tag = u64::try_from(tag).map_err(|_| "tag")?;
    for at in (offset..offset + size).step_by(16) {
        if u64_at(bytes, at)? == tag {
            return Ok(at + 8);
        }
    }
    Err("no such dynamic entry".to_owned())
}

/// Dynamic entries as ELF64 LE bytes.
fn dynamic_bytes(entries: &[(i64, u64)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (tag, value) in entries {
        out.extend_from_slice(&u64::try_from(*tag).map_err(|_| "tag")?.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
    Ok(out)
}

/// The hardened image's dynamic entries without immediate binding, with a run path and a text
/// relocation: lazy binding, a writable GOT and writable text at run time.
fn lazy_runpath_textrel() -> Spec {
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![
        (DT_FLAGS_1, DF_1_PIE),
        (DT_RUNPATH, 1),
        (DT_TEXTREL, 0),
        (0, 0),
    ]);
    spec
}

/// The image is refused, or none of `properties` is Present.
fn not_present(bytes: &[u8], properties: &[Property]) -> TestResult {
    if let Ok(report) = inspect(bytes) {
        for property in properties {
            assert_ne!(report.finding(*property), Finding::Present, "{property}");
        }
    }
    Ok(())
}

#[test]
fn load_whose_file_bytes_outrun_its_memory_is_refused() -> TestResult {
    // A shared library with three loads: A (text) maps the file from offset 0, B is mapped next
    // and C holds the data. A decoy dynamic section that binds now and has no RUNPATH sits at a
    // page P, where A maps it, and `PT_DYNAMIC` points at it. B's memory ends at P, but its file
    // bytes run one page further, so ld.so maps them over A's page at P: the dynamic section it
    // reads there has RUNPATH.
    let spec = Spec {
        loads: vec![PF_R | PF_X, PF_R, PF_R | PF_W],
        interp: false,
        ..Spec::hardened()
    };
    let mut bytes = build(&spec)?;
    let plain = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(plain.finding(Property::NoRpath), Finding::Present);

    let page = 0x1000_usize;
    // One page of padding first, so that B maps nothing over the program headers.
    bytes.resize(bytes.len().next_multiple_of(page) + page, 0);
    let decoy_at = bytes.len();
    let decoy = dynamic_bytes(&[(DT_FLAGS, DF_BIND_NOW), (DT_FLAGS_1, DF_1_NOW), (0, 0)])?;
    bytes.extend_from_slice(&decoy);
    bytes.resize(decoy_at + page, 0);
    let real_at = bytes.len();
    let real = dynamic_bytes(&[(DT_RUNPATH, 1), (0, 0)])?;
    bytes.extend_from_slice(&real);
    let to_u64 = |n: usize| u64::try_from(n).map_err(|_| "overflow".to_owned());
    let (p, r) = (to_u64(decoy_at)?, to_u64(real_at)?);

    let dynamic = find_phdr(&bytes, PT_DYNAMIC)?;
    patch(&mut bytes, dynamic + PH_OFFSET, &p.to_le_bytes())?;
    patch(&mut bytes, dynamic + PH_VADDR, &p.to_le_bytes())?;
    patch(
        &mut bytes,
        dynamic + PH_FILESZ,
        &to_u64(decoy.len())?.to_le_bytes(),
    )?;
    patch(
        &mut bytes,
        dynamic + PH_MEMSZ,
        &to_u64(decoy.len())?.to_le_bytes(),
    )?;
    let loads = phdrs_of(&bytes, PT_LOAD)?;
    let (a, b) = (*loads.first().ok_or("no A")?, *loads.get(1).ok_or("no B")?);
    let len = to_u64(bytes.len())?;
    patch(&mut bytes, a + PH_FILESZ, &len.to_le_bytes())?;
    patch(&mut bytes, a + PH_MEMSZ, &len.to_le_bytes())?;
    let b_filesz = to_u64(page + real.len())?;
    patch(&mut bytes, b + PH_OFFSET, &(r - 0x1000).to_le_bytes())?;
    patch(&mut bytes, b + PH_VADDR, &(p - 0x1000).to_le_bytes())?;
    patch(&mut bytes, b + PH_FILESZ, &b_filesz.to_le_bytes())?;
    patch(&mut bytes, b + PH_MEMSZ, &8_u64.to_le_bytes())?;

    let err = inspect(&bytes)
        .err()
        .ok_or("decoy under B's file bytes accepted")?;
    assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{err}");
    assert!(
        err.to_string().contains("more file bytes than memory"),
        "{err}"
    );
    not_present(&bytes, &[Property::FullRelro, Property::NoRpath])?;

    // B's memory raised to its file size reaches P, over A's pages.
    patch(&mut bytes, b + PH_MEMSZ, &b_filesz.to_le_bytes())?;
    refused(&bytes, ErrorKind::InvalidArgument, SHARED_PAGE)
}

#[test]
fn dynamic_array_read_away_from_its_address_is_refused() -> TestResult {
    // The real dynamic section (at `p_vaddr`) binds lazily and has RUNPATH and TEXTREL. A decoy
    // copy that says BIND_NOW, with neither, is appended past every segment's file range, and
    // only `p_offset` points at it.
    let mut bytes = build(&lazy_runpath_textrel())?;
    let lazy = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(lazy.finding(Property::FullRelro), Finding::Absent);
    assert_eq!(lazy.finding(Property::NoRpath), Finding::Absent);
    assert_eq!(lazy.finding(Property::WxSegmentsAbsent), Finding::Absent);

    let ph = find_phdr(&bytes, PT_DYNAMIC)?;
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
    let decoy = u64::try_from(bytes.len()).map_err(|_| "overflow")?;
    let pltgot = u64_at(&bytes, dynamic_value_at(&bytes, DT_PLTGOT)?)?;
    let jmprel = u64_at(&bytes, dynamic_value_at(&bytes, DT_JMPREL)?)?;
    let entries = dynamic_bytes(&[
        (DT_PLTGOT, pltgot),
        (DT_JMPREL, jmprel),
        (DT_PLTRELSZ, 24),
        (DT_PLTREL, 7),
        (DT_FLAGS, DF_BIND_NOW),
        (DT_FLAGS_1, DF_1_NOW | DF_1_PIE),
        (0, 0),
    ])?;
    let size = u64::try_from(entries.len()).map_err(|_| "overflow")?;
    bytes.extend_from_slice(&entries);
    patch(&mut bytes, ph + PH_OFFSET, &decoy.to_le_bytes())?;
    patch(&mut bytes, ph + PH_FILESZ, &size.to_le_bytes())?;
    patch(&mut bytes, ph + PH_MEMSZ, &size.to_le_bytes())?;

    let err = inspect(&bytes)
        .err()
        .ok_or("decoy dynamic section accepted")?;
    assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{err}");
    not_present(
        &bytes,
        &[
            Property::FullRelro,
            Property::NoRpath,
            Property::WxSegmentsAbsent,
        ],
    )
}

#[test]
fn dynamic_array_in_unmapped_bytes_is_refused() -> TestResult {
    // `p_offset` and `p_vaddr` agree, but no `PT_LOAD` maps the address from the file.
    let mut bytes = build(&Spec::hardened())?;
    let ph = find_phdr(&bytes, PT_DYNAMIC)?;
    let vaddr = u64_at(&bytes, ph + PH_VADDR)?;
    patch(
        &mut bytes,
        ph + PH_VADDR,
        &(vaddr + LOAD_MEMSZ).to_le_bytes(),
    )?;
    let err = inspect(&bytes)
        .err()
        .ok_or("unmapped dynamic section accepted")?;
    assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{err}");
    Ok(())
}

#[test]
fn second_dynamic_segment_is_refused() -> TestResult {
    // The real dynamic section binds lazily. A second `PT_DYNAMIC`, over mapped bytes that read as
    // a BIND_NOW dynamic array, would have been ORed in.
    let mut spec = lazy_runpath_textrel();
    spec.note = Some(dynamic_bytes(&[
        (DT_FLAGS, DF_BIND_NOW),
        (DT_FLAGS_1, DF_1_NOW | DF_1_PIE),
        (0, 0),
    ])?);
    let mut bytes = build(&spec)?;
    let note = find_phdr(&bytes, PT_NOTE)?;
    patch(&mut bytes, note, &PT_DYNAMIC.to_le_bytes())?;
    let err = inspect(&bytes)
        .err()
        .ok_or("two dynamic segments accepted")?;
    assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{err}");
    not_present(&bytes, &[Property::FullRelro])?;

    // Two identical, consistent dynamic segments are refused too: the loader uses one.
    let mut bytes = build(&Spec::hardened())?;
    let dynamic = find_phdr(&bytes, PT_DYNAMIC)?;
    let copy = bytes.get(dynamic..dynamic + 56).ok_or("short")?.to_vec();
    let note = find_phdr(&bytes, PT_NOTE)?;
    patch(&mut bytes, note, &copy)?;
    assert!(inspect(&bytes).is_err());
    Ok(())
}

#[test]
fn the_loader_keeps_the_last_flags_entry() -> TestResult {
    let full = |dynamic: Vec<(i64, u64)>| -> Result<Finding, String> {
        let mut spec = Spec::hardened();
        spec.dynamic = Some(dynamic);
        Ok(findings(&spec)?.finding(Property::FullRelro))
    };
    // A BIND_NOW the loader overwrites with a later entry of the same tag does not count.
    assert_eq!(
        full(vec![(DT_FLAGS, DF_BIND_NOW), (DT_FLAGS, 0), (0, 0)])?,
        Finding::Absent
    );
    assert_eq!(
        full(vec![(DT_FLAGS_1, DF_1_NOW), (DT_FLAGS_1, DF_1_PIE), (0, 0)])?,
        Finding::Absent
    );
    assert_eq!(
        full(vec![(DT_FLAGS, 0), (DT_FLAGS, DF_BIND_NOW), (0, 0)])?,
        Finding::Present
    );
    // A text relocation flag counts against the image in any entry.
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![
        (DT_FLAGS, DF_TEXTREL),
        (DT_FLAGS, DF_BIND_NOW),
        (0, 0),
    ]);
    assert_eq!(
        findings(&spec)?.finding(Property::WxSegmentsAbsent),
        Finding::Absent
    );
    Ok(())
}

#[test]
fn note_read_away_from_its_address_is_not_inspectable() -> TestResult {
    // The mapped note says IBT only. A decoy that also says SHSTK is appended past every segment,
    // and only `p_offset` points at it.
    let mut spec = Spec::hardened();
    spec.note = Some(gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 1));
    let mut bytes = build(&spec)?;
    let ph = find_phdr(&bytes, PT_NOTE)?;
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
    let decoy = u64::try_from(bytes.len()).map_err(|_| "overflow")?;
    bytes.extend_from_slice(&gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 3));
    patch(&mut bytes, ph + PH_OFFSET, &decoy.to_le_bytes())?;
    let r = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(r.finding(Property::CetShadowStack), Finding::NotInspectable);
    assert_eq!(
        r.finding(Property::IndirectBranchTracking),
        Finding::NotInspectable
    );
    Ok(())
}

#[test]
fn gnu_property_segment_is_read_too() -> TestResult {
    // `PT_NOTE` covers a note that says SHSTK and IBT; `PT_GNU_PROPERTY`, which the kernel reads,
    // covers one that says IBT only. Both count, so shadow stacks are absent.
    let full = gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 3);
    let ibt = gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 1);
    let mut spec = Spec::hardened();
    spec.note = Some([full.clone(), ibt.clone()].concat());
    let mut bytes = build(&spec)?;
    let note = find_phdr(&bytes, PT_NOTE)?;
    let start = u64_at(&bytes, note + PH_OFFSET)?;
    let first = u64::try_from(full.len()).map_err(|_| "overflow")?;
    let second = u64::try_from(ibt.len()).map_err(|_| "overflow")?;
    patch(&mut bytes, note + PH_FILESZ, &first.to_le_bytes())?;
    patch(&mut bytes, note + PH_MEMSZ, &first.to_le_bytes())?;
    assert_eq!(
        inspect(&bytes)
            .map_err(|e| e.to_string())?
            .finding(Property::CetShadowStack),
        Finding::Present
    );
    let property = find_phdr(&bytes, PT_GNU_STACK)?;
    patch(&mut bytes, property, &PT_GNU_PROPERTY.to_le_bytes())?;
    for (field, value) in [
        (PH_OFFSET, start + first),
        (PH_VADDR, start + first),
        (PH_FILESZ, second),
        (PH_MEMSZ, second),
        (PH_ALIGN, 8),
    ] {
        patch(&mut bytes, property + field, &value.to_le_bytes())?;
    }
    let r = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(r.finding(Property::CetShadowStack), Finding::Absent);
    assert_eq!(
        r.finding(Property::IndirectBranchTracking),
        Finding::Present
    );
    Ok(())
}

/// The hardened image with its RELRO header moved to `vaddr`, `memsz`.
fn relro_at(spec: &Spec, vaddr: u64, memsz: u64) -> Result<Finding, String> {
    let mut bytes = build(spec)?;
    let ph = find_phdr(&bytes, PT_GNU_RELRO)?;
    patch(&mut bytes, ph + PH_VADDR, &vaddr.to_le_bytes())?;
    patch(&mut bytes, ph + PH_MEMSZ, &memsz.to_le_bytes())?;
    Ok(inspect(&bytes)
        .map_err(|e| e.to_string())?
        .finding(Property::FullRelro))
}

#[test]
fn relro_that_protects_no_whole_page_is_not_full() -> TestResult {
    let spec = Spec::hardened();
    assert_eq!(relro_at(&spec, DATA_BASE, RELRO_SIZE)?, Finding::Present);
    // Empty, a few bytes, or a page less one byte: the loader protects nothing.
    for memsz in [0, 8, 0x24, 0xfff] {
        assert_eq!(
            relro_at(&spec, DATA_BASE, memsz)?,
            Finding::Absent,
            "{memsz}"
        );
    }
    // The loader rounds the start down too: a range from inside one page to inside the next
    // protects the first.
    assert_eq!(
        relro_at(&spec, DATA_BASE + 0x800, 0x1000)?,
        Finding::Present
    );
    assert_eq!(relro_at(&spec, DATA_BASE + 0x800, 0x700)?, Finding::Absent);
    Ok(())
}

#[test]
fn relro_that_misses_the_got_or_the_dynamic_section_is_not_full() -> TestResult {
    let spec = Spec::hardened();
    // A whole writable page, but past the dynamic section and the GOT.
    assert_eq!(
        relro_at(&spec, DATA_BASE + RELRO_SIZE, RELRO_SIZE)?,
        Finding::Absent
    );
    // A whole page of the read-only, executable segment.
    assert_eq!(relro_at(&spec, 0, RELRO_SIZE)?, Finding::Absent);
    // Past the end of every segment.
    assert_eq!(
        relro_at(&spec, DATA_BASE + LOAD_MEMSZ, RELRO_SIZE)?,
        Finding::Absent
    );
    // A static image needs a real range too.
    let mut spec = Spec::hardened();
    spec.etype = ET_EXEC;
    spec.interp = false;
    spec.dynamic = None;
    spec.note = Some(abi_tag(0));
    assert_eq!(
        relro_at(&spec, DATA_BASE, RELRO_SIZE)?,
        Finding::NotInspectable
    );
    assert_eq!(relro_at(&spec, DATA_BASE, 8)?, Finding::Absent);
    assert_eq!(relro_at(&spec, 0, RELRO_SIZE)?, Finding::Absent);
    Ok(())
}

#[test]
fn got_and_plt_slots_outside_relro_are_not_full() -> TestResult {
    let base = build(&Spec::hardened())?;
    // Past the RELRO range, still in the writable segment.
    let outside = DATA_BASE + RELRO_SIZE + 0x100;

    let mut bytes = base.clone();
    patch(
        &mut bytes,
        dynamic_value_at(&base, DT_PLTGOT)?,
        &outside.to_le_bytes(),
    )?;
    let r = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(r.finding(Property::FullRelro), Finding::Absent);

    // The PLT relocation's slot.
    let jmprel = u64_at(&base, dynamic_value_at(&base, DT_JMPREL)?)?;
    let mut bytes = base;
    patch(
        &mut bytes,
        to_usize(jmprel - DATA_BASE)?,
        &outside.to_le_bytes(),
    )?;
    let r = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(r.finding(Property::FullRelro), Finding::Absent);
    Ok(())
}

/// The hardened image for each architecture whose relocation types are known, ELF64 with `RELA` and
/// ELF32 with `REL` entries, and one big-endian.
fn known_machines() -> Vec<(&'static str, Spec)> {
    let machine = |mut spec: Spec, machine| {
        spec.machine = machine;
        spec
    };
    vec![
        ("x86_64", Spec::hardened()),
        ("x86_64 big-endian", Spec::variant(false, true)),
        ("aarch64", machine(Spec::hardened(), EM_AARCH64)),
        ("x86", Spec::variant(true, false)),
        ("arm", machine(Spec::variant(true, false), EM_ARM)),
    ]
}

/// The `full-relro` of `spec` with one more PLT relocation.
fn full_relro_with(spec: &Spec, r_offset: u64, r_info: u64) -> Result<Finding, String> {
    let mut spec = spec.clone();
    spec.more_plt_rels = vec![(r_offset, r_info)];
    Ok(findings(&spec)?.finding(Property::FullRelro))
}

/// Address 0, which no RELRO range here covers, and one past the range in the writable segment.
const OUTSIDE_RELRO: [u64; 2] = [0, DATA_BASE + RELRO_SIZE + 0x100];

#[test]
fn a_plt_relocation_that_writes_nothing_has_no_slot_to_cover() -> TestResult {
    // GNU ld 2.44 leaves such an entry, all zeros, in some static position-independent programs.
    for (name, spec) in known_machines() {
        for at in OUTSIDE_RELRO {
            assert_eq!(
                full_relro_with(&spec, at, 0)?,
                Finding::Present,
                "{name} {at:#x}"
            );
        }
        // The type alone decides: here the entry names symbol 1.
        let symbol = if spec.class32 { 1 << 8 } else { 1 << 32 };
        assert_eq!(
            full_relro_with(&spec, 0, symbol)?,
            Finding::Present,
            "{name}"
        );
        // It excuses itself only, not a real slot beside it.
        let mut both = spec.clone();
        both.more_plt_rels = vec![(0, 0), (DATA_BASE + RELRO_SIZE, 7), (0, 0)];
        assert_eq!(
            findings(&both)?.finding(Property::FullRelro),
            Finding::Absent,
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn every_other_plt_relocation_outside_relro_is_not_full() -> TestResult {
    for (name, spec) in known_machines() {
        // JUMP_SLOT and IRELATIVE of each architecture, then types no ABI defines, or that differ
        // from NONE in one bit only: what they write is not known, so they count as slots.
        let mut types = vec![7, 22, 37, 42, 160, 1026, 1032, 1, 0x80, 0xff];
        if spec.class32 {
            types.retain(|kind| *kind <= 0xff); // the type is one byte in ELF32
        } else {
            // 256 is aarch64's withdrawn number for NONE: only 0 is certain to be skipped.
            types.extend([0x100, 0x1_0000, 0x8000_0000, 0xffff_ffff]);
        }
        for kind in types {
            for at in OUTSIDE_RELRO {
                assert_eq!(
                    full_relro_with(&spec, at, kind)?,
                    Finding::Absent,
                    "{name} type {kind:#x} at {at:#x}"
                );
            }
            // Inside the range the type does not matter.
            assert_eq!(
                full_relro_with(&spec, DATA_BASE, kind)?,
                Finding::Present,
                "{name} type {kind:#x}"
            );
        }
    }
    // An architecture whose types are not known here is not inspectable, whatever the entry's type:
    // that is decided before the type is read.
    let mut spec = Spec::hardened();
    spec.machine = 243; // RISC-V
    for kind in [0, 7] {
        assert_eq!(full_relro_with(&spec, 0, kind)?, Finding::NotInspectable);
    }
    Ok(())
}

#[test]
fn a_tls_descriptor_outside_relro_by_one_word_is_not_full() -> TestResult {
    let end = DATA_BASE + RELRO_SIZE;
    for (name, spec) in known_machines() {
        // Each architecture's own number for the type, and its word.
        let (descriptor, word) = match spec.machine {
            EM_X86_64 => (36, 8),
            EM_AARCH64 => (1031, 8),
            EM_386 => (41, 4),
            EM_ARM => (13, 4),
            other => return Err(format!("no descriptor type for machine {other}")),
        };
        for (at, expected) in [
            (DATA_BASE, Finding::Present),
            (end - 2 * word, Finding::Present), // ends exactly at the end of the range
            (end - word, Finding::Absent),      // its second word is past it
            (end, Finding::Absent),
            (DATA_BASE - word, Finding::Absent), // its first word is before the range
        ] {
            assert_eq!(
                full_relro_with(&spec, at, descriptor)?,
                expected,
                "{name} at {at:#x}"
            );
        }
        // Any other type writes one word, another architecture's descriptor type included.
        for kind in [7, 13, 36, 41, 1031] {
            if kind == descriptor || (spec.class32 && kind > 0xff) {
                continue; // the type is one byte in ELF32
            }
            assert_eq!(
                full_relro_with(&spec, end - word, kind)?,
                Finding::Present,
                "{name} type {kind}"
            );
        }
    }
    Ok(())
}

#[test]
fn unreadable_plt_relocations_are_not_inspectable() -> TestResult {
    let base = build(&Spec::hardened())?;
    let jmprel = u64_at(&base, dynamic_value_at(&base, DT_JMPREL)?)?;
    for (tag, value) in [
        (DT_PLTREL, 99),                     // neither REL nor RELA
        (DT_PLTRELSZ, 23),                   // not a whole number of entries
        (DT_JMPREL, DATA_BASE + LOAD_MEMSZ), // not mapped from the file
        (DT_JMPREL, jmprel + 0x8000),        // in the segment's zero-filled part
    ] {
        let mut bytes = base.clone();
        patch(
            &mut bytes,
            dynamic_value_at(&base, tag)?,
            &value.to_le_bytes(),
        )?;
        let r = inspect(&bytes).map_err(|e| e.to_string())?;
        assert_eq!(
            r.finding(Property::FullRelro),
            Finding::NotInspectable,
            "{tag} {value:#x}"
        );
    }
    // A second DT_JMPREL, which the loader would take instead.
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![
        (DT_JMPREL, DATA_BASE + RELRO_SIZE),
        (DT_FLAGS, DF_BIND_NOW),
        (0, 0),
    ]);
    assert_eq!(
        findings(&spec)?.finding(Property::FullRelro),
        Finding::NotInspectable
    );
    Ok(())
}

#[test]
fn two_relro_headers_are_not_inspectable() -> TestResult {
    let mut bytes = build(&Spec::hardened())?;
    let relro = find_phdr(&bytes, PT_GNU_RELRO)?;
    let copy = bytes.get(relro..relro + 56).ok_or("short")?.to_vec();
    let stack = find_phdr(&bytes, PT_GNU_STACK)?;
    patch(&mut bytes, stack, &copy)?;
    let r = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(r.finding(Property::FullRelro), Finding::NotInspectable);
    Ok(())
}

#[test]
fn relro_is_rounded_to_the_largest_page_of_the_architecture() -> TestResult {
    // One 4 KiB page covering the dynamic section and the GOT: whole on x86_64, whose pages are
    // 4 KiB, but less than one page of a 64 KiB-page aarch64 kernel.
    let x86 = Spec::hardened();
    let mut arm = Spec::hardened();
    arm.machine = EM_AARCH64;
    arm.note = Some(gnu_property_note(GNU_PROPERTY_AARCH64_FEATURE_1_AND, 1));
    assert_eq!(relro_at(&x86, DATA_BASE, 0x1000)?, Finding::Present);
    assert_eq!(relro_at(&arm, DATA_BASE, 0x1000)?, Finding::Absent);
    assert_eq!(relro_at(&arm, DATA_BASE, RELRO_SIZE)?, Finding::Present);
    Ok(())
}

#[test]
fn many_note_headers_over_many_load_headers_hit_the_work_limit() -> TestResult {
    // A new program header table: the image's own headers, then 1,000 more `PT_LOAD` headers and
    // 1,000 empty `PT_NOTE` headers. Each note is looked up in the loader's view, which reads every
    // `PT_LOAD`: without a charge for that, the work is the product of the two counts.
    let empty = [0, 0x80_0000, 0x80_0000, 0, 0, 8];
    let extra = [
        (0..1000)
            .map(|i| 0x80_0000 + 0x1000 * i)
            .flat_map(|at| raw_phdr(PT_LOAD, PF_R, [0, at, at, 0, 0x1000, 0x1000]))
            .collect(),
        raw_phdr(PT_NOTE, PF_R, empty).repeat(1000),
    ]
    .concat();
    let bytes = with_more_headers(build(&Spec::hardened())?, &extra)?;
    let err = inspect(&bytes).err().ok_or("expected an error")?;
    assert_eq!(err.kind(), ErrorKind::ResourceLimit, "{err}");
    Ok(())
}

#[test]
fn relro_start_is_rounded_by_the_smallest_page() -> TestResult {
    // The loader rounds the start down by the page of the kernel it runs on: 4 KiB on a 4 KiB-page
    // aarch64 kernel. A RELRO range that starts one 4 KiB page past the dynamic section and the GOT
    // leaves them writable there, though rounding by 64 KiB would reach back over them.
    let mut arm = Spec::hardened();
    arm.machine = EM_AARCH64;
    let x86 = Spec::hardened();
    for spec in [&arm, &x86] {
        assert_eq!(
            relro_at(spec, DATA_BASE + 0x1000, RELRO_SIZE)?,
            Finding::Absent
        );
        // A start inside the first 4 KiB page is rounded down to it.
        assert_eq!(
            relro_at(spec, DATA_BASE + 0x800, RELRO_SIZE)?,
            Finding::Present
        );
    }
    Ok(())
}

#[test]
fn dynamic_array_without_dt_null_is_refused() -> TestResult {
    // The segment ends after BIND_NOW, with no DT_NULL. The loader reads on, from the same mapped
    // bytes, into entries that bind lazily and add a run path and a text relocation.
    let mut spec = Spec::hardened();
    spec.dynamic = Some(vec![
        (DT_FLAGS, DF_BIND_NOW),
        (DT_FLAGS, 0),
        (DT_RUNPATH, 1),
        (DT_TEXTREL, 0),
        (0, 0),
    ]);
    let mut bytes = build(&spec)?;
    let ph = find_phdr(&bytes, PT_DYNAMIC)?;
    let first_flags = dynamic_value_at(&bytes, DT_FLAGS)?;
    let start = to_usize(u64_at(&bytes, ph + PH_OFFSET)?)?;
    let size = usize_to_u64(first_flags + 8 - start)?;
    patch(&mut bytes, ph + PH_FILESZ, &size.to_le_bytes())?;
    patch(&mut bytes, ph + PH_MEMSZ, &size.to_le_bytes())?;
    let err = inspect(&bytes)
        .err()
        .ok_or("dynamic array without DT_NULL accepted")?;
    assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{err}");
    not_present(
        &bytes,
        &[
            Property::FullRelro,
            Property::NoRpath,
            Property::WxSegmentsAbsent,
        ],
    )?;
    // An empty dynamic array has no DT_NULL either.
    let mut spec = Spec::hardened();
    spec.got = false;
    spec.dynamic = Some(Vec::new());
    assert!(findings(&spec).is_err());
    Ok(())
}

#[test]
fn plt_relocations_larger_than_the_file_are_not_inspectable() -> TestResult {
    // The one segment's header claims 4 GiB of file bytes, and DT_PLTRELSZ claims a table of
    // nearly that: it is no evidence, and not a reason to fail the whole image.
    let mut spec = Spec::hardened();
    spec.loads = vec![PF_R | PF_W];
    let mut bytes = build(&spec)?;
    let data = find_phdr(&bytes, PT_LOAD)?;
    for field in [PH_FILESZ, PH_MEMSZ] {
        patch(&mut bytes, data + field, &(1u64 << 32).to_le_bytes())?;
    }
    let size = dynamic_value_at(&bytes, DT_PLTRELSZ)?;
    patch(&mut bytes, size, &(24u64 << 26).to_le_bytes())?;
    let r = inspect(&bytes).map_err(|e| e.to_string())?;
    assert_eq!(r.finding(Property::FullRelro), Finding::NotInspectable);
    Ok(())
}

/// Every read of segment contents in `src/elf.rs`, by the call that makes it, how often it appears
/// there, and the tests that hold it to the loader's view. A new read is a new row here.
const SEGMENT_READS: [(&str, usize, &str); 4] = [
    // The kernel reads the interpreter's path at its file offset, so that is right here.
    (
        ".interpreter(endian, data)",
        1,
        "PT_INTERP, at its file offset",
    ),
    (
        ".dynamic(endian, data)",
        1,
        "PT_DYNAMIC: dynamic_array_read_away_from_its_address_is_refused, \
         dynamic_array_in_unmapped_bytes_is_refused, dynamic_array_without_dt_null_is_refused",
    ),
    (
        ".data(endian, data)",
        1,
        "PT_NOTE and PT_GNU_PROPERTY: note_read_away_from_its_address_is_not_inspectable",
    ),
    (
        ".read_slice_at::<",
        2,
        "DT_JMPREL as REL or RELA: unreadable_plt_relocations_are_not_inspectable",
    ),
];

#[test]
fn every_segment_read_is_taken_where_the_loader_takes_it() -> TestResult {
    // A tripwire on the source, not a proof: a read of segment contents the table does not list
    // fails here.
    let source = include_str!("../src/elf.rs");
    for (call, count, row) in SEGMENT_READS {
        assert_eq!(source.matches(call).count(), count, "{call}: {row}");
    }
    for call in [".notes(", ".read_at(", ".read_bytes_at(", ".read_slice_at("] {
        assert!(!source.contains(call), "{call} is not in SEGMENT_READS");
    }

    // Each segment whose contents count, with its address moved one page on, so that the file
    // bytes at its offset are not the ones mapped there, gives no Present finding from them.
    let rows: [(u32, &[Property]); 3] = [
        (PT_DYNAMIC, &[Property::FullRelro, Property::NoRpath]),
        (
            PT_NOTE,
            &[Property::CetShadowStack, Property::IndirectBranchTracking],
        ),
        (
            PT_GNU_PROPERTY,
            &[Property::CetShadowStack, Property::IndirectBranchTracking],
        ),
    ];
    for (ptype, properties) in rows {
        let mut bytes = if ptype == PT_GNU_PROPERTY {
            with_property_segment(&Spec::hardened())?
        } else {
            build(&Spec::hardened())?
        };
        let ph = find_phdr(&bytes, ptype)?;
        let vaddr = u64_at(&bytes, ph + PH_VADDR)?;
        patch(&mut bytes, ph + PH_VADDR, &(vaddr + 0x1000).to_le_bytes())?;
        if let Ok(report) = inspect(&bytes) {
            for property in properties {
                assert_ne!(
                    report.finding(*property),
                    Finding::Present,
                    "{ptype:#x} {property}"
                );
            }
        }
    }

    // A `PT_LOAD` whose file bytes run past its memory is mapped by ld.so to the end of their own
    // page, over the segments before it, so its memory size no longer says what it covers: any
    // such image is refused, whichever segment its bytes would land on
    // (`load_whose_file_bytes_outrun_its_memory_is_refused`).
    for load in 0..2 {
        let mut bytes = build(&Spec::hardened())?;
        let ph = *phdrs_of(&bytes, PT_LOAD)?.get(load).ok_or("no load")?;
        let filesz = u64_at(&bytes, ph + PH_FILESZ)?;
        patch(&mut bytes, ph + PH_MEMSZ, &(filesz - 1).to_le_bytes())?;
        let err = inspect(&bytes)
            .err()
            .ok_or("load past its memory accepted")?;
        assert_eq!(err.kind(), ErrorKind::InvalidArgument, "load {load}: {err}");
    }
    Ok(())
}

#[test]
fn relro_may_end_in_the_last_page_of_its_segment() -> TestResult {
    // The data segment's memory ends 8 bytes short of a page, and RELRO runs to the page's end, as
    // linkers write it: the segment is mapped in whole pages, so that is still its memory.
    let mut bytes = build(&Spec::hardened())?;
    let data = *phdrs_of(&bytes, PT_LOAD)?.last().ok_or("no load")?;
    patch(&mut bytes, data + PH_MEMSZ, &(LOAD_MEMSZ - 8).to_le_bytes())?;
    let relro = find_phdr(&bytes, PT_GNU_RELRO)?;
    patch(&mut bytes, relro + PH_MEMSZ, &LOAD_MEMSZ.to_le_bytes())?;
    let full = |bytes: &[u8]| -> Result<Finding, String> {
        Ok(inspect(bytes)
            .map_err(|e| e.to_string())?
            .finding(Property::FullRelro))
    };
    assert_eq!(full(&bytes)?, Finding::Present);
    // Past that page, it is not the segment's memory.
    patch(
        &mut bytes,
        relro + PH_MEMSZ,
        &(LOAD_MEMSZ + 0x1000).to_le_bytes(),
    )?;
    assert_eq!(full(&bytes)?, Finding::Absent);
    Ok(())
}

/// An ELF64 little-endian `NT_GNU_PROPERTY_TYPE_0` note holding `properties` (type, data), each
/// padded to 8 bytes.
fn property_note(properties: &[(u32, &[u8])]) -> Result<Vec<u8>, String> {
    let mut desc = Vec::new();
    for (pr_type, data) in properties {
        desc.extend_from_slice(&pr_type.to_le_bytes());
        let size = u32::try_from(data.len()).map_err(|_| "overflow")?;
        desc.extend_from_slice(&size.to_le_bytes());
        desc.extend_from_slice(data);
        while !desc.len().is_multiple_of(8) {
            desc.push(0);
        }
    }
    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes());
    let size = u32::try_from(desc.len()).map_err(|_| "overflow")?;
    note.extend_from_slice(&size.to_le_bytes());
    note.extend_from_slice(&5u32.to_le_bytes());
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&desc);
    Ok(note)
}

const BTI: [u8; 4] = 1u32.to_le_bytes();

/// BTI on an aarch64 image whose `PT_GNU_PROPERTY` segment holds `note`, after `edit` changed the
/// built image (`edit` gets the image and the segment's program header).
fn aarch64_bti(
    note: Vec<u8>,
    edit: impl FnOnce(&mut Vec<u8>, usize) -> TestResult,
) -> Result<Finding, String> {
    let mut spec = Spec::hardened();
    spec.machine = EM_AARCH64;
    spec.note = Some(note);
    let mut bytes = with_property_segment(&spec)?;
    let ph = find_phdr(&bytes, PT_GNU_PROPERTY)?;
    edit(&mut bytes, ph).map_err(|e| e.to_string())?;
    Ok(inspect(&bytes)
        .map_err(|e| e.to_string())?
        .finding(Property::IndirectBranchTracking))
}

fn unchanged(_: &mut Vec<u8>, _: usize) -> TestResult {
    Ok(())
}

#[test]
fn property_segment_with_the_wrong_alignment_is_skipped() -> TestResult {
    // (a) glibc reads an ELF64 property segment only if `p_align` is 8.
    let note = property_note(&[(GNU_PROPERTY_AARCH64_FEATURE_1_AND, &BTI)])?;
    assert_eq!(aarch64_bti(note.clone(), unchanged)?, Finding::Present);
    for align in [0u64, 1, 4, 16] {
        let found = aarch64_bti(note.clone(), |bytes, ph| {
            patch(bytes, ph + PH_ALIGN, &align.to_le_bytes())
        })?;
        assert_eq!(found, Finding::Absent, "p_align {align}");
    }
    Ok(())
}

#[test]
fn only_one_gnu_property_note_counts() -> TestResult {
    // (b) glibc reads the first property note only (on x86 it drops both): BTI in a second one is
    // not turned on.
    let first = property_note(&[(GNU_PROPERTY_AARCH64_FEATURE_1_AND, &2u32.to_le_bytes())])?;
    let second = property_note(&[(GNU_PROPERTY_AARCH64_FEATURE_1_AND, &BTI)])?;
    assert_eq!(
        aarch64_bti([first, second.clone()].concat(), unchanged)?,
        Finding::Absent
    );
    assert_eq!(
        aarch64_bti([second.clone(), second].concat(), unchanged)?,
        Finding::Absent
    );
    Ok(())
}

#[test]
fn properties_out_of_order_are_not_read() -> TestResult {
    // (c) glibc stops at the first property whose type is lower than the one before.
    let ordered = property_note(&[
        (GNU_PROPERTY_AARCH64_FEATURE_1_AND, &BTI),
        (GNU_PROPERTY_AARCH64_FEATURE_1_AND + 1, &[0; 4]),
    ])?;
    assert_eq!(aarch64_bti(ordered, unchanged)?, Finding::Present);
    let reversed = property_note(&[
        (GNU_PROPERTY_AARCH64_FEATURE_1_AND + 1, &[0; 4]),
        (GNU_PROPERTY_AARCH64_FEATURE_1_AND, &BTI),
    ])?;
    assert_eq!(aarch64_bti(reversed, unchanged)?, Finding::Absent);
    Ok(())
}

#[test]
fn feature_property_of_the_wrong_size_is_not_read() -> TestResult {
    // (d) glibc needs FEATURE_1_AND to be exactly 4 bytes.
    for data in [&[1u8, 0, 0, 0, 0, 0, 0, 0][..], &[1, 0], &[]] {
        let note = property_note(&[(GNU_PROPERTY_AARCH64_FEATURE_1_AND, data)])?;
        assert_eq!(
            aarch64_bti(note, unchanged)?,
            Finding::Absent,
            "{} bytes",
            data.len()
        );
    }
    // The same on x86, whose loader reads the same way.
    let mut spec = Spec::hardened();
    spec.note = Some(property_note(&[(
        GNU_PROPERTY_X86_FEATURE_1_AND,
        &[3, 0, 0, 0, 0, 0, 0, 0],
    )])?);
    let r = findings(&spec)?;
    assert_eq!(r.finding(Property::CetShadowStack), Finding::Absent);
    assert_eq!(r.finding(Property::IndirectBranchTracking), Finding::Absent);
    Ok(())
}

#[test]
fn property_note_past_the_memory_size_is_not_read() -> TestResult {
    // (e) glibc walks `p_memsz` bytes in memory. Here another note fills them, and the BTI note
    // lies past them, in the file only.
    let mut other = Vec::new();
    for word in [4u32, 8, 1] {
        other.extend_from_slice(&word.to_le_bytes());
    }
    other.extend_from_slice(b"XYZ\0");
    other.extend_from_slice(&[0; 8]);
    let bti = property_note(&[(GNU_PROPERTY_AARCH64_FEATURE_1_AND, &BTI)])?;
    let short = usize_to_u64(other.len())?;
    let note = [other, bti].concat();
    assert_eq!(aarch64_bti(note.clone(), unchanged)?, Finding::Present);
    let found = aarch64_bti(note, |bytes, ph| {
        patch(bytes, ph + PH_MEMSZ, &short.to_le_bytes())
    })?;
    assert_eq!(found, Finding::Absent);
    Ok(())
}

#[test]
fn x86_note_segment_without_a_property_note_turns_cet_off() -> TestResult {
    // PT_NOTE A (8-aligned) says SHSTK and IBT; PT_NOTE B (8-aligned too) holds a build-id note
    // only. glibc on x86 reads B first, finds no property note, and reads no other: CET is off.
    let a = gnu_property_note(GNU_PROPERTY_X86_FEATURE_1_AND, 3);
    let mut b = Vec::new();
    for word in [4u32, 8, 3] {
        b.extend_from_slice(&word.to_le_bytes()); // namesz, descsz, NT_GNU_BUILD_ID
    }
    b.extend_from_slice(b"GNU\0");
    b.extend_from_slice(&[0xab; 8]);
    let mut spec = Spec::hardened();
    spec.note = Some([a.clone(), b.clone()].concat());
    let mut bytes = build(&spec)?;
    let note = find_phdr(&bytes, PT_NOTE)?;
    let start = u64_at(&bytes, note + PH_OFFSET)?;
    let first = usize_to_u64(a.len())?;
    patch(&mut bytes, note + PH_FILESZ, &first.to_le_bytes())?;
    patch(&mut bytes, note + PH_MEMSZ, &first.to_le_bytes())?;
    let second = find_phdr(&bytes, PT_GNU_STACK)?;
    patch(&mut bytes, second, &PT_NOTE.to_le_bytes())?;
    for (field, value) in [
        (PH_OFFSET, start + first),
        (PH_VADDR, start + first),
        (PH_FILESZ, usize_to_u64(b.len())?),
        (PH_MEMSZ, usize_to_u64(b.len())?),
        (PH_ALIGN, 8),
    ] {
        patch(&mut bytes, second + field, &value.to_le_bytes())?;
    }
    let cet = |bytes: &[u8]| -> Result<(Finding, Finding), String> {
        let r = inspect(bytes).map_err(|e| e.to_string())?;
        Ok((
            r.finding(Property::CetShadowStack),
            r.finding(Property::IndirectBranchTracking),
        ))
    };
    assert_eq!(cet(&bytes)?, (Finding::Absent, Finding::Absent));
    // 4-aligned, as linkers write build-id notes, B is skipped and A decides.
    patch(&mut bytes, second + PH_ALIGN, &4u64.to_le_bytes())?;
    assert_eq!(cet(&bytes)?, (Finding::Present, Finding::Present));
    Ok(())
}

#[test]
fn full_relro_on_an_unknown_architecture_is_not_inspectable() -> TestResult {
    // ppc64: some kernels of other architectures use pages larger than 64 KiB, so how much of a
    // RELRO range one protects is not known here.
    let mut spec = Spec::hardened();
    spec.machine = 21; // EM_PPC64
    let r = findings(&spec)?;
    assert_eq!(r.arch(), Arch::Other);
    assert_eq!(r.finding(Property::FullRelro), Finding::NotInspectable);
    // An image that is not full RELRO whatever the page size still reads absent.
    spec.dynamic = Some(vec![(DT_FLAGS_1, DF_1_PIE), (0, 0)]);
    assert_eq!(
        findings(&spec)?.finding(Property::FullRelro),
        Finding::Absent
    );
    Ok(())
}

// ---- The headers, the load address and the start-up code ------------------------------------

/// An `NT_GNU_ABI_TAG` note for system `os` (0 is Linux), padded to 8 bytes.
fn abi_tag(os: u32) -> Vec<u8> {
    let mut note = Vec::new();
    for word in [4u32, 16, 1] {
        note.extend_from_slice(&word.to_le_bytes());
    }
    note.extend_from_slice(b"GNU\0");
    for word in [os, 3, 2, 0] {
        note.extend_from_slice(&word.to_le_bytes());
    }
    note
}

const SHARED_PAGE: &str = "share a page or are not in order";

/// The image with this `PT_LOAD` before its own, and no `PT_GNU_STACK`, whose place the last one takes.
fn with_first_load(mut bytes: Vec<u8>, load: &[u8]) -> Result<Vec<u8>, String> {
    let mut places = phdrs_of(&bytes, PT_LOAD)?;
    places.push(find_phdr(&bytes, PT_GNU_STACK)?);
    assert!(places.is_sorted());
    let mut next = load.to_vec();
    for at in places {
        let own = bytes.get(at..at + PH_SIZE).ok_or("short")?.to_vec();
        patch(&mut bytes, at, &next)?;
        next = own;
    }
    Ok(bytes)
}

/// The image, its program headers included, a page further on in the file and in memory. So a first
/// segment for the page below it agrees with it about where file offset 0 is.
fn a_page_further_on(mut bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    const PAGE: u64 = 0x1000;
    for at in phdrs(&bytes)? {
        if u32_at(&bytes, at)? != PT_GNU_STACK {
            for field in [PH_OFFSET, PH_VADDR] {
                let to = u64_at(&bytes, at + field)? + PAGE;
                patch(&mut bytes, at + field, &to.to_le_bytes())?;
            }
        }
    }
    let table = u64_at(&bytes, E_PHOFF)? + PAGE;
    patch(&mut bytes, E_PHOFF, &table.to_le_bytes())?;
    // The header stays at the start of the file.
    let mut moved = bytes.clone();
    moved.resize(to_usize(PAGE)?, 0);
    moved.extend_from_slice(&bytes);
    Ok(moved)
}

/// The image is refused with this kind, and the message holds `text`.
fn refused(bytes: &[u8], kind: ErrorKind, text: &str) -> TestResult {
    let err = inspect(bytes).err().ok_or("accepted")?;
    assert_eq!(err.kind(), kind, "{err}");
    assert!(err.to_string().contains(text), "{err}");
    Ok(())
}

#[test]
fn class_that_does_not_fit_the_machine_is_refused() -> TestResult {
    // The kernel goes by `e_machine`, so an image of the other class runs with other headers.
    for (class32, machine) in [
        (true, EM_X86_64),
        (true, EM_AARCH64),
        (false, EM_386),
        (false, EM_ARM),
    ] {
        let mut spec = Spec::variant(class32, false);
        spec.machine = machine;
        refused(&build(&spec)?, ErrorKind::UnsupportedFormat, "class")?;
    }
    for (class32, machine) in [
        (false, EM_X86_64),
        (false, EM_AARCH64),
        (true, EM_386),
        (true, EM_ARM),
    ] {
        let mut spec = Spec::variant(class32, false);
        spec.machine = machine;
        assert_eq!(findings(&spec)?.finding(Property::Pie), Finding::Present);
    }
    Ok(())
}

#[test]
fn nothing_is_present_on_an_unknown_architecture() -> TestResult {
    // ppc64, and x86_64's number in the other byte order, which an x86_64 kernel reads as its own.
    for machine in [21, EM_X86_64.swap_bytes()] {
        for (class32, big) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut spec = Spec::variant(class32, big);
            spec.machine = machine;
            let r = findings(&spec)?;
            assert_eq!(r.arch(), Arch::Other);
            for property in Property::ALL {
                assert_ne!(r.finding(property), Finding::Present, "{property}");
            }
            assert_eq!(r.finding(Property::Pie), Finding::NotInspectable);
        }
    }
    Ok(())
}

#[test]
fn program_headers_not_mapped_at_their_address_are_refused() -> TestResult {
    const TEXT: &str = "program headers";
    let base = build(&Spec::hardened())?;
    let loads = phdrs_of(&base, PT_LOAD)?;
    let (first, second) = (
        *loads.first().ok_or("no load")?,
        *loads.get(1).ok_or("no load")?,
    );
    let phoff = u64_at(&base, E_PHOFF)?;
    let len = usize_to_u64(base.len())?;

    // The second segment holds the table's file bytes too, so the kernel names its address.
    let mut bytes = base.clone();
    patch(&mut bytes, second + PH_FILESZ, &len.to_le_bytes())?;
    refused(&bytes, ErrorKind::InvalidArgument, TEXT)?;

    // No segment holds the whole table.
    let mut bytes = base.clone();
    for field in [PH_FILESZ, PH_MEMSZ] {
        patch(&mut bytes, first + field, &(len - 8).to_le_bytes())?;
    }
    refused(&bytes, ErrorKind::InvalidArgument, TEXT)?;

    // A later segment maps other bytes over the page the table is on: a page of 64 KiB, which an
    // aarch64 kernel may have, and not one of 4 KiB.
    let mut bytes = base.clone();
    patch(&mut bytes, second + PH_OFFSET, &0x1_0000_u64.to_le_bytes())?;
    patch(&mut bytes, second + PH_VADDR, &0x2000_u64.to_le_bytes())?;
    patch(&mut bytes, 18, &EM_AARCH64.to_le_bytes())?;
    refused(&bytes, ErrorKind::InvalidArgument, TEXT)?;

    // Kernels before 5.18 count from the first segment, wherever it says file offset 0 is; later ones
    // use the segment that holds the table. Here the two differ: a first segment with no file bytes moves
    // the earlier kernels' answer by a page.
    let zeros = raw_phdr(PT_LOAD, PF_R, [0, 0, 0, 0, 0x1000, 0x1000]);
    let mut bytes = with_first_load(a_page_further_on(base.clone())?, &zeros)?;
    let first = *phdrs_of(&bytes, PT_LOAD)?.first().ok_or("no load")?;
    assert!(inspect(&bytes).is_ok(), "both kernels agree");
    patch(&mut bytes, first + PH_OFFSET, &0x1000_u64.to_le_bytes())?;
    refused(&bytes, ErrorKind::InvalidArgument, TEXT)?;

    // The table sits past every segment's file bytes.
    let mut bytes = base;
    let table = bytes.get(to_usize(phoff)?..).ok_or("short")?.to_vec();
    bytes.extend_from_slice(&table);
    patch(&mut bytes, E_PHOFF, &len.to_le_bytes())?;
    refused(&bytes, ErrorKind::InvalidArgument, TEXT)
}

#[test]
fn phdr_segment_must_name_the_program_headers() -> TestResult {
    let base = build(&Spec::hardened())?;
    let phdr = find_phdr(&base, PT_PHDR)?;
    let vaddr = u64_at(&base, phdr + PH_VADDR)?;
    // Every other address in the image would be read this much further on, or back.
    for wrong in [vaddr + 0x10_0000, vaddr + 8, 0] {
        let mut bytes = base.clone();
        patch(&mut bytes, phdr + PH_VADDR, &wrong.to_le_bytes())?;
        refused(&bytes, ErrorKind::InvalidArgument, "PT_PHDR")?;
    }
    // Two of them, even if they agree.
    let mut bytes = base.clone();
    let copy = base.get(phdr..phdr + PH_SIZE).ok_or("short")?;
    patch(&mut bytes, find_phdr(&base, PT_GNU_STACK)?, copy)?;
    refused(&bytes, ErrorKind::InvalidArgument, "PT_PHDR")?;

    // A program that is loaded anywhere needs one; one with a fixed address does not.
    let mut bytes = base;
    patch(&mut bytes, phdr, &0_u32.to_le_bytes())?; // PT_NULL
    refused(&bytes, ErrorKind::InvalidArgument, "PT_PHDR")?;
    patch(&mut bytes, 16, &ET_EXEC.to_le_bytes())?;
    assert!(inspect(&bytes).is_ok());
    Ok(())
}

#[test]
fn second_interpreter_is_refused() -> TestResult {
    let mut bytes = build(&Spec::hardened())?;
    let interp = find_phdr(&bytes, PT_INTERP)?;
    let copy = bytes.get(interp..interp + PH_SIZE).ok_or("short")?.to_vec();
    let stack = find_phdr(&bytes, PT_GNU_STACK)?;
    patch(&mut bytes, stack, &copy)?;
    refused(&bytes, ErrorKind::InvalidArgument, "interpreter")
}

#[test]
fn alignment_that_limits_the_load_address_is_not_pie() -> TestResult {
    let mut fixed = Spec::hardened();
    fixed.interp = false; // a static PIE, by DF_1_PIE
    for spec in [Spec::hardened(), fixed] {
        let base = build(&spec)?;
        // Each segment counts: the kernel takes the largest alignment.
        for load in phdrs_of(&base, PT_LOAD)? {
            let pie = |align: u64| -> Result<Finding, String> {
                let mut bytes = base.clone();
                patch(&mut bytes, load + PH_ALIGN, &align.to_le_bytes())?;
                Ok(inspect(&bytes)
                    .map_err(|e| e.to_string())?
                    .finding(Property::Pie))
            };
            for align in [0, 1, 0x1000, 0x1_0000, 0x20_0000] {
                assert_eq!(pie(align)?, Finding::Present, "{align:#x}");
            }
            for align in [
                0x40_0000,
                1 << 30,
                1 << 46,
                1 << 63,
                0x1001,
                0x3000,
                u64::MAX,
            ] {
                assert_eq!(pie(align)?, Finding::Absent, "{align:#x}");
            }
        }
    }

    // Other architectures have fewer places to begin with, and smaller linker defaults.
    for (machine, largest) in [
        (EM_X86_64, 0x20_0000_u32),
        (EM_AARCH64, 0x1_0000),
        (EM_ARM, 0x1_0000),
        (EM_386, 0x1000),
    ] {
        let class32 = matches!(machine, EM_ARM | EM_386);
        let mut spec = Spec::variant(class32, false);
        spec.machine = machine;
        spec.loads = vec![PF_R];
        let base = build(&spec)?;
        for (align, want) in [(largest, Finding::Present), (largest * 2, Finding::Absent)] {
            let mut bytes = base.clone();
            if class32 {
                // ELF32: 32-byte headers from e_phoff (28), p_type first, p_align last (28).
                let table = to_usize(u64::from(u32_at(&base, 28)?))?;
                let load = (0..8)
                    .map(|i| table + 32 * i)
                    .find(|&at| base.get(at..at + 4) == Some(&PT_LOAD.to_le_bytes()[..]))
                    .ok_or("no load")?;
                patch(&mut bytes, load + 28, &align.to_le_bytes())?;
            } else {
                let load = find_phdr(&base, PT_LOAD)?;
                patch(&mut bytes, load + PH_ALIGN, &u64::from(align).to_le_bytes())?;
            }
            let r = inspect(&bytes).map_err(|e| e.to_string())?;
            assert_eq!(r.finding(Property::Pie), want, "{machine} {align:#x}");
        }
    }
    Ok(())
}

#[test]
fn first_segment_without_file_bytes_is_not_pie() -> TestResult {
    // The kernel chooses the address when it maps the first PT_LOAD: one with nothing to map leaves a
    // static program at the addresses in its headers (run on Linux 7.3, 2026-12-29).
    const AWAY: u64 = 0x80_0000;
    let mut fixed = Spec::hardened();
    fixed.interp = false;
    for spec in [Spec::hardened(), fixed] {
        let base = build(&spec)?;
        let first = find_phdr(&base, PT_LOAD)?;
        let last = find_phdr(&base, PT_GNU_STACK)?;
        assert!(first < last);
        let pie = |bytes: &[u8]| -> Result<Finding, String> {
            Ok(inspect(bytes)
                .map_err(|e| e.to_string())?
                .finding(Property::Pie))
        };
        let zeros = raw_phdr(PT_LOAD, PF_R, [0, 0, 0, 0, 0x1000, 0x1000]);
        let bytes = with_first_load(a_page_further_on(base.clone())?, &zeros)?;
        assert_eq!(pie(&bytes)?, Finding::Absent);
        // Last, and away from the others.
        let zeros = raw_phdr(PT_LOAD, PF_R, [AWAY, AWAY, AWAY, 0, 0x1000, 0x1000]);
        let mut bytes = base.clone();
        patch(&mut bytes, last, &zeros)?;
        assert_eq!(pie(&bytes)?, Finding::Present);
    }
    Ok(())
}

/// GHSA-3chx-86x2-7cjq.
#[test]
fn a_loadable_segment_without_memory_is_refused() -> TestResult {
    // musl takes the image's lowest address from it, and maps the file from its offset there. The kernel and
    // glibc map nothing for it.
    const AWAY: u64 = 0x80_0000;
    let base = build(&Spec::hardened())?;
    let last = find_phdr(&base, PT_GNU_STACK)?;
    for offset in [0, 0x1000] {
        let first = raw_phdr(PT_LOAD, PF_R, [offset, 0, 0, 0, 0, 0x1000]);
        refused(
            &with_first_load(base.clone(), &first)?,
            ErrorKind::InvalidArgument,
            "no memory",
        )?;
    }
    let mut bytes = base;
    patch(
        &mut bytes,
        last,
        &raw_phdr(PT_LOAD, PF_R, [AWAY, AWAY, AWAY, 0, 0, 0x1000]),
    )?;
    refused(&bytes, ErrorKind::InvalidArgument, "no memory")
}

/// A 32-bit loader adds the address and the size in 32 bits, and has another end than the one judged if the sum
/// does not fit.
#[test]
fn a_segment_that_ends_outside_the_address_space_is_refused() -> TestResult {
    const PAST: &str = "address space";
    // ELF32: the address at 8 in the header, the size in memory at 20.
    let base = build(&Spec::variant(true, false))?;
    let last = *phdrs32(&base, PT_LOAD)?.last().ok_or("no load")?;
    let start = u32_at(&base, last + 8)?;
    let to_the_end = u32::MAX - start + 1;
    for (memsz, good) in [
        (to_the_end - 0x1000, true),
        // Rounded up to a page, the end is 4 GiB, which 32 bits do not hold.
        (to_the_end - 0xfff, false),
        (to_the_end, false),
        (to_the_end + 8, false),
        (u32::MAX, false),
    ] {
        let mut bytes = base.clone();
        patch(&mut bytes, last + 20, &memsz.to_le_bytes())?;
        if good {
            let report = inspect(&bytes).map_err(|e| e.to_string())?;
            assert_eq!(report.finding(Property::FullRelro), Finding::Present);
        } else {
            refused(&bytes, ErrorKind::InvalidArgument, PAST)?;
        }
    }
    // The same for 64 bits.
    let base = build(&Spec::hardened())?;
    let last = *phdrs_of(&base, PT_LOAD)?.last().ok_or("no load")?;
    let to_the_end = u64::MAX - u64_at(&base, last + PH_VADDR)? + 1;
    for memsz in [to_the_end - 0xfff, to_the_end, to_the_end + 8] {
        let mut bytes = base.clone();
        patch(&mut bytes, last + PH_MEMSZ, &memsz.to_le_bytes())?;
        refused(&bytes, ErrorKind::InvalidArgument, PAST)?;
    }
    Ok(())
}

/// Where the program headers of this type are in a little-endian ELF32 image: the table's offset is at 28, the
/// number of headers at 44, and each has 32 bytes.
fn phdrs32(bytes: &[u8], ptype: u32) -> Result<Vec<usize>, String> {
    let table = to_usize(u64::from(u32_at(bytes, 28)?))?;
    let count = to_usize(u64::from(u32_at(bytes, 44)? & 0xffff))?;
    let mut found = Vec::new();
    for at in (0..count).map(|i| table + 32 * i) {
        if u32_at(bytes, at)? == ptype {
            found.push(at);
        }
    }
    Ok(found)
}

/// The image with every address in its program headers this much further on, but for `PT_GNU_STACK`'s.
fn moved_up(mut bytes: Vec<u8>, class32: bool, by: u32) -> Result<Vec<u8>, String> {
    if !class32 {
        for at in phdrs(&bytes)? {
            if u32_at(&bytes, at)? != PT_GNU_STACK {
                let to = u64_at(&bytes, at + PH_VADDR)? + u64::from(by);
                patch(&mut bytes, at + PH_VADDR, &to.to_le_bytes())?;
            }
        }
        return Ok(bytes);
    }
    // ELF32: the table's offset at 28, the number of headers at 44, each 32 bytes, its address at 8.
    let table = to_usize(u64::from(u32_at(&bytes, 28)?))?;
    for i in 0..to_usize(u64::from(u32_at(&bytes, 44)? & 0xffff))? {
        let at = table + 32 * i;
        if u32_at(&bytes, at)? != PT_GNU_STACK {
            let to = u32_at(&bytes, at + 8)? + by;
            patch(&mut bytes, at + 8, &to.to_le_bytes())?;
        }
    }
    Ok(bytes)
}

/// GHSA-gfx6-pxx8-cmc2.
#[test]
fn a_first_segment_above_the_lowest_page_is_not_pie() -> TestResult {
    // A loader that is started on the program by name asks `mmap` for the address of its first segment,
    // and gets it. Only a request for address 0 leaves the choice to the kernel.
    for (name, spec) in known_machines().into_iter().filter(|(_, spec)| !spec.big) {
        for interp in [true, false] {
            let spec = Spec {
                interp,
                ..spec.clone()
            };
            let base = build(&spec)?;
            for (by, want) in [
                (0, Finding::Present),
                (0x1000, Finding::Absent),
                (0x1000_0000, Finding::Absent),
            ] {
                let bytes = moved_up(base.clone(), spec.class32, by)?;
                let r = inspect(&bytes).map_err(|e| format!("{name} {by:#x}: {e}"))?;
                assert_eq!(r.finding(Property::Pie), want, "{name} {by:#x}");
            }
        }
    }
    Ok(())
}

/// GHSA-9wh2-x2c7-jg5v.
#[test]
fn a_header_that_needs_the_load_address_before_phdr_is_refused() -> TestResult {
    // glibc's loader adds the load address as it walks the table, and has it from `PT_PHDR` on.
    let base = build(&Spec::hardened())?;
    let all = phdrs(&base)?;
    assert_eq!(Some(&find_phdr(&base, PT_PHDR)?), all.first());
    // The header of type `from` moved to the front, as one of type `to`.
    let first = |from: u32, to: u32| -> Result<Vec<u8>, String> {
        let at = find_phdr(&base, from)?;
        let mut next = base.get(at..at + PH_SIZE).ok_or("short")?.to_vec();
        patch(&mut next, 0, &to.to_le_bytes())?;
        let mut bytes = base.clone();
        for &place in all.iter().filter(|&&place| place <= at) {
            let own = base.get(place..place + PH_SIZE).ok_or("short")?;
            patch(&mut bytes, place, &next)?;
            next = own.to_vec();
        }
        Ok(bytes)
    };
    for (from, to) in [
        (PT_DYNAMIC, PT_DYNAMIC),
        (PT_INTERP, PT_INTERP),
        (PT_LOAD, PT_LOAD),
        (PT_GNU_STACK, PT_TLS),
    ] {
        let bytes = first(from, to)?;
        refused(&bytes, ErrorKind::InvalidArgument, "PT_PHDR comes after")?;
    }
    // What the loader keeps without the load address may stand before it.
    for kept in [PT_GNU_STACK, PT_GNU_RELRO] {
        let bytes = first(kept, kept)?;
        assert!(inspect(&bytes).is_ok(), "{kept:#x}");
    }
    Ok(())
}

/// GHSA-3chx-86x2-7cjq.
#[test]
fn segments_that_share_a_page_or_are_out_of_order_are_refused() -> TestResult {
    // musl's loader maps the segment with the lowest address first and keeps it; the kernel and glibc go
    // by the order of the table. A library, as musl's loader maps libraries only.
    let spec = Spec {
        interp: false,
        ..Spec::hardened()
    };
    let mut base = build(&spec)?;
    while !base.len().is_multiple_of(0x1000) {
        base.push(0);
    }
    let other = usize_to_u64(base.len())?;
    base.extend_from_slice(&[0; 0x1000]);
    let loads = phdrs_of(&base, PT_LOAD)?;
    let (first, second) = (
        *loads.first().ok_or("no load")?,
        *loads.get(1).ok_or("no load")?,
    );
    let last = find_phdr(&base, PT_GNU_STACK)?;
    assert!(second < last);
    let extra = |vaddr: u64, memsz: u64| {
        raw_phdr(
            PT_LOAD,
            PF_R,
            [other, vaddr, vaddr, memsz.min(0x1000), memsz, 0x1000],
        )
    };
    let end = LOAD_SPACING + LOAD_MEMSZ;
    for (vaddr, memsz, good) in [
        // Other bytes for the lowest page, last in the table.
        (0, 0x1000, false),
        // The last page of the segment before, and the one after it.
        (end - 0x1000, 0x1000, false),
        (end, 0x1000, true),
        // Between the two others: no page is shared, and the order is wrong.
        (0x2_0000, 0x1000, false),
    ] {
        let mut bytes = base.clone();
        patch(&mut bytes, last, &extra(vaddr, memsz))?;
        if good {
            assert!(inspect(&bytes).is_ok(), "{vaddr:#x}");
        } else {
            refused(&bytes, ErrorKind::InvalidArgument, SHARED_PAGE)?;
        }
    }
    // The lowest segment after a higher one that it reaches over.
    let mut bytes = base.clone();
    let own = base.get(first..first + PH_SIZE).ok_or("short")?.to_vec();
    let high = base.get(second..second + PH_SIZE).ok_or("short")?.to_vec();
    patch(&mut bytes, first, &high)?;
    patch(&mut bytes, second, &own)?;
    patch(&mut bytes, second + PH_MEMSZ, &end.to_le_bytes())?;
    refused(&bytes, ErrorKind::InvalidArgument, SHARED_PAGE)?;
    // Two segments may share a page of the file, as most linkers leave it.
    let dynamic = find_phdr(&base, PT_DYNAMIC)?;
    let mut bytes = base;
    patch(
        &mut bytes,
        second + PH_VADDR,
        &(LOAD_SPACING + 0x10).to_le_bytes(),
    )?;
    patch(&mut bytes, second + PH_OFFSET, &0x10_u64.to_le_bytes())?;
    patch(&mut bytes, second + PH_FILESZ, &0x100_u64.to_le_bytes())?;
    patch(&mut bytes, dynamic, &0_u32.to_le_bytes())?;
    assert!(inspect(&bytes).is_ok());
    Ok(())
}

#[test]
fn zero_filled_memory_of_an_executable_segment_fails_wx() -> TestResult {
    let wx = |bytes: &[u8]| -> Result<Finding, String> {
        Ok(inspect(bytes)
            .map_err(|e| e.to_string())?
            .finding(Property::WxSegmentsAbsent))
    };
    let base = build(&Spec::hardened())?;
    let text = find_phdr(&base, PT_LOAD)?; // R+X
    let filesz = u64_at(&base, text + PH_FILESZ)?;
    assert_eq!(wx(&base)?, Finding::Present);
    // Whole pages, and one byte: where the last file page ends depends on the kernel.
    for memsz in [LOAD_MEMSZ, filesz + 1] {
        let mut bytes = base.clone();
        patch(&mut bytes, text + PH_MEMSZ, &memsz.to_le_bytes())?;
        assert_eq!(wx(&bytes)?, Finding::Absent, "{memsz:#x}");
    }
    Ok(())
}

#[test]
fn full_relro_needs_something_known_to_apply_it() -> TestResult {
    let relro = |spec: &Spec| -> Result<Finding, String> {
        Ok(findings(spec)?.finding(Property::FullRelro))
    };
    // A program: only a loader known to apply it, at the path of its own architecture.
    for (path, want) in [
        ("/lib64/ld-linux-x86-64.so.2", Finding::Present),
        ("/lib/ld-musl-x86_64.so.1", Finding::Present),
        ("/lib/ld-linux-aarch64.so.1", Finding::NotInspectable),
        ("/lib64/ld-linux-x86-64.so.2x", Finding::NotInspectable),
        ("/tmp/ld-linux-x86-64.so.2", Finding::NotInspectable),
        ("/usr/bin/start", Finding::NotInspectable),
        ("", Finding::NotInspectable),
    ] {
        let mut spec = Spec::hardened();
        spec.interp_path = Some(path);
        assert_eq!(relro(&spec)?, want, "{path}");
        // The ABI tag says nothing about a program that another interpreter starts.
        spec.note = Some(abi_tag(0));
        assert_eq!(relro(&spec)?, want, "{path}");
    }

    // A static program: nothing in its file shows that its start-up code will, glibc's ABI tag
    // included.
    for etype in [ET_DYN, ET_EXEC] {
        for machine in [EM_X86_64, EM_AARCH64] {
            let mut spec = Spec::hardened();
            spec.etype = etype;
            spec.machine = machine;
            spec.interp = false;
            for note in [spec.note.clone(), Some(abi_tag(0)), None] {
                spec.note = note;
                assert_eq!(relro(&spec)?, Finding::NotInspectable);
            }
            // Without a RELRO range there is nothing to apply.
            spec.relro = false;
            assert_eq!(relro(&spec)?, Finding::Absent);
        }
    }

    // A shared library: the loader of the program that uses it.
    let mut spec = Spec::hardened();
    spec.interp = false;
    spec.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW), (0, 0)]);
    assert_eq!(relro(&spec)?, Finding::Present);
    Ok(())
}

// ---- The header count and the file offsets of segments ---------------------------------------

/// The section header table's offset in an ELF64 header, and `sh_info` in a section header.
const E_SHOFF: usize = 40;
const SH_INFO: usize = 44;

#[test]
fn header_count_outside_the_elf_header_is_refused() -> TestResult {
    let base = build(&Spec::hardened())?;
    let count = phdrs(&base)?.len();
    // Two headers more than section 0 will speak of: a loader reads them all.
    let extra = [
        raw_phdr(PT_LOAD, PF_R | PF_W | PF_X, [0, 0x80_0000, 0, 8, 8, 0x1000]),
        raw_phdr(PT_GNU_STACK, PF_R | PF_W | PF_X, [0; 6]),
    ]
    .concat();
    let plain = with_more_headers(base.clone(), &extra)?;
    let r = inspect(&plain).map_err(|e| e.to_string())?;
    assert_eq!(r.finding(Property::Nx), Finding::Absent);
    assert_eq!(r.finding(Property::WxSegmentsAbsent), Finding::Absent);

    for mut bytes in [base, plain] {
        let section = to_usize(u64_at(&bytes, E_SHOFF)?)?;
        let count = u32::try_from(count).map_err(|_| "overflow")?;
        patch(&mut bytes, section + SH_INFO, &count.to_le_bytes())?;
        patch(&mut bytes, E_PHNUM, &u16::MAX.to_le_bytes())?;
        refused(&bytes, ErrorKind::InvalidArgument, "header count")?;
    }
    Ok(())
}

#[test]
fn segment_not_mapped_from_its_own_offset_is_refused() -> TestResult {
    let base = build(&Spec::hardened())?;
    let data = *phdrs_of(&base, PT_LOAD)?.get(1).ok_or("no data segment")?;
    let dynamic = find_phdr(&base, PT_DYNAMIC)?;
    let size = to_usize(u64_at(&base, data + PH_FILESZ)?)?;
    let within = u64_at(&base, dynamic + PH_OFFSET)?;
    // The data segment's bytes again, `shift` bytes into a page of the file. Its address is a page's.
    let moved = |shift: usize| -> Result<Vec<u8>, String> {
        let mut bytes = base.clone();
        bytes.resize(bytes.len().next_multiple_of(0x1000) + shift, 0);
        let at = usize_to_u64(bytes.len())?;
        bytes.extend_from_slice(base.get(..size).ok_or("short")?);
        patch(&mut bytes, data + PH_OFFSET, &at.to_le_bytes())?;
        patch(
            &mut bytes,
            dynamic + PH_OFFSET,
            &(at + within).to_le_bytes(),
        )?;
        Ok(bytes)
    };
    for shift in [0, 0x1000, 0x3000] {
        let r = inspect(&moved(shift)?).map_err(|e| e.to_string())?;
        assert_eq!(r.finding(Property::FullRelro), Finding::Present);
    }
    for shift in [1, 0x100, 0x800, 0xfff, 0x1100] {
        refused(&moved(shift)?, ErrorKind::InvalidArgument, "within a page")?;
    }

    // Zero-filled memory only: linkers leave any offset there, and nothing is mapped from it.
    let mut bytes = base.clone();
    let stack = find_phdr(&base, PT_GNU_STACK)?;
    let zeros = raw_phdr(
        PT_LOAD,
        PF_R | PF_W,
        [0x123, 0x80_0000, 0, 0, 0x1000, 0x1000],
    );
    patch(&mut bytes, stack, &zeros)?;
    assert!(inspect(&bytes).is_ok());
    Ok(())
}

/// The flags of an ELF64 program header.
const PH_FLAGS: usize = 4;

/// GHSA-7jg4-mg76-mfxq. A program that names a known loader and needs no shared library is judged as a
/// static one.
#[test]
fn a_loader_with_no_library_to_load_shows_nothing() -> TestResult {
    let at_start = [
        Property::Nx,
        Property::FullRelro,
        Property::CetShadowStack,
        Property::IndirectBranchTracking,
    ];
    for path in ["/lib64/ld-linux-x86-64.so.2", "/lib/ld-musl-x86_64.so.1"] {
        for etype in [ET_DYN, ET_EXEC] {
            for (needed, want) in [(true, Finding::Present), (false, Finding::NotInspectable)] {
                let mut spec = Spec::hardened();
                spec.etype = etype;
                spec.interp_path = Some(path);
                spec.needed = needed;
                let r = findings(&spec)?;
                for property in at_start {
                    assert_eq!(r.finding(property), want, "{property} {etype} {path}");
                }
                assert_eq!(r.finding(Property::WxSegmentsAbsent), Finding::Present);
            }
        }
    }
    // The loader reads no further than `DT_NULL`.
    let mut spec = Spec::hardened();
    spec.needed = false;
    spec.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW), (0, 0), (DT_NEEDED, 1)]);
    let r = findings(&spec)?;
    for property in at_start {
        assert_eq!(r.finding(property), Finding::NotInspectable, "{property}");
    }
    // With no dynamic section there is no library either.
    let mut spec = Spec::hardened();
    spec.dynamic = None;
    assert_eq!(
        findings(&spec)?.finding(Property::Nx),
        Finding::NotInspectable
    );
    // What the file itself lacks is still absent, and a library is judged as before.
    let mut spec = Spec::hardened();
    spec.needed = false;
    spec.stack = Some(PF_R | PF_W | PF_X);
    assert_eq!(findings(&spec)?.finding(Property::Nx), Finding::Absent);
    let mut library = Spec::hardened();
    library.interp = false;
    library.dynamic = Some(vec![(DT_FLAGS, DF_BIND_NOW), (0, 0)]);
    let r = findings(&library)?;
    for property in at_start {
        assert_eq!(r.finding(property), Finding::Present, "{property}");
    }
    Ok(())
}

#[test]
fn what_no_known_loader_applies_is_not_inspectable() -> TestResult {
    let at_start = [
        Property::Nx,
        Property::FullRelro,
        Property::CetShadowStack,
        Property::IndirectBranchTracking,
    ];
    // Wherever the program headers are, a read-only segment or a writable one.
    for table_is_writable in [false, true] {
        for (etype, interp, want) in [
            (ET_DYN, true, Finding::Present),
            (ET_EXEC, true, Finding::Present),
            (ET_DYN, false, Finding::NotInspectable),
            (ET_EXEC, false, Finding::NotInspectable),
        ] {
            let mut spec = Spec::hardened();
            spec.etype = etype;
            spec.interp = interp;
            let mut bytes = build(&spec)?;
            if table_is_writable {
                let first = find_phdr(&bytes, PT_LOAD)?;
                patch(&mut bytes, first + PH_FLAGS, &(PF_R | PF_W).to_le_bytes())?;
            }
            let r = inspect(&bytes).map_err(|e| e.to_string())?;
            for property in at_start {
                assert_eq!(
                    r.finding(property),
                    want,
                    "{property} {etype} {interp} {table_is_writable}"
                );
            }
            // The kernel applies these itself, from the file.
            assert_eq!(r.finding(Property::WxSegmentsAbsent), Finding::Present);
            let pie = if etype == ET_DYN {
                Finding::Present
            } else {
                Finding::Absent
            };
            assert_eq!(r.finding(Property::Pie), pie);
        }
    }

    // An interpreter that is not known to apply them is the same.
    for (path, want) in [
        ("/lib64/ld-linux-x86-64.so.2", Finding::Present),
        ("/lib/ld-musl-x86_64.so.1", Finding::Present),
        ("/tmp/ld-linux-x86-64.so.2", Finding::NotInspectable),
        ("/usr/bin/start", Finding::NotInspectable),
    ] {
        let mut spec = Spec::hardened();
        spec.interp_path = Some(path);
        let r = findings(&spec)?;
        for property in at_start {
            assert_eq!(r.finding(property), want, "{property} {path}");
        }
        assert_eq!(r.finding(Property::Pie), Finding::Present, "{path}");
    }

    // What the file itself lacks is still absent.
    let mut spec = Spec::hardened();
    spec.interp = false;
    spec.stack = Some(PF_R | PF_W | PF_X);
    spec.relro = false;
    spec.note = None;
    let r = findings(&spec)?;
    for property in at_start {
        assert_eq!(r.finding(property), Finding::Absent, "{property}");
    }
    Ok(())
}
