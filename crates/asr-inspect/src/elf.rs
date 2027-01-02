// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ELF inspection. Program headers, the dynamic section and GNU property notes.

use std::collections::BTreeMap;

use asr_core::Result;
use object::elf;
use object::read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader, Rel, Rela};
use object::{Endian, Endianness, Object, ObjectSection, ReadRef};

use crate::{
    Arch, Budget, Finding, Property, Walk, imported, malformed, too_much_work, unsupported,
};

/// What the program headers and the dynamic section said.
struct Scan {
    /// The `PT_INTERP`, if there is one: whether it names a loader known to apply RELRO
    /// ([`known_loader`]).
    interp: Option<bool>,
    /// The dynamic section names a shared library that the program needs (`DT_NEEDED`).
    needs_library: bool,
    stack_exec: Option<bool>,
    /// Every `PT_GNU_RELRO` header: its address and size in memory.
    relro: Vec<(u64, u64)>,
    wx_segment: bool,
    textrel: bool,
    /// The one `PT_DYNAMIC`, as the loader sees it: its address and size.
    dynamic: Option<(u64, u64)>,
    /// The last `DT_FLAGS` and `DT_FLAGS_1`: the loader keeps the last entry of a tag.
    flags: u64,
    flags1: u64,
    /// Every `DT_FLAGS` ORed, for the flags that count against the image (`DF_TEXTREL`).
    flags_any: u64,
    bind_now_tag: bool,
    rpath: bool,
    /// Every `DT_PLTGOT` value.
    pltgot: Vec<u64>,
    /// `DT_JMPREL`, `DT_PLTRELSZ` and `DT_PLTREL`, with how often each appeared.
    jmprel: Tag,
    pltrelsz: Tag,
    pltrel: Tag,
    notes_ok: bool,
    x86_features: Option<u32>,
    aarch64_features: Option<u32>,
}

/// A dynamic tag that should appear at most once: its last value and how many there were.
#[derive(Clone, Copy, Default)]
struct Tag {
    value: u64,
    count: usize,
}

impl Tag {
    fn set(&mut self, value: u64) {
        self.value = value;
        self.count = self.count.saturating_add(1);
    }
}

fn and_feature(slot: &mut Option<u32>, value: u32) {
    *slot = Some(slot.map_or(value, |old| old & value));
}

/// The page size the loader-view checks assume for `arch`: the largest base page a kernel for it
/// may use. A segment's mapping replaces whole pages of an earlier one, and the loader rounds a
/// RELRO range's end down to a page, so the larger page is the fail-closed choice for both. An
/// aarch64 image whose RELRO end is aligned to 4 KiB only is therefore not full RELRO here: on a
/// 64 KiB-page kernel it would not be. The loader rounds the RELRO start down too, by the page of
/// the kernel it runs on, and there the larger page would count bytes a smaller-page kernel leaves
/// writable: the start is rounded by [`MIN_PAGE`] instead ([`relro_range`]).
///
/// Any other architecture's largest page is not known here (32-bit PowerPC 44x and Hexagon reach
/// 256 KiB): 64 KiB is used for its mapping view, and its `full-relro` is not inspectable.
const fn page_size(arch: Arch) -> u64 {
    match arch {
        Arch::X86 | Arch::X86_64 | Arch::Arm => 0x1000,
        // aarch64: 4, 16 or 64 KiB.
        Arch::Aarch64 | Arch::Other => 0x1_0000,
    }
}

/// The smallest base page of any kernel, on every architecture: 4 KiB. Rounding a RELRO start down
/// by it never reaches below where a kernel with a larger page would start protecting.
const MIN_PAGE: u64 = 0x1000;

/// The largest `PT_LOAD` alignment accepted in a position-independent program: the largest that
/// linkers write by default for the architecture. The kernel places such a program at a multiple of
/// its largest `p_align`, so every doubling above a page halves the places it can choose from. With
/// Linux's default settings 2 MiB leaves x86_64 about 2^19 of its 2^28; an x86 program has only 2^8
/// to begin with, so there nothing above a page is accepted.
const fn max_align(arch: Arch) -> u64 {
    match arch {
        Arch::X86_64 => 0x20_0000,
        Arch::Aarch64 | Arch::Arm => 0x1_0000,
        // Nothing is Present on an architecture not known here ([`inspect`]).
        Arch::X86 | Arch::Other => MIN_PAGE,
    }
}

/// `p_align` leaves the kernel a choice of load address. 0 and 1 ask for nothing; a value that is
/// not a power of two is not valid, and what a loader makes of it is not for a checker to guess.
const fn alignment_ok(arch: Arch, align: u64) -> bool {
    align <= 1 || (align.is_power_of_two() && align <= max_align(arch))
}

/// Whether an image of this class is one that `arch`'s kernels and loaders read as it is read here.
/// The Linux kernel picks its ELF reader by `e_machine` and never looks at `EI_CLASS`, so for an
/// image whose two disagree the headers read here are not the ones it would run. x32 and ILP32 images
/// disagree too, and are not supported.
const fn class_fits(arch: Arch, is_64: bool) -> bool {
    match arch {
        Arch::X86_64 | Arch::Aarch64 => is_64,
        Arch::X86 | Arch::Arm => !is_64,
        // Not known here: such an image gets no Present finding at all ([`inspect`]).
        Arch::Other => true,
    }
}

/// The program interpreters known to apply what the headers say: glibc's and musl's loaders, at the
/// path each architecture's ABI gives them. Any other may leave the stack executable or RELRO writable.
fn known_loader(arch: Arch, path: &[u8]) -> bool {
    let known: &[&[u8]] = match arch {
        Arch::X86_64 => &[b"/lib64/ld-linux-x86-64.so.2", b"/lib/ld-musl-x86_64.so.1"],
        Arch::X86 => &[b"/lib/ld-linux.so.2", b"/lib/ld-musl-i386.so.1"],
        Arch::Aarch64 => &[b"/lib/ld-linux-aarch64.so.1", b"/lib/ld-musl-aarch64.so.1"],
        Arch::Arm => &[
            b"/lib/ld-linux-armhf.so.3",
            b"/lib/ld-linux.so.3",
            b"/lib/ld-musl-armhf.so.1",
            b"/lib/ld-musl-arm.so.1",
        ],
        Arch::Other => &[],
    };
    known.contains(&path)
}

/// One `PT_LOAD`.
#[derive(Clone, Copy)]
struct Load {
    vaddr: u64,
    memsz: u64,
    offset: u64,
    filesz: u64,
    writable: bool,
}

impl Load {
    /// Every page of this segment lies below every page of `next`. By the smallest page ([`MIN_PAGE`]):
    /// an image linked for 4 KiB pages is an ordinary one.
    fn ends_before(&self, next: &Self) -> bool {
        self.vaddr
            .checked_add(self.memsz)
            .and_then(|end| end.checked_next_multiple_of(MIN_PAGE))
            .is_some_and(|end| end <= next.vaddr & !(MIN_PAGE - 1))
    }
}

/// The image as the loader maps it: its `PT_LOAD` segments, in order, and the page size.
struct Layout {
    loads: Vec<Load>,
    page: u64,
}

impl Layout {
    const fn floor(&self, at: u64) -> u64 {
        at & !(self.page - 1)
    }

    fn ceil(&self, at: u64) -> Option<u64> {
        Some(self.floor(at.checked_add(self.page - 1)?))
    }

    /// The file offset the loader takes the bytes at `[vaddr, vaddr + size)` from, or `None` if no
    /// file bytes are mapped there. Segments are mapped in order and each replaces whole pages of
    /// the ones before it, so the answer is the last `PT_LOAD` whose pages touch the range, and
    /// only if the range lies inside that segment's file-backed part.
    fn file_offset(&self, vaddr: u64, size: u64) -> Option<u64> {
        let end = vaddr.checked_add(size.max(1))?;
        let (first, last) = (self.floor(vaddr), self.ceil(end)?);
        let load = self.loads.iter().rev().find(|load| {
            let start = self.floor(load.vaddr);
            load.vaddr
                .checked_add(load.memsz)
                .and_then(|e| self.ceil(e))
                .is_none_or(|stop| start < last && first < stop)
        })?;
        let file_end = load.vaddr.checked_add(load.filesz)?;
        if vaddr < load.vaddr || end > file_end {
            return None;
        }
        load.offset.checked_add(vaddr - load.vaddr)
    }

    /// The address the kernel tells the loader to read the program headers at, for a table of `size`
    /// bytes at file offset `offset`; `None` unless every kernel gives the same address and the bytes
    /// mapped there are the table itself.
    ///
    /// Linux 5.18 and later take the last `PT_LOAD` whose file bytes hold `offset`. Earlier kernels
    /// add `offset` to where the first `PT_LOAD` puts file offset 0, wherever that leads.
    fn header_table(&self, offset: u64, size: u64) -> Option<u64> {
        let holder = self.loads.iter().rev().find(|load| {
            offset
                .checked_sub(load.offset)
                .is_some_and(|at| at < load.filesz)
        })?;
        let address = holder.vaddr.checked_add(offset - holder.offset)?;
        let first = self.loads.first()?;
        let earlier = first.vaddr.checked_add(offset)?.checked_sub(first.offset)?;
        (address == earlier && self.file_offset(address, size) == Some(offset)).then_some(address)
    }

    /// `[start, end)` lies inside the memory of one writable `PT_LOAD`: from its address to the end
    /// of its last page. The segment is mapped in whole pages, so the rest of that page is part of
    /// it on every kernel when rounded by the smallest page ([`MIN_PAGE`]); linkers end RELRO
    /// there.
    fn in_writable(&self, start: u64, end: u64) -> bool {
        self.loads.iter().any(|load| {
            load.writable
                && start >= load.vaddr
                && load
                    .vaddr
                    .checked_add(load.memsz)
                    .and_then(|e| e.checked_add(MIN_PAGE - 1))
                    .is_some_and(|e| end <= e & !(MIN_PAGE - 1))
        })
    }
}

/// The bytes of a segment, as the loader sees them: its file range must be the one mapped at its
/// address. `None` if it is not.
fn mapped<P: ProgramHeader<Endian = Endianness>>(
    ph: &P,
    endian: Endianness,
    layout: &Layout,
) -> Option<(u64, u64)> {
    let (vaddr, offset, size) = (
        ph.p_vaddr(endian).into(),
        ph.p_offset(endian).into(),
        ph.p_filesz(endian).into(),
    );
    (layout.file_offset(vaddr, size) == Some(offset)).then_some((vaddr, size))
}

/// What one lookup in the loader's view costs the budget: it reads every `PT_LOAD` again, so it is
/// charged as reading their headers. Many note headers over many load headers cannot multiply the
/// work.
fn lookup_cost<H: FileHeader>(layout: &Layout) -> usize {
    layout
        .loads
        .len()
        .saturating_mul(size_of::<H::ProgramHeader>())
}

pub(crate) fn inspect<H>(data: &[u8], out: &mut BTreeMap<Property, Finding>) -> Result<Arch>
where
    H: FileHeader<Endian = Endianness>,
{
    let file = ElfFile::<H, &[u8]>::parse(data).map_err(|_| malformed("malformed ELF image"))?;
    let endian = file.endian();
    let etype = file.elf_header().e_type(endian);
    if etype != elf::ET_EXEC && etype != elf::ET_DYN {
        return Err(unsupported("ELF is not an executable or shared library"));
    }
    // `PN_XNUM` says that the number of program headers is in section 0. The kernel does not run such a
    // file, and no loader looks there: it reads 65,535 headers. Core files are the ones that use it.
    if file.elf_header().e_phnum(endian) == elf::PN_XNUM {
        return Err(malformed(
            "ELF program header count is not in the ELF header, where a loader reads it",
        ));
    }
    let arch = Arch::from_object(file.architecture());
    let is_64 = file.elf_header().is_type_64();
    if !class_fits(arch, is_64) {
        return Err(unsupported("ELF class does not fit the machine"));
    }
    let word: u64 = if is_64 { 8 } else { 4 };

    // The loader reads the dynamic section and the notes from memory, at their addresses, not at
    // their file offsets. Every property taken from segment contents comes from the bytes mapped
    // there (INV-015).
    //
    // A `PT_LOAD` with more file bytes than memory is refused, as the kernel refuses it in a
    // program and its interpreter. ld.so does not refuse it in a shared library: it maps the file
    // bytes to the end of their own last page, over pages of the segments before, so the memory
    // size would no longer say where a segment's bytes reach.
    let loads = file
        .elf_program_headers()
        .iter()
        .filter(|ph| ph.p_type(endian) == elf::PT_LOAD)
        .map(|ph| Load {
            vaddr: ph.p_vaddr(endian).into(),
            memsz: ph.p_memsz(endian).into(),
            offset: ph.p_offset(endian).into(),
            filesz: ph.p_filesz(endian).into(),
            writable: ph.p_flags(endian).0 & elf::PF_W.0 != 0,
        })
        .collect::<Vec<_>>();
    if loads.iter().any(|load| load.filesz > load.memsz) {
        return Err(malformed(
            "ELF loadable segment has more file bytes than memory",
        ));
    }
    // The kernel and glibc map nothing for a segment with no memory. musl's `map_library` counts it among
    // the others: where it has the lowest address, the whole image is mapped from its file offset first, and
    // the page at that address holds other bytes than those judged here. No linker writes one.
    if loads.iter().any(|load| load.memsz == 0) {
        return Err(malformed("ELF loadable segment has no memory"));
    }
    // A loader adds the address and the size in words of its own, and rounds the end up to a page. An end that
    // does not fit in one wraps, and the loader then maps or protects other pages than those judged here.
    if loads.iter().any(|load| {
        load.vaddr
            .checked_add(load.memsz)
            .and_then(|end| end.checked_next_multiple_of(page_size(arch)))
            .is_none_or(|end| !is_64 && end > u64::from(u32::MAX))
    }) {
        return Err(malformed(
            "ELF loadable segment does not end in the address space",
        ));
    }
    // Files are mapped in whole pages. Where the address and the file offset lie at different places
    // in a page, the kernel and glibc refuse the file, and musl rounds both down and maps other bytes
    // than the header names. The smallest page: an image linked for 4 KiB pages is an ordinary one.
    if loads
        .iter()
        .any(|load| load.filesz != 0 && (load.vaddr ^ load.offset) & (MIN_PAGE - 1) != 0)
    {
        return Err(malformed(
            "ELF loadable segment's address and file offset differ within a page",
        ));
    }
    // The ELF specification asks for loadable segments in rising order of address, and linkers give each
    // its own pages. Where two share a page, the loaders differ: the kernel and glibc map them in the
    // order of the table, so the last one is what the page holds, and musl's `map_library` maps the one
    // with the lowest address first, wherever it stands, and keeps it there. They also take the image's
    // lowest address from different headers: glibc from the first, musl from the lowest. In rising order
    // and with no shared page there is one answer, the one [`Layout`] gives.
    if !loads
        .windows(2)
        .all(|pair| matches!(pair, [one, next] if one.ends_before(next)))
    {
        return Err(malformed(
            "ELF loadable segments share a page or are not in order of address",
        ));
    }
    let layout = Layout {
        loads,
        page: page_size(arch),
    };
    // The kernel reads the program headers from the file, and the loader reads them again from
    // memory. Both must see the table that is judged here.
    let table_size = file
        .elf_program_headers()
        .len()
        .saturating_mul(size_of::<H::ProgramHeader>());
    let table = u64::try_from(table_size)
        .ok()
        .and_then(|size| layout.header_table(file.elf_header().e_phoff(endian).into(), size))
        .ok_or_else(|| {
            malformed("ELF program headers are not the bytes mapped at their address")
        })?;

    let mut scan = Scan {
        interp: None,
        needs_library: false,
        stack_exec: None,
        relro: Vec::new(),
        wx_segment: false,
        textrel: false,
        dynamic: None,
        flags: 0,
        flags1: 0,
        flags_any: 0,
        bind_now_tag: false,
        rpath: false,
        pltgot: Vec::new(),
        jmprel: Tag::default(),
        pltrelsz: Tag::default(),
        pltrel: Tag::default(),
        notes_ok: true,
        x86_features: None,
        aarch64_features: None,
    };
    // Up to 65,534 program headers can all cover the same bytes: the
    // interpreter, dynamic and note segments, and the PLT relocations, are charged to one budget.
    let mut budget = Budget::new(data);
    let mut charge = |bytes: usize| {
        if budget.spend(bytes) {
            Ok(())
        } else {
            Err(too_much_work("ELF program headers exceed the work limit"))
        }
    };
    let mut phdr_seen = false;
    // A header was seen whose address the loader reads with the load address that `PT_PHDR` gives.
    let mut base_used = false;
    // The kernel chooses a program's address when it maps the first `PT_LOAD`, and puts the others at
    // their distance from it. A first one with no file bytes maps nothing, and a program without an
    // interpreter then runs at the addresses in its headers. Not accepted with an interpreter either.
    //
    // A loader that is started on the program by name maps it itself. glibc's `_dl_map_segments` and
    // musl's `map_library` ask `mmap` for the address of the first or the lowest `PT_LOAD`, rounded down
    // to a page, and Linux gives the address that it is asked for if that is free. Only a request for 0
    // leaves the choice to the kernel. By the smallest page: from 4 KiB up, some kernel is asked for
    // another address than 0. The first is the lowest (above).
    let mut free_address = layout
        .loads
        .first()
        .is_some_and(|load| load.filesz != 0 && load.vaddr < MIN_PAGE);
    for ph in file.elf_program_headers() {
        let ptype = ph.p_type(endian);
        let pflags = ph.p_flags(endian).0;
        let executable = pflags & elf::PF_X.0 != 0;
        let writable = pflags & elf::PF_W.0 != 0;
        base_used |= [elf::PT_LOAD, elf::PT_DYNAMIC, elf::PT_INTERP, elf::PT_TLS].contains(&ptype);
        if ptype == elf::PT_LOAD {
            // The kernel maps the memory past a segment's file bytes writable, whatever `PF_W` says,
            // and executable if the segment is. Counted even where that memory ends in the last file
            // page, which stays read-only: how far a page reaches depends on the kernel.
            let zero_filled = ph.p_memsz(endian).into() > ph.p_filesz(endian).into();
            scan.wx_segment |= executable && (writable || zero_filled);
            free_address &= alignment_ok(arch, ph.p_align(endian).into());
        } else if ptype == elf::PT_PHDR {
            // ld.so takes the distance between this address and the one the kernel gives it as the
            // image's load address, and adds that to every other address in the image.
            if phdr_seen || ph.p_vaddr(endian).into() != table {
                return Err(malformed(
                    "ELF PT_PHDR is not the address of the program headers",
                ));
            }
            // glibc's `rtld_setup_main_map` walks the table once and adds the load address as it goes: to
            // what stands before `PT_PHDR` it adds 0, and reads that at another place than the one judged
            // here. musl adds it after its walk. The ELF specification puts `PT_PHDR` before every
            // loadable segment, and linkers write it first.
            if base_used {
                return Err(malformed(
                    "ELF PT_PHDR comes after a header that the loader needs it for",
                ));
            }
            phdr_seen = true;
        } else if ptype == elf::PT_INTERP {
            if scan.interp.is_some() {
                // The kernel uses one; which one is not for a checker to guess.
                return Err(malformed("ELF image has more than one interpreter"));
            }
            let interpreter = ph
                .interpreter(endian, data)
                .map_err(|_| malformed("malformed ELF interpreter"))?
                .unwrap_or_default();
            charge(interpreter.len().saturating_add(1))?;
            scan.interp = Some(known_loader(arch, interpreter));
        } else if ptype == elf::PT_GNU_STACK {
            scan.stack_exec = Some(scan.stack_exec.unwrap_or(false) | executable);
        } else if ptype == elf::PT_GNU_RELRO {
            scan.relro
                .push((ph.p_vaddr(endian).into(), ph.p_memsz(endian).into()));
        } else if ptype == elf::PT_DYNAMIC {
            charge(file_size(ph, endian))?;
            if scan.dynamic.is_some() {
                // The loader uses one; which one is not for a checker to guess.
                return Err(malformed("ELF image has more than one dynamic segment"));
            }
            charge(lookup_cost::<H>(&layout))?;
            let range = mapped(ph, endian, &layout).ok_or_else(|| {
                malformed("ELF dynamic segment is not the bytes mapped at its address")
            })?;
            let dynamic = ph
                .dynamic(endian, data)
                .map_err(|_| malformed("malformed ELF dynamic segment"))?
                .unwrap_or_default();
            scan.dynamic = Some(range);
            // The loader reads entries from the segment's address until DT_NULL, whatever its
            // size: without one inside the segment, it reads on into bytes this check never saw.
            let mut ended = false;
            for entry in dynamic {
                let tag = entry.tag(endian);
                let value = entry.val(endian);
                if tag == elf::DT_NULL {
                    ended = true;
                    break;
                } else if tag == elf::DT_NEEDED {
                    scan.needs_library = true;
                } else if tag == elf::DT_TEXTREL {
                    scan.textrel = true;
                } else if tag == elf::DT_FLAGS {
                    scan.flags = value;
                    scan.flags_any |= value;
                } else if tag == elf::DT_FLAGS_1 {
                    scan.flags1 = value;
                } else if tag == elf::DT_BIND_NOW {
                    scan.bind_now_tag = true;
                } else if tag == elf::DT_RPATH || tag == elf::DT_RUNPATH {
                    scan.rpath = true;
                } else if tag == elf::DT_PLTGOT {
                    scan.pltgot.push(value);
                } else if tag == elf::DT_JMPREL {
                    scan.jmprel.set(value);
                } else if tag == elf::DT_PLTRELSZ {
                    scan.pltrelsz.set(value);
                } else if tag == elf::DT_PLTREL {
                    scan.pltrel.set(value);
                }
            }
            if !ended {
                return Err(malformed("ELF dynamic segment has no DT_NULL entry"));
            }
        } else if ptype == elf::PT_GNU_PROPERTY || (ptype == elf::PT_NOTE && arch != Arch::Aarch64)
        {
            // On aarch64 the kernel and the loader take BTI from PT_GNU_PROPERTY only: a property
            // in another note segment turns nothing on.
            charge(file_size(ph, endian))?;
            charge(lookup_cost::<H>(&layout))?;
            let bytes = mapped(ph, endian, &layout).and_then(|_| note_bytes(ph, endian, data));
            match bytes {
                Some(bytes) => {
                    scan_notes(bytes, ph.p_align(endian).into(), endian, word, &mut scan);
                }
                None => scan.notes_ok = false,
            }
        }
    }
    if etype == elf::ET_DYN && scan.interp.is_some() && !phdr_seen {
        // Without PT_PHDR, ld.so cannot tell where the kernel put the program.
        return Err(malformed("position-independent ELF program has no PT_PHDR"));
    }

    let is_pie = if etype == elf::ET_DYN {
        if scan.interp.is_some() || scan.flags1 & elf::DF_1_PIE.0 != 0 {
            Finding::from_bool(free_address)
        } else {
            // A shared library: always relocatable, not a program.
            Finding::NotApplicable
        }
    } else {
        Finding::Absent
    };
    out.insert(Property::Pie, is_pie);
    // What these properties say is applied at the start by a loader: one known to do it
    // ([`known_loader`]), or for a shared library the loader of the program that uses it. A static
    // program has none, so its own start-up code has to, and no header shows that it does; nor does one
    // for an interpreter not known here. So their files can show an absence, never a presence. The kernel
    // applies `pie` and `wx-segments-absent` from the file, before any code of the program runs. (On
    // aarch64 it applies BTI to a static program too. That reads the same on purpose: one rule for all.)
    //
    // A static program can name a loader, which starts it, and then its own start-up code decides again.
    // One that needs no shared library has its C library inside, if it has any, so it counts as static.
    // **That is no proof for the others:** a file can name a library that it does not use, and a program
    // can undo at any time what the loader did. No rule on the file alone can see either.
    let unknown_start = match scan.interp {
        None => is_pie != Finding::NotApplicable,
        Some(known) => !known || !scan.needs_library,
    };
    let applied_at_start = |present: bool| {
        if present && unknown_start {
            Finding::NotInspectable
        } else {
            Finding::from_bool(present)
        }
    };
    out.insert(
        Property::Nx,
        applied_at_start(scan.stack_exec == Some(false)),
    );

    // Text relocations make the loader map the text writable, whatever the program headers say.
    let mut wx = scan.wx_segment || scan.textrel || scan.flags_any & elf::DF_TEXTREL.0 != 0;
    let mut debug_info = false;
    let mut section_name_error = false;
    // Every section name may point into one long, unterminated `.shstrtab`: names are charged to a
    // budget, and the first that cannot be read, or does not fit, ends the reading of names.
    let mut names = Budget::new(data);
    for section in file.sections() {
        let flags = match section.flags() {
            object::SectionFlags::Elf { sh_flags, .. } => sh_flags.0,
            _ => 0,
        };
        let wanted = elf::SHF_ALLOC.0 | elf::SHF_WRITE.0 | elf::SHF_EXECINSTR.0;
        wx |= flags & wanted == wanted;
        if section_name_error {
            continue;
        }
        match section.name_bytes() {
            Ok(name) if names.spend(name.len().saturating_add(1)) => {
                debug_info |= name.starts_with(b".debug_") || name.starts_with(b".zdebug_");
            }
            _ => section_name_error = true,
        }
    }
    out.insert(Property::WxSegmentsAbsent, Finding::from_bool(!wx));
    out.insert(
        Property::DebugInfoSeparated,
        if debug_info {
            Finding::Absent
        } else if section_name_error {
            Finding::NotInspectable
        } else {
            Finding::Present
        },
    );

    let full_relro = match relro_range(&scan, &layout, word) {
        // How much of the range a kernel protects depends on a page size not known here.
        Ok(_) if arch == Arch::Other => Finding::NotInspectable,
        Ok(_) if unknown_start => Finding::NotInspectable,
        Ok(protected) => {
            plt_slots_covered::<H>(data, endian, arch, &layout, &scan, protected, &mut charge)?
        }
        Err(finding) => finding,
    };
    out.insert(Property::FullRelro, full_relro);
    out.insert(Property::NoRpath, Finding::from_bool(!scan.rpath));
    out.insert(Property::StackProtector, stack_protector(&file, data));

    let x86 = matches!(arch, Arch::X86_64 | Arch::X86);
    let feature = |bits: Option<u32>, mask: u32| {
        if !scan.notes_ok {
            Finding::NotInspectable
        } else {
            applied_at_start(bits.is_some_and(|b| b & mask != 0))
        }
    };
    out.insert(
        Property::CetShadowStack,
        if x86 {
            feature(scan.x86_features, elf::GNU_PROPERTY_X86_FEATURE_1_SHSTK)
        } else {
            Finding::NotApplicable
        },
    );
    out.insert(
        Property::IndirectBranchTracking,
        if x86 {
            feature(scan.x86_features, elf::GNU_PROPERTY_X86_FEATURE_1_IBT)
        } else if arch == Arch::Aarch64 {
            feature(
                scan.aarch64_features,
                elf::GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
            )
        } else {
            Finding::NotApplicable
        },
    );

    out.insert(Property::HighEntropyAslr, Finding::NotApplicable);
    out.insert(Property::ControlFlowGuard, Finding::NotApplicable);
    out.insert(Property::CodeSignatureBlobPresent, Finding::NotApplicable);
    if arch == Arch::Other {
        // Which class and byte order this machine's kernel reads is not known here, so nothing shows
        // that it would run the headers judged above.
        for finding in out.values_mut() {
            if *finding == Finding::Present {
                *finding = Finding::NotInspectable;
            }
        }
    }
    Ok(arch)
}

/// Full RELRO: after start-up, the loader makes the relocated data read-only, and binds every
/// function then, so nothing it relocated stays writable. A `PT_GNU_RELRO` header is not enough on
/// its own: it must protect at least one whole page, lie in a writable `PT_LOAD`, and cover the
/// dynamic section, the GOT `DT_PLTGOT` names and every slot the PLT relocations write
/// ([`plt_slots_covered`]). All of it is read from the image as the loader maps it; section
/// headers, which the loader never reads, are not evidence.
///
/// An image with no dynamic section is not inspectable: a static program that is not
/// position-independent has PLT slots too (one for each `IFUNC`, such as `strlen`), and only the
/// linker's symbols say where they are.
///
/// The loader rounds both ends down to the page of the kernel it runs on. The end is rounded down
/// by the largest page of the architecture, and the start by the smallest ([`MIN_PAGE`]), so the
/// range counted is one every kernel for the architecture protects.
///
/// Returns the protected range, `[low, high)`, or the finding if it is already decided.
fn relro_range(
    scan: &Scan,
    layout: &Layout,
    word: u64,
) -> core::result::Result<(u64, u64), Finding> {
    let &[(start, size)] = scan.relro.as_slice() else {
        return Err(if scan.relro.is_empty() {
            Finding::Absent
        } else {
            // The loader keeps the last; a checker should not pick.
            Finding::NotInspectable
        });
    };
    // Immediate binding: DT_FLAGS BIND_NOW, DT_FLAGS_1 NOW or the old DT_BIND_NOW tag. An image with
    // no dynamic section has no lazy binding.
    let bind_now = scan.dynamic.is_none()
        || scan.bind_now_tag
        || scan.flags & elf::DF_BIND_NOW.0 != 0
        || scan.flags1 & elf::DF_1_NOW.0 != 0;
    if !bind_now {
        return Err(Finding::Absent);
    }
    let end = start.checked_add(size).ok_or(Finding::Absent)?;
    let protected = (start & !(MIN_PAGE - 1), layout.floor(end));
    if protected.0 >= protected.1 || !layout.in_writable(start, end) {
        return Err(Finding::Absent);
    }
    let (at, len) = scan.dynamic.ok_or(Finding::NotInspectable)?;
    if !covers(protected, at, len) {
        return Err(Finding::Absent);
    }
    if !scan.pltgot.iter().all(|&at| covers(protected, at, word)) {
        return Err(Finding::Absent);
    }
    Ok(protected)
}

/// `[at, at + len)` (at least one byte) lies inside `[low, high)`.
fn covers((low, high): (u64, u64), at: u64, len: u64) -> bool {
    at >= low && at.checked_add(len.max(1)).is_some_and(|end| end <= high)
}

/// `kind` is the relocation type that `arch`'s ABI defines to do nothing: a loader skips the entry
/// and writes nowhere, whatever its `r_offset` says. Only that one type counts, by its name in each
/// ABI; any other, one not known here included, is taken to write its slot.
fn writes_nothing(arch: Arch, kind: elf::RelocationType) -> bool {
    match arch {
        Arch::X86_64 => kind == elf::R_X86_64_NONE,
        Arch::X86 => kind == elf::R_386_NONE,
        Arch::Aarch64 => kind == elf::R_AARCH64_NONE,
        Arch::Arm => kind == elf::R_ARM_NONE,
        // Not reached today: `full-relro` is not inspectable on such an architecture, decided before
        // the PLT slots are read. Its relocation types are not known here, so if that ever moves,
        // no entry is excused.
        Arch::Other => false,
    }
}

/// `kind` is `arch`'s TLS descriptor relocation. It writes two words, a function pointer and its
/// argument, where every other type counts as one.
fn writes_two_words(arch: Arch, kind: elf::RelocationType) -> bool {
    match arch {
        Arch::X86_64 => kind == elf::R_X86_64_TLSDESC,
        Arch::X86 => kind == elf::R_386_TLS_DESC,
        Arch::Aarch64 => kind == elf::R_AARCH64_TLSDESC,
        Arch::Arm => kind == elf::R_ARM_TLS_DESC,
        // Not reached today, as in `writes_nothing`.
        Arch::Other => false,
    }
}

/// Full RELRO's last part: every GOT slot the PLT relocations (`DT_JMPREL`) write lies in the
/// `protected` range, read where the loader reads the relocations. An entry that writes nothing
/// ([`writes_nothing`]) has no slot: GNU ld 2.44 leaves one, at address 0, in some static
/// position-independent programs. A TLS descriptor's slot is two words ([`writes_two_words`]). Not
/// inspectable if the table cannot be read there.
fn plt_slots_covered<H>(
    data: &[u8],
    endian: Endianness,
    arch: Arch,
    layout: &Layout,
    scan: &Scan,
    protected: (u64, u64),
    charge: &mut impl FnMut(usize) -> Result<()>,
) -> Result<Finding>
where
    H: FileHeader<Endian = Endianness>,
{
    let (jmprel, size, kind) = (scan.jmprel, scan.pltrelsz, scan.pltrel);
    if jmprel.count == 0 && size.count == 0 {
        return Ok(Finding::Present);
    }
    if jmprel.count != 1 || size.count != 1 || kind.count != 1 {
        return Ok(Finding::NotInspectable);
    }
    let kind = i64::try_from(kind.value).ok();
    let rela = if kind == Some(elf::DT_RELA.0) {
        true
    } else if kind == Some(elf::DT_REL.0) {
        false
    } else {
        return Ok(Finding::NotInspectable);
    };
    let entry = if rela {
        size_of::<H::Rela>()
    } else {
        size_of::<H::Rel>()
    };
    let word = if size_of::<H::Word>() == 8 { 8 } else { 4 };
    let Ok(entry) = u64::try_from(entry) else {
        return Ok(Finding::NotInspectable);
    };
    if size.value % entry != 0 {
        return Ok(Finding::NotInspectable);
    }
    charge(lookup_cost::<H>(layout))?;
    // A segment's file size is only what its header says: the table must lie inside the data too,
    // before its size is charged.
    let data_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let Some(offset) = layout.file_offset(jmprel.value, size.value).filter(|&at| {
        at.checked_add(size.value)
            .is_some_and(|end| end <= data_len)
    }) else {
        return Ok(Finding::NotInspectable);
    };
    let (Ok(bytes), Ok(count)) = (
        usize::try_from(size.value),
        usize::try_from(size.value / entry),
    ) else {
        return Ok(Finding::NotInspectable);
    };
    charge(bytes)?;
    let covered = |kind, at: u64| {
        let len = if writes_two_words(arch, kind) {
            2 * word
        } else {
            word
        };
        writes_nothing(arch, kind) || covers(protected, at, len)
    };
    let all = if rela {
        data.read_slice_at::<H::Rela>(offset, count).map(|rels| {
            // Not MIPS, whose 64-bit little-endian form packs `r_info` differently: its
            // `full-relro` is decided before this.
            rels.iter()
                .all(|r| covered(r.r_type(endian, false), r.r_offset(endian).into()))
        })
    } else {
        data.read_slice_at::<H::Rel>(offset, count).map(|rels| {
            rels.iter()
                .all(|r| covered(r.r_type(endian), r.r_offset(endian).into()))
        })
    };
    Ok(all.map_or(Finding::NotInspectable, Finding::from_bool))
}

/// A segment's size in the file, saturated to `usize`.
fn file_size<P: ProgramHeader<Endian = Endianness>>(ph: &P, endian: Endianness) -> usize {
    let size: u64 = ph.p_filesz(endian).into();
    usize::try_from(size).unwrap_or(usize::MAX)
}

/// Read the GNU property note of one `PT_NOTE` or `PT_GNU_PROPERTY` segment as the loader reads it
/// (glibc's `_dl_process_pt_gnu_property` and, on x86, `_dl_process_property_note`), never more
/// loosely, so that a property counts only if the loader would turn it on:
///
/// - a segment whose `p_align` is not the word size (8 in ELF64, 4 in ELF32) is skipped;
/// - only the bytes both in the file and in memory, `min(p_filesz, p_memsz)`, are read;
/// - the segment holds one `NT_GNU_PROPERTY_TYPE_0` note named `GNU`: a second one makes the
///   segment say nothing is on (glibc on x86 drops both, on aarch64 reads only the first);
/// - its descriptor is at least 8 bytes and a whole number of words, its properties come in
///   ascending order of type and fit it, and a `FEATURE_1_AND` property is exactly 4 bytes. A
///   note that breaks any of these says nothing is on, as the loader then turns nothing on;
/// - a note that has no `FEATURE_1_AND` property says nothing is on;
/// - a segment with no GNU property note says nothing is on: glibc on x86 reads the note segments
///   from the last, and the first it reads decides, even one with no property note.
///
/// The kernel reads the same note for a static image or the interpreter, more strictly still: it
/// refuses to run one it cannot parse, so it never runs one with less than this counts. A note
/// whose name or descriptor runs past the segment makes the property findings not inspectable;
/// that does not fail the whole image.
fn scan_notes(bytes: &[u8], align: u64, endian: Endianness, word: u64, scan: &mut Scan) {
    if align != word {
        return;
    }
    match property_note(bytes, endian, word) {
        Note::Unreadable => scan.notes_ok = false,
        Note::Features { x86, aarch64 } => {
            and_feature(&mut scan.x86_features, x86);
            and_feature(&mut scan.aarch64_features, aarch64);
        }
    }
}

/// The bytes of a note segment that are both in the file and in memory.
fn note_bytes<'data, P: ProgramHeader<Endian = Endianness>>(
    ph: &P,
    endian: Endianness,
    data: &'data [u8],
) -> Option<&'data [u8]> {
    let bytes = ph.data(endian, data).ok()?;
    let memsz: u64 = ph.p_memsz(endian).into();
    let len = usize::try_from(memsz).map_or(bytes.len(), |m| m.min(bytes.len()));
    bytes.get(..len)
}

/// What one note segment says about the `FEATURE_1_AND` properties.
enum Note {
    /// The notes run past the segment.
    Unreadable,
    /// The x86 and aarch64 `FEATURE_1_AND` bits the loader would act on; 0 if it would act on
    /// none.
    Features { x86: u32, aarch64: u32 },
}

/// The 4-byte word at `at`, in the image's byte order.
fn u32_at(bytes: &[u8], at: u64, endian: Endianness) -> Option<u32> {
    let at = usize::try_from(at).ok()?;
    let word: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(endian.read_u32(word))
}

fn align_up(value: u64, align: u64) -> Option<u64> {
    Some(value.checked_add(align - 1)? & !(align - 1))
}

/// One note of a segment.
struct NoteEntry {
    ntype: u32,
    /// The name is `GNU`.
    gnu: bool,
    /// Where the descriptor starts, and its size. It lies inside the segment.
    desc: u64,
    descsz: u64,
    /// Where the next note starts.
    next: u64,
}

/// The note at `at`, with its name and descriptor padded to `align`, or `None` if it runs past the
/// segment. As glibc's `ELF_NOTE_DESC_OFFSET` and `ELF_NOTE_NEXT_OFFSET`: the header and the name,
/// then the descriptor, each padded.
fn note_at(bytes: &[u8], at: u64, endian: Endianness, align: u64) -> Option<NoteEntry> {
    const GNU: &[u8] = b"GNU\0";
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let namesz = u32_at(bytes, at, endian)?;
    let descsz = u64::from(u32_at(bytes, at.checked_add(4)?, endian)?);
    let ntype = u32_at(bytes, at.checked_add(8)?, endian)?;
    let name = at.checked_add(12)?;
    let desc = align_up(name.checked_add(u64::from(namesz))?, align)?;
    // The note's own bytes must lie in the segment; the padding after the last one need not.
    let desc_end = desc.checked_add(descsz).filter(|&end| end <= len)?;
    let gnu = namesz == 4
        && usize::try_from(name)
            .ok()
            .and_then(|n| bytes.get(n..n.checked_add(4)?))
            == Some(GNU);
    Some(NoteEntry {
        ntype,
        gnu,
        desc,
        descsz,
        next: align_up(desc_end, align)?,
    })
}

/// A note starts at `at`: glibc reads one while its 12-byte header starts before the end, and stops
/// at the first that would start past it.
fn note_starts(bytes: &[u8], at: u64) -> bool {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    at.checked_add(12).is_some_and(|end| end < len)
}

/// The segment's GNU property note, walked as glibc walks it ([`scan_notes`]).
fn property_note(bytes: &[u8], endian: Endianness, word: u64) -> Note {
    const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
    const NONE: Note = Note::Features { x86: 0, aarch64: 0 };
    let mut found = None;
    let mut at: u64 = 0;
    while note_starts(bytes, at) {
        let Some(note) = note_at(bytes, at, endian, word) else {
            return Note::Unreadable;
        };
        if note.gnu && note.ntype == NT_GNU_PROPERTY_TYPE_0 {
            if found.is_some() {
                return NONE;
            }
            found = Some(properties(bytes, note.desc, note.descsz, endian, word));
        }
        at = note.next;
    }
    found.unwrap_or(NONE)
}

/// The properties of one GNU property note's descriptor, `[desc, desc + size)`, which lies inside
/// `bytes`.
fn properties(bytes: &[u8], desc: u64, size: u64, endian: Endianness, word: u64) -> Note {
    const NONE: Note = Note::Features { x86: 0, aarch64: 0 };
    if size < 8 || !size.is_multiple_of(word) {
        return NONE;
    }
    let end = desc + size;
    let (mut x86, mut aarch64) = (None, None);
    let mut at = desc;
    let mut last = 0;
    loop {
        let (Some(pr_type), Some(datasz)) =
            (u32_at(bytes, at, endian), u32_at(bytes, at + 4, endian))
        else {
            return Note::Unreadable;
        };
        if pr_type < last {
            return NONE;
        }
        let value = at + 8;
        if value.checked_add(u64::from(datasz)).is_none_or(|e| e > end) {
            return NONE;
        }
        last = pr_type;
        let slot = if pr_type == elf::GNU_PROPERTY_X86_FEATURE_1_AND.0 {
            Some(&mut x86)
        } else if pr_type == elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND.0 {
            Some(&mut aarch64)
        } else {
            None
        };
        if let Some(slot) = slot {
            let Some(bits) = u32_at(bytes, value, endian).filter(|_| datasz == 4) else {
                return NONE;
            };
            // A repeated property: glibc on x86 keeps the last, on aarch64 the first. Both count.
            and_feature(slot, bits);
        }
        let Some(next) = align_up(u64::from(datasz), word).and_then(|d| value.checked_add(d))
        else {
            return NONE;
        };
        at = next;
        if end.saturating_sub(at) < 8 {
            break;
        }
    }
    Note::Features {
        x86: x86.unwrap_or(0),
        aarch64: aarch64.unwrap_or(0),
    }
}

/// The image imports the stack-protector failure handler: an undefined reference, resolved by
/// the loader. A defined `__stack_chk_fail` is the C library's own handler (a static image
/// carries it whether or not any code uses it), so it proves nothing about the image's code and
/// is not counted. Only a file with a symbol table can
/// answer: with none (stripped static image, no section headers) the answer is not inspectable.
/// So is a table with an unreadable name, or names that do not fit the work budget, when no
/// table shows the import.
fn stack_protector<'data, H>(file: &ElfFile<'data, H, &'data [u8]>, data: &'data [u8]) -> Finding
where
    H: FileHeader<Endian = Endianness>,
{
    const NAMES: [&[u8]; 2] = [b"__stack_chk_fail", b"__stack_chk_fail_local"];
    let mut walks = Vec::with_capacity(2);
    if file.symbol_table().is_some() {
        walks.push(imported(file.symbols(), &NAMES, &mut Budget::new(data)));
    }
    if file.dynamic_symbol_table().is_some() {
        walks.push(imported(
            file.dynamic_symbols(),
            &NAMES,
            &mut Budget::new(data),
        ));
    }
    if walks.contains(&Walk::Found) {
        Finding::Present
    } else if walks.is_empty() || walks.contains(&Walk::Unreadable) {
        Finding::NotInspectable
    } else {
        Finding::Absent
    }
}
