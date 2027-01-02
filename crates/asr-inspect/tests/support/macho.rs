// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A builder for small synthetic 64-bit little-endian Mach-O images, test-only.

const MH_EXECUTE: u32 = 2;
pub const MH_PIE: u32 = 0x0020_0000;
pub const CPU_X86_64: u32 = 0x0100_0007;

const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x2;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_SOURCE_VERSION: u32 = 0x2a;
/// Commands that say nothing of hardening. Every linker writes more than this; an image with two or three
/// commands in all is refused.
const OTHERS: usize = 4;

/// A segment: name, `initprot` and section names.
#[derive(Clone)]
pub struct Seg {
    pub name: &'static str,
    pub initprot: u32,
    pub sections: Vec<&'static str>,
}

/// Description of a minimal Mach-O image.
#[derive(Clone)]
pub struct MachoSpec {
    pub cputype: u32,
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<Seg>,
    /// Undefined symbols in an `LC_SYMTAB`. `None`: no symbol table command.
    pub symbols: Option<Vec<&'static str>>,
    /// Every symbol's name points at the first symbol's string, as a crafted image may.
    pub shared_names: bool,
    pub code_signature: bool,
}

impl MachoSpec {
    /// A hardened x86_64 PIE executable.
    pub fn hardened() -> Self {
        Self {
            cputype: CPU_X86_64,
            filetype: MH_EXECUTE,
            flags: MH_PIE,
            segments: vec![
                Seg {
                    name: "__TEXT",
                    initprot: 5,
                    sections: vec!["__text"],
                },
                Seg {
                    name: "__DATA",
                    initprot: 3,
                    sections: vec!["__data"],
                },
            ],
            symbols: Some(vec!["___stack_chk_fail"]),
            shared_names: false,
            code_signature: true,
        }
    }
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

fn name16(out: &mut Vec<u8>, name: &str) {
    let mut raw = [0_u8; 16];
    for (slot, byte) in raw.iter_mut().zip(name.bytes()) {
        *slot = byte;
    }
    out.extend_from_slice(&raw);
}

/// Build the image.
pub fn build(spec: &MachoSpec) -> Result<Vec<u8>, String> {
    let mut cmds_len = 16 * OTHERS;
    let mut ncmds = OTHERS;
    for seg in &spec.segments {
        cmds_len += 72 + 80 * seg.sections.len();
        ncmds += 1;
    }
    if spec.symbols.is_some() {
        cmds_len += 24;
        ncmds += 1;
    }
    if spec.code_signature {
        cmds_len += 16;
        ncmds += 1;
    }
    let body = 32 + cmds_len;

    let mut strtab: Vec<u8> = vec![0];
    let mut nlist: Vec<u8> = Vec::new();
    let nsyms = spec.symbols.as_ref().map_or(0, Vec::len);
    for (index, name) in spec.symbols.iter().flatten().enumerate() {
        let strx = if spec.shared_names && index > 0 {
            1
        } else {
            strtab.len()
        };
        put_u32(&mut nlist, to_u32(strx)?);
        nlist.push(0x01); // N_EXT, undefined
        nlist.push(0);
        put_u16(&mut nlist, 0);
        put_u64(&mut nlist, 0);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    let symoff = body;
    let stroff = symoff + nlist.len();
    let sigoff = stroff + strtab.len();

    let mut out: Vec<u8> = Vec::new();
    put_u32(&mut out, 0xfeed_facf);
    put_u32(&mut out, spec.cputype);
    put_u32(&mut out, 3); // cpusubtype
    put_u32(&mut out, spec.filetype);
    put_u32(&mut out, to_u32(ncmds)?);
    put_u32(&mut out, to_u32(cmds_len)?);
    put_u32(&mut out, spec.flags);
    put_u32(&mut out, 0);
    for seg in &spec.segments {
        put_u32(&mut out, LC_SEGMENT_64);
        put_u32(&mut out, to_u32(72 + 80 * seg.sections.len())?);
        name16(&mut out, seg.name);
        put_u64(&mut out, 0); // vmaddr
        put_u64(&mut out, 0x1000); // vmsize
        put_u64(&mut out, 0); // fileoff
        put_u64(&mut out, 0); // filesize
        put_u32(&mut out, seg.initprot); // maxprot
        put_u32(&mut out, seg.initprot);
        put_u32(&mut out, to_u32(seg.sections.len())?);
        put_u32(&mut out, 0);
        for section in &seg.sections {
            name16(&mut out, section);
            name16(&mut out, seg.name);
            put_u64(&mut out, 0); // addr
            put_u64(&mut out, 0); // size
            out.extend_from_slice(&[0; 32]); // offset, align, reloff, nreloc, flags, reserved
        }
    }
    if spec.symbols.is_some() {
        put_u32(&mut out, LC_SYMTAB);
        put_u32(&mut out, 24);
        put_u32(&mut out, to_u32(symoff)?);
        put_u32(&mut out, to_u32(nsyms)?);
        put_u32(&mut out, to_u32(stroff)?);
        put_u32(&mut out, to_u32(strtab.len())?);
    }
    if spec.code_signature {
        put_u32(&mut out, LC_CODE_SIGNATURE);
        put_u32(&mut out, 16);
        put_u32(&mut out, to_u32(sigoff)?);
        put_u32(&mut out, 8);
    }
    for _ in 0..OTHERS {
        put_u32(&mut out, LC_SOURCE_VERSION);
        put_u32(&mut out, 16);
        put_u64(&mut out, 0);
    }
    out.extend_from_slice(&nlist);
    out.extend_from_slice(&strtab);
    if spec.code_signature {
        out.extend_from_slice(&[0; 8]);
    }
    Ok(out)
}
