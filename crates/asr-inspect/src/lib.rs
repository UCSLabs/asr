// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! asr-inspect: verify the compiled artefact, not the compiler flags.
//!
//! [`inspect`] reads a built executable or shared library (ELF, PE or Mach-O) and reports, per
//! hardening [`Property`], whether it is really present in the file. [`check`] turns a list of
//! required properties into failures. The rule behind both: an unknown is never a pass. A
//! property that cannot be seen is [`Finding::NotInspectable`], one that does not exist for this
//! format is [`Finding::NotApplicable`], and [`check`] fails a requirement on either (INV-015).
//! [`Requirements`] reads the per-format lists that `asr-policy artefact-requirements` writes from
//! a policy's `[build.artefact]` section, so a release can check each binary against its own
//! format's list (INV-016).
//!
//! The input is untrusted. It is size-limited ([`MAX_INPUT_BYTES`]), parsed strictly and never
//! causes a panic; a malformed image is an error, not a guess. The work is bounded by the input's
//! size too: tables that share or overlap data (import descriptors that share one thunk list,
//! symbols or sections that share one long name, program headers that cover the same bytes) are
//! read against a budget of a few times the input's size ([`WORK_FACTOR`]), so a crafted image
//! cannot make the work grow with the product of two counts.
//!
//! Findings describe what the file contains. They do not prove that every function was built with
//! a feature (a stack-protector finding means the image imports the guard's failure handler, so
//! some code calls it; on PE a security cookie alone, which the C runtime sets up for every
//! image, proves nothing and reads as not inspectable), and `code-signature-blob-present` does not validate any signature.
//!
//! **Nor do they say what the program does once it runs.** They say what the kernel and the loader apply at its
//! start. Any program can undo that, and a file made to mislead can read as present and run without the
//! protection. This finds a build that lost one. It is no judgement on who built it.

mod elf;
mod macho;
mod pe;
mod requirements;

pub use requirements::{MAX_REQUIREMENTS_BYTES, REQUIREMENTS_HEADER, Requirements};

use std::collections::BTreeMap;
use std::fmt;

use asr_core::{Error, ErrorKind, Result};
use object::{Architecture, Endianness, FileKind};

/// The largest input [`inspect`] accepts: 1 GiB. Larger inputs are refused with
/// [`ErrorKind::ResourceLimit`] before any parsing.
pub const MAX_INPUT_BYTES: u64 = 1 << 30;

/// How many times over its own size one walk of an image's tables may read it. A well-formed
/// image reads each byte of a table about once; past the budget, the walk stops, and what it was
/// looking for is [`Finding::NotInspectable`] (names, imports) or the inspection fails with
/// [`ErrorKind::ResourceLimit`] (program headers).
pub const WORK_FACTOR: usize = 4;

/// The bytes one walk of an image's tables may still read: [`WORK_FACTOR`] times the input.
pub(crate) struct Budget(usize);

impl Budget {
    pub(crate) const fn new(input: &[u8]) -> Self {
        Self(input.len().saturating_mul(WORK_FACTOR))
    }

    /// Charge `bytes`. `false` once the budget is spent: the walk must stop.
    pub(crate) const fn spend(&mut self, bytes: usize) -> bool {
        match self.0.checked_sub(bytes) {
            Some(left) => {
                self.0 = left;
                true
            }
            None => {
                self.0 = 0;
                false
            }
        }
    }
}

/// What one walk of a symbol or import table found, looking for a stack-protector function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Walk {
    /// An import of one of the names.
    Found,
    /// The whole table was read, and none is imported.
    NotFound,
    /// A name could not be read, or the budget ran out: the table proves nothing.
    Unreadable,
}

/// Walk `symbols` for an undefined (imported) symbol named one of `names`. Each name read is
/// charged to `budget` (with its NUL); the first name that cannot be read, or does not fit the
/// budget, ends the walk as [`Walk::Unreadable`], so one unterminated string table is scanned at
/// most once.
pub(crate) fn imported<'data, S: object::ObjectSymbol<'data>>(
    symbols: impl Iterator<Item = S>,
    names: &[&[u8]],
    budget: &mut Budget,
) -> Walk {
    for symbol in symbols {
        if !symbol.is_undefined() {
            continue;
        }
        match symbol.name_bytes() {
            Ok(name) if budget.spend(name.len().saturating_add(1)) => {
                if names.contains(&name) {
                    return Walk::Found;
                }
            }
            _ => return Walk::Unreadable,
        }
    }
    Walk::NotFound
}

/// The container format of an inspected image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// ELF (Linux, BSD), 32 or 64 bit.
    Elf,
    /// PE/COFF (Windows), PE32 or PE32+.
    Pe,
    /// Mach-O (Apple), a single architecture slice. Universal (fat) files are not supported.
    MachO,
}

impl Format {
    /// A stable lower-case name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Pe => "pe",
            Self::MachO => "macho",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The processor architecture of an inspected image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Arch {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    X86_64,
    /// 32-bit ARM.
    Arm,
    /// 64-bit ARM.
    Aarch64,
    /// Anything else.
    Other,
}

impl Arch {
    /// Every architecture that has a name of its own, in a fixed order.
    pub const KNOWN: [Arch; 4] = [Self::X86, Self::X86_64, Self::Arm, Self::Aarch64];

    /// The known architecture with this exact name, if there is one. Not `other`: it names none.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::KNOWN.into_iter().find(|a| a.name() == name)
    }

    /// A stable lower-case name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Aarch64 => "aarch64",
            Self::Other => "other",
        }
    }

    pub(crate) fn from_object(arch: Architecture) -> Self {
        match arch {
            Architecture::I386 => Self::X86,
            Architecture::X86_64 | Architecture::X86_64_X32 => Self::X86_64,
            Architecture::Arm => Self::Arm,
            Architecture::Aarch64 | Architecture::Aarch64_Ilp32 => Self::Aarch64,
            _ => Self::Other,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A hardening property. The names are stable and kebab-case; they are the vocabulary of the
/// command line and of build profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Property {
    /// Position-independent executable. ELF: `ET_DYN` with an interpreter or `DF_1_PIE`, and
    /// nothing in its `PT_LOAD` headers that fixes or narrows the address: the first has file bytes and
    /// starts in the lowest 4 KiB page, and no alignment is above the architecture's linker default (2 MiB on x86_64, 64 KiB on aarch64
    /// and ARM, 4 KiB on x86) or not a power of two. PE: `DYNAMIC_BASE`, relocations kept, and a
    /// base-relocation table the loader can use (not inspectable if there is one it cannot).
    /// Mach-O: `MH_PIE`.
    Pie,
    /// Non-executable stack. ELF: `PT_GNU_STACK` present and not executable; not inspectable in a static
    /// program, whose own start-up code decides it for the stacks of its threads, nor with an interpreter
    /// other than glibc's or musl's loader. A program that names a loader and needs no shared library
    /// counts as static. PE: `NX_COMPAT`.
    /// Mach-O: `MH_ALLOW_STACK_EXECUTION` clear.
    Nx,
    /// No loadable segment or section is both writable and executable. ELF: and no text
    /// relocations, and no executable `PT_LOAD` with more memory than file bytes, because the kernel
    /// maps what it fills with zeros writable. PE: and `SectionAlignment` is at least a page, or the loader does not keep the
    /// sections' protections apart (not inspectable below that). Mach-O: not inspectable if the image
    /// has no segment.
    WxSegmentsAbsent,
    /// ELF: one `PT_GNU_RELRO` that protects at least one whole page (its end rounded down by the
    /// largest page of the architecture, 4 KiB on x86 and 32-bit ARM and 64 KiB on aarch64, and
    /// its start by 4 KiB) inside a writable `PT_LOAD`, covering the dynamic section, `DT_PLTGOT`
    /// and every slot the PLT relocations write; plus immediate binding. The dynamic section is
    /// read where the loader maps it. Not inspectable unless something known to protect the range runs:
    /// glibc's or musl's loader as the interpreter (a shared library is protected by the loader of the
    /// program that uses it). So never present in a static program, nor in one that names a loader and
    /// needs no shared library. Not inspectable without a
    /// dynamic section, which says where the PLT slots are, nor on any other architecture, whose largest
    /// page is not known. Not applicable to PE and Mach-O.
    FullRelro,
    /// The image imports the stack-protector failure handler (ELF, Mach-O) or
    /// imports `__security_check_cookie` or `__stack_chk_fail` (PE; a security cookie alone proves
    /// nothing about instrumented code and reads as not inspectable). MSVC links
    /// `__security_check_cookie` statically rather than importing it, so an MSVC `/GS` build
    /// reads as not inspectable; a mingw build, which imports `__stack_chk_fail`, can be present.
    StackProtector,
    /// PE `HIGH_ENTROPY_VA` with `LARGE_ADDRESS_AWARE`, on a 64-bit image that is [`Self::Pie`]. Not
    /// applicable elsewhere.
    HighEntropyAslr,
    /// PE `GUARD_CF`, on an image that is [`Self::Pie`]. Not applicable elsewhere.
    ControlFlowGuard,
    /// Shadow stack. PE: CET compatibility in the debug directory. ELF x86: `GNU_PROPERTY_X86_FEATURE_1_SHSTK`;
    /// not inspectable in a static program, whose own start-up code turns it on, nor with an interpreter
    /// other than glibc's or musl's loader. A program that names a loader and needs no shared library
    /// counts as static.
    CetShadowStack,
    /// Indirect branch tracking. ELF x86: IBT. ELF aarch64: BTI (the same idea). Not inspectable
    /// where the shadow stack is not, a program that names a loader and needs no shared library included.
    /// For BTI in a static program that is on purpose, though the kernel applies it: one rule for every
    /// static program.
    IndirectBranchTracking,
    /// ELF has neither `DT_RPATH` nor `DT_RUNPATH`. Not applicable elsewhere.
    NoRpath,
    /// No debug information is embedded in the image (a reference to a separate PDB or debug file
    /// is fine).
    DebugInfoSeparated,
    /// A code signature blob exists. It is NOT validated: this says nothing about who signed or
    /// whether the signature is good.
    CodeSignatureBlobPresent,
}

impl Property {
    /// Every property, in a fixed order.
    pub const ALL: [Property; 12] = [
        Self::Pie,
        Self::Nx,
        Self::WxSegmentsAbsent,
        Self::FullRelro,
        Self::StackProtector,
        Self::HighEntropyAslr,
        Self::ControlFlowGuard,
        Self::CetShadowStack,
        Self::IndirectBranchTracking,
        Self::NoRpath,
        Self::DebugInfoSeparated,
        Self::CodeSignatureBlobPresent,
    ];

    /// The stable kebab-case name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pie => "pie",
            Self::Nx => "nx",
            Self::WxSegmentsAbsent => "wx-segments-absent",
            Self::FullRelro => "full-relro",
            Self::StackProtector => "stack-protector",
            Self::HighEntropyAslr => "high-entropy-aslr",
            Self::ControlFlowGuard => "control-flow-guard",
            Self::CetShadowStack => "cet-shadow-stack",
            Self::IndirectBranchTracking => "indirect-branch-tracking",
            Self::NoRpath => "no-rpath",
            Self::DebugInfoSeparated => "debug-info-separated",
            Self::CodeSignatureBlobPresent => "code-signature-blob-present",
        }
    }

    /// The property with this exact name, if there is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }
}

impl fmt::Display for Property {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What the inspection found for one property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Finding {
    /// The property is in the file.
    Present,
    /// The file can be read and the property is not in it.
    Absent,
    /// The property does not exist for this format or architecture.
    NotApplicable,
    /// The file does not allow a reliable answer (stripped tables, unreadable data).
    NotInspectable,
}

impl Finding {
    /// A stable kebab-case name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
            Self::NotApplicable => "not-applicable",
            Self::NotInspectable => "not-inspectable",
        }
    }

    pub(crate) const fn from_bool(present: bool) -> Self {
        if present { Self::Present } else { Self::Absent }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The result of [`inspect`]: one [`Finding`] for every [`Property`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    format: Format,
    arch: Arch,
    findings: BTreeMap<Property, Finding>,
}

impl Report {
    /// A report from parts. A property missing from `findings` reads as
    /// [`Finding::NotInspectable`].
    #[must_use]
    pub fn new(format: Format, arch: Arch, findings: BTreeMap<Property, Finding>) -> Self {
        Self {
            format,
            arch,
            findings,
        }
    }

    /// The container format.
    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// The architecture.
    #[must_use]
    pub const fn arch(&self) -> Arch {
        self.arch
    }

    /// The finding for one property; [`Finding::NotInspectable`] if the report has none.
    #[must_use]
    pub fn finding(&self, property: Property) -> Finding {
        self.findings
            .get(&property)
            .copied()
            .unwrap_or(Finding::NotInspectable)
    }

    /// All findings, in property order.
    #[must_use]
    pub const fn findings(&self) -> &BTreeMap<Property, Finding> {
        &self.findings
    }
}

/// Why a required property failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureReason {
    /// The file was read and the property is not in it.
    Absent,
    /// The property does not exist for this format or architecture, so the profile asked for
    /// something this artefact cannot have. A profile states its requirements per format.
    NotApplicable,
    /// The property could not be determined. An unknown is never a pass.
    NotInspectable,
}

impl FailureReason {
    /// A fixed sentence for output.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Absent => "required property is absent",
            Self::NotApplicable => {
                "required property does not apply to this format or architecture"
            }
            Self::NotInspectable => "required property could not be determined from this file",
        }
    }
}

/// A requirement that was not met.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The required property.
    pub property: Property,
    /// Why it failed.
    pub reason: FailureReason,
}

/// Whether an image for the machine in `report` may count as checked, where `expected` is the machine
/// it was built for, if the caller says. `None` if it may, else a fixed sentence for output.
///
/// The file alone cannot say what will load it. The kernel goes by its machine and glibc checks machine
/// and class, but musl's loader reads neither: a file that says it is a 32-bit image in both, and is
/// judged as one here, it maps as the 64-bit image the same bytes may hold too. So a caller that
/// requires properties asks this as well, and a 32-bit ELF counts only if the caller expects one. A
/// 64-bit ELF has the same headers whichever machine it names.
#[must_use]
pub fn machine_problem(report: &Report, expected: Option<Arch>) -> Option<&'static str> {
    match expected {
        Some(arch) if arch == report.arch => None,
        Some(_) => Some("the file is for another machine than the one expected"),
        None if report.format == Format::Elf && matches!(report.arch, Arch::X86 | Arch::Arm) => {
            Some("a 32-bit ELF file is not accepted unless --machine names its machine")
        }
        None => None,
    }
}

/// Check `report` against `required`. A requirement passes only when the finding is
/// [`Finding::Present`]. Each property is reported once, in the order first required. It does not look
/// at the machine: ask [`machine_problem`] too.
#[must_use]
pub fn check(report: &Report, required: &[Property]) -> Vec<Failure> {
    let mut seen: Vec<Property> = Vec::new();
    let mut failures = Vec::new();
    for &property in required {
        if seen.contains(&property) {
            continue;
        }
        seen.push(property);
        let reason = match report.finding(property) {
            Finding::Present => continue,
            Finding::Absent => FailureReason::Absent,
            Finding::NotApplicable => FailureReason::NotApplicable,
            Finding::NotInspectable => FailureReason::NotInspectable,
        };
        failures.push(Failure { property, reason });
    }
    failures
}

/// Inspect the bytes of an executable or shared library.
///
/// # Errors
///
/// - [`ErrorKind::InvalidArgument`]: empty input, an ELF, PE or Mach-O image that is malformed
///   or truncated, or a PE or Mach-O image that musl's loader would map as an ELF one.
/// - [`ErrorKind::ResourceLimit`]: more than [`MAX_INPUT_BYTES`] bytes, or ELF program headers
///   whose segments overlap so much that reading them would cost more than [`WORK_FACTOR`] times
///   the input.
/// - [`ErrorKind::UnsupportedFormat`]: not an ELF, PE or Mach-O executable or shared library
///   (relocatable objects, archives, core files and universal Mach-O files included), or an ELF
///   or Mach-O image whose class does not fit its machine (x32 and ILP32 ELF images included).
pub fn inspect(bytes: &[u8]) -> Result<Report> {
    if bytes.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument, "empty input"));
    }
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_INPUT_BYTES) {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "input exceeds the size limit",
        ));
    }
    let kind = FileKind::parse(bytes).map_err(|_| {
        Error::new(
            ErrorKind::UnsupportedFormat,
            "not an ELF, PE or Mach-O image",
        )
    })?;
    let mut findings: BTreeMap<Property, Finding> = Property::ALL
        .into_iter()
        .map(|p| (p, Finding::NotInspectable))
        .collect();
    let (format, arch) = match kind {
        FileKind::Elf32 => (
            Format::Elf,
            elf::inspect::<object::elf::FileHeader32<Endianness>>(bytes, &mut findings)?,
        ),
        FileKind::Elf64 => (
            Format::Elf,
            elf::inspect::<object::elf::FileHeader64<Endianness>>(bytes, &mut findings)?,
        ),
        FileKind::Pe32 => (
            Format::Pe,
            pe::inspect::<object::pe::ImageNtHeaders32>(bytes, &mut findings)?,
        ),
        FileKind::Pe64 => (
            Format::Pe,
            pe::inspect::<object::pe::ImageNtHeaders64>(bytes, &mut findings)?,
        ),
        FileKind::MachO32 => (
            Format::MachO,
            macho::inspect::<object::macho::MachHeader32<Endianness>>(bytes, &mut findings)?,
        ),
        FileKind::MachO64 => (
            Format::MachO,
            macho::inspect::<object::macho::MachHeader64<Endianness>>(bytes, &mut findings)?,
        ),
        _ => {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                "not an ELF, PE or Mach-O executable or shared library",
            ));
        }
    };
    if format != Format::Elf && reads_as_elf(bytes) {
        return Err(malformed(
            "PE or Mach-O image that a loader could map as an ELF image",
        ));
    }
    Ok(Report {
        format,
        arch,
        findings,
    })
}

/// Whether musl's loader takes these bytes for an ELF image, whatever their magic number says. Its
/// `map_library` looks at one field only, `e_type` at offset 16: an executable or a shared library, in the
/// byte order of the machine it runs on. The kernel and glibc's loader ask for ELF's magic number, and
/// Windows and macOS for that of their own format. No file says which machine will open it, so either order is
/// refused, whatever machine the image is for.
///
/// In a PE image the field is the stack pointer of the DOS program (0xb8 from every usual linker), and in a
/// Mach-O image the number of load commands, of which a program or a library has more than three.
fn reads_as_elf(bytes: &[u8]) -> bool {
    let Some(&[a, b]) = bytes.get(16..18) else {
        return false;
    };
    [u16::from_le_bytes([a, b]), u16::from_be_bytes([a, b])]
        .iter()
        .any(|&etype| [object::elf::ET_EXEC.0, object::elf::ET_DYN.0].contains(&etype))
}

pub(crate) fn malformed(context: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, context)
}

pub(crate) fn unsupported(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

pub(crate) fn too_much_work(context: &'static str) -> Error {
    Error::new(ErrorKind::ResourceLimit, context)
}

/// `bytes[offset..offset + 4]` as a little-endian `u32`, or `None` when out of range.
pub(crate) fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

/// `bytes[offset..offset + 8]` as a little-endian `u64`, or `None` when out of range.
pub(crate) fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let raw: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw))
}
