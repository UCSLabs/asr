// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! `asr-inspect`: report the hardening properties of built executables and shared libraries.
//!
//! ```text
//! asr-inspect --version
//! asr-inspect [--machine NAME] [--require a,b,c] FILE...
//! asr-inspect [--machine NAME] --requirements REQFILE FILE...
//! ```
//!
//! One line per property per file: `<file>\t<property>\t<finding>`. Then one line per failed
//! requirement: `FAIL\t<file>\t<property>\t<reason>`. With `--requirements`, each file is
//! checked against the list for its own format (see `asr_inspect::Requirements`), and a file whose
//! format the requirements file does not list fails with `FAIL\t<file>\t<format>\t<reason>`.
//! `--machine` names the machine every file must be for (`x86_64`, `aarch64`, `x86` or `arm`). A file
//! for another fails with `FAIL\t<file>\tmachine\t<reason>`, and so does a 32-bit ELF file that is
//! checked against a list without `--machine` (see `asr_inspect::machine_problem`).
//! Exit 0 when all is well, 1 when a requirement failed, 2 on a usage, read or parse error.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use asr_inspect::{
    Arch, MAX_INPUT_BYTES, MAX_REQUIREMENTS_BYTES, Property, Requirements, check, inspect,
    machine_problem,
};

const USAGE: &str = "usage: asr-inspect --version
       asr-inspect [--machine NAME] [--require PROPERTY[,PROPERTY...]] FILE...
       asr-inspect [--machine NAME] --requirements REQFILE FILE...
";

struct Options {
    machine: Option<Arch>,
    required: Vec<Property>,
    requirements: Option<String>,
    files: Vec<String>,
}

/// What each file is checked against.
enum Required {
    /// The same list for every file (`--require`, or nothing).
    Fixed(Vec<Property>),
    /// The list for the file's own format (`--requirements`).
    PerFormat(Requirements),
}

enum Parsed {
    Version,
    Help,
    Run(Options),
}

fn parse_properties(list: &str, into: &mut Vec<Property>) -> Result<(), String> {
    if list.is_empty() {
        return Err("--require needs at least one property name".to_owned());
    }
    for name in list.split(',') {
        match Property::from_name(name) {
            Some(property) => into.push(property),
            None => {
                return Err(format!(
                    "unknown property name in --require: {}",
                    sanitize(name)
                ));
            }
        }
    }
    Ok(())
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut required = Vec::new();
    let mut requirements: Option<String> = None;
    let mut machine: Option<Arch> = None;
    let mut files = Vec::new();
    let mut iter = args.iter();
    let mut only_files = false;
    while let Some(arg) = iter.next() {
        if only_files || !arg.starts_with('-') || arg == "-" {
            files.push(arg.clone());
        } else if arg == "--" {
            only_files = true;
        } else if arg == "--version" || arg == "-V" {
            return Ok(Parsed::Version);
        } else if arg == "--help" || arg == "-h" {
            return Ok(Parsed::Help);
        } else if arg == "--require" {
            let list = iter
                .next()
                .ok_or_else(|| "--require needs a value".to_owned())?;
            parse_properties(list, &mut required)?;
        } else if let Some(list) = arg.strip_prefix("--require=") {
            parse_properties(list, &mut required)?;
        } else if arg == "--requirements" || arg.starts_with("--requirements=") {
            let path = match arg.strip_prefix("--requirements=") {
                Some(path) => path,
                None => iter
                    .next()
                    .ok_or_else(|| "--requirements needs a value".to_owned())?,
            };
            if path.is_empty() {
                return Err("--requirements needs a file name".to_owned());
            }
            if requirements.replace(path.to_owned()).is_some() {
                return Err("--requirements given more than once".to_owned());
            }
        } else if arg == "--machine" || arg.starts_with("--machine=") {
            let name = match arg.strip_prefix("--machine=") {
                Some(name) => name,
                None => iter
                    .next()
                    .ok_or_else(|| "--machine needs a value".to_owned())?,
            };
            let named = Arch::from_name(name)
                .ok_or_else(|| format!("unknown machine in --machine: {}", sanitize(name)))?;
            if machine.replace(named).is_some() {
                return Err("--machine given more than once".to_owned());
            }
        } else {
            return Err(format!("unknown option: {}", sanitize(arg)));
        }
    }
    if requirements.is_some() && !required.is_empty() {
        return Err("--require and --requirements cannot be used together".to_owned());
    }
    if files.is_empty() {
        return Err("no input files".to_owned());
    }
    Ok(Parsed::Run(Options {
        machine,
        required,
        requirements,
        files,
    }))
}

/// Keep control characters (tabs and newlines in particular) out of the line-oriented output.
fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Open without blocking: opening a FIFO for reading waits for a writer.
fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // O_NONBLOCK is 0o4000 on these Linux architectures only (mips, sparc and alpha differ). On any
    // other target no flag is set: the checks before and after opening still refuse a FIFO, but a
    // path swapped for one in between may block.
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x"
        )
    ))]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, 0o4000); // O_NONBLOCK
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, 0x4); // O_NONBLOCK
    options.open(path)
}

/// Read a regular file of at most `limit` bytes.
fn read_capped(path: &Path, limit: u64) -> Result<Vec<u8>, &'static str> {
    // Look before opening, so a FIFO or device is refused without waiting on it; then check the
    // opened handle, which is what is read. (A path swapped for a FIFO in between is still
    // opened non-blocking where the platform has O_NONBLOCK, and refused by the second check.)
    let before = std::fs::metadata(path).map_err(|_| "cannot open file")?;
    if !before.is_file() {
        return Err("not a regular file");
    }
    let file = open_nonblocking(path).map_err(|_| "cannot open file")?;
    let meta = file.metadata().map_err(|_| "cannot read file metadata")?;
    if !meta.is_file() {
        return Err("not a regular file");
    }
    if meta.len() > limit {
        return Err("file exceeds the size limit");
    }
    let mut bytes = Vec::new();
    // One byte past the limit: a file that grew after the metadata check is still refused.
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read file")?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > limit) {
        return Err("file exceeds the size limit");
    }
    Ok(bytes)
}

/// Read and parse a requirements file. Every error is a usage error: nothing is inspected.
fn read_requirements(path: &str) -> Result<Requirements, String> {
    let limit = u64::try_from(MAX_REQUIREMENTS_BYTES).unwrap_or(u64::MAX);
    let bytes = read_capped(Path::new(path), limit).map_err(str::to_owned)?;
    Requirements::parse(&bytes).map_err(|e| e.to_string())
}

/// Inspect one file. `Ok(true)` when every requirement held.
fn run_file(
    name: &str,
    machine: Option<Arch>,
    required: &Required,
    out: &mut String,
) -> Result<bool, String> {
    let bytes = read_capped(Path::new(name), MAX_INPUT_BYTES).map_err(str::to_owned)?;
    let report = inspect(&bytes).map_err(|e| e.to_string())?;
    let shown = sanitize(name);
    for (property, finding) in report.findings() {
        let _ = writeln!(out, "{shown}\t{property}\t{finding}");
    }
    let list = match required {
        Required::Fixed(list) => list.as_slice(),
        Required::PerFormat(requirements) => {
            let Some(list) = requirements.for_format(report.format()) else {
                // An unknown is never a pass: a format the policy says nothing about fails.
                let _ = writeln!(
                    out,
                    "FAIL\t{shown}\t{}\tthe requirements file sets no requirements for this format",
                    report.format()
                );
                return Ok(false);
            };
            list
        }
    };
    let mut ok = true;
    // With neither a list nor a machine nothing is checked: the findings are only shown.
    if (!list.is_empty() || machine.is_some())
        && let Some(problem) = machine_problem(&report, machine)
    {
        let _ = writeln!(out, "FAIL\t{shown}\tmachine\t{problem}");
        ok = false;
    }
    let failures = check(&report, list);
    for failure in &failures {
        let _ = writeln!(
            out,
            "FAIL\t{shown}\t{}\t{}",
            failure.property,
            failure.reason.describe()
        );
    }
    Ok(ok && failures.is_empty())
}

/// Write `text` and flush. `false` when the stream is closed or fails: the caller exits 2, where
/// `print!` would panic and exit 101.
fn emit(mut stream: impl Write, text: &str) -> bool {
    stream
        .write_all(text.as_bytes())
        .and_then(|()| stream.flush())
        .is_ok()
}

/// A message on standard error. If standard error itself is closed there is nowhere left to
/// report to; the exit status still says what happened.
fn complain(text: &str) {
    let _ = emit(std::io::stderr().lock(), text);
}

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        complain(&format!(
            "asr-inspect: arguments must be valid Unicode
{USAGE}"
        ));
        return ExitCode::from(2);
    };
    let options = match parse_args(&args) {
        Ok(Parsed::Version) => {
            let version = format!(
                "asr-inspect {}
",
                env!("CARGO_PKG_VERSION")
            );
            return if emit(std::io::stdout().lock(), &version) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
        Ok(Parsed::Help) => {
            return if emit(std::io::stdout().lock(), USAGE) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
        Ok(Parsed::Run(options)) => options,
        Err(message) => {
            complain(&format!(
                "asr-inspect: {message}
{USAGE}"
            ));
            return ExitCode::from(2);
        }
    };
    let required = match &options.requirements {
        None => Required::Fixed(options.required),
        Some(path) => match read_requirements(path) {
            Ok(requirements) => Required::PerFormat(requirements),
            Err(message) => {
                complain(&format!(
                    "asr-inspect: {}: {message}
",
                    sanitize(path)
                ));
                return ExitCode::from(2);
            }
        },
    };

    let mut failed = false;
    let mut errored = false;
    let stdout = std::io::stdout();
    for name in &options.files {
        let mut out = String::new();
        match run_file(name, options.machine, &required, &mut out) {
            Ok(ok) => failed |= !ok,
            Err(message) => {
                complain(&format!(
                    "asr-inspect: {}: {message}
",
                    sanitize(name)
                ));
                errored = true;
            }
        }
        let mut handle = stdout.lock();
        if handle
            .write_all(out.as_bytes())
            .and_then(|()| handle.flush())
            .is_err()
        {
            return ExitCode::from(2);
        }
    }
    if errored {
        ExitCode::from(2)
    } else if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
