// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! `asr-release-check`: is this program the one the signed Release lists?
//!
//! ```text
//! asr-release-check --folder FOLDER --project PROJECT PROGRAM
//! asr-release-check --version
//! ```
//!
//! For a unit's `ExecStartPre=`, in front of a program that does not start through `asr-runtime`. `PROGRAM` is the path the unit runs, as the package installs it. If the
//! check fails the unit does not start.
//!
//! Exit 0 if the program is the one, 1 if it is not or that could not be shown, 2 on a usage error.
//! There is no option that turns a refusal into anything else. A certificate that ran out is a
//! warning on standard error, not a refusal.

use std::io::Write;
use std::process::ExitCode;

use asr_release::Installed;

const USAGE: &str = "usage: asr-release-check --folder FOLDER --project PROJECT PROGRAM
       asr-release-check --version
";

fn parse(args: &[String]) -> Option<Installed<'_>> {
    let (mut folder, mut project, mut program) = (None, None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (slot, value) = match arg.as_str() {
            "--folder" => (&mut folder, args.next()?),
            "--project" => (&mut project, args.next()?),
            option if option.starts_with('-') => return None,
            _ => (&mut program, arg),
        };
        // Each once: a repeated one would leave it unclear which counts.
        if slot.replace(value.as_str()).is_some() {
            return None;
        }
    }
    Some(Installed {
        folder: folder?,
        project: project?,
        program: program?,
    })
}

#[cfg(target_os = "linux")]
fn check(installed: &Installed<'_>) -> asr_core::Result<asr_release::Checked> {
    // The verdict rests on this build's signature and hash code, so that is checked first.
    asr_crypto::self_test()?;
    asr_release::check_file(installed)
}

#[cfg(not(target_os = "linux"))]
fn check(_installed: &Installed<'_>) -> asr_core::Result<asr_release::Checked> {
    Err(asr_core::Error::not_implemented(
        asr_core::Capability::ReleaseIntegrity,
        "the check is built for Linux only",
    ))
}

/// Write a line. A closed stream is not a reason to change the verdict.
fn say(mut to: impl Write, line: &str) {
    let _ = writeln!(to, "asr-release-check: {line}");
}

fn main() -> ExitCode {
    let args: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().ok())
        .collect();
    let args = args.unwrap_or_default();
    if args == ["--version"] {
        say(std::io::stdout(), asr_core::RUNTIME_VERSION);
        return ExitCode::SUCCESS;
    }
    let Some(installed) = parse(&args) else {
        let _ = std::io::stderr().write_all(USAGE.as_bytes());
        return ExitCode::from(2);
    };
    match check(&installed) {
        Ok(checked) => {
            if !checked.certificate_in_date {
                say(
                    std::io::stderr(),
                    "warning: today is outside the dates of the release's certificate: \
                     install a newer release",
                );
            }
            say(
                std::io::stdout(),
                "the program is the one in the signed release",
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            say(std::io::stderr(), &format!("refused: {error}"));
            ExitCode::FAILURE
        }
    }
}
