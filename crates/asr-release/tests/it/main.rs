//! The tests of the release check, as one program.

mod chain;
#[cfg(target_os = "linux")]
mod host;
#[cfg(target_os = "linux")]
mod support;
