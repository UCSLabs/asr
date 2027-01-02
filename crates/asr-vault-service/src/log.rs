// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What the vault says about what it did: a line for a refusal, and counts. Never a message, a key, a
//! handle or a row.

use std::fmt;

use asr_vault_protocol::frame::{Operation, Status};

/// Why something was refused. The caller is told less ([`Status`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// The process that connected runs as a user that is not the caller of this socket: another caller,
    /// or none.
    Stranger,
    /// The caller has as many connections as it may, and none of them ended within a second.
    Connections,
    /// Bytes that are not a request. The connection was closed.
    Malformed,
    /// The caller has no rule for this operation with this kind of key.
    NoRule,
    /// Longer than the rule allows, or empty.
    Length,
    /// Not of the form that the rule asks for.
    Form,
    /// Above the rule's rate.
    Rate,
    /// A handle that is not there.
    Handle,
    /// The connection holds as many keys as it may.
    Handles,
    /// A row under a root that the vault does not hold.
    Root,
    /// A row that does not open for this context: changed, or another's.
    Row,
    /// Sealed data that does not open.
    Data,
    /// The vault could not do it: no memory, no random numbers, no thread.
    Failed,
}

impl Reason {
    /// A few words.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Stranger => "not the caller of this socket",
            Self::Connections => "too many connections",
            Self::Malformed => "not a request",
            Self::NoRule => "no rule allows it",
            Self::Length => "length",
            Self::Form => "form",
            Self::Rate => "rate",
            Self::Handle => "no such handle",
            Self::Handles => "too many keys",
            Self::Root => "a row under a root that is not held",
            Self::Row => "a row that does not open",
            Self::Data => "data that does not open",
            Self::Failed => "the vault failed",
        }
    }

    /// What the caller is told.
    pub(crate) const fn status(self) -> Status {
        match self {
            Self::Stranger
            | Self::Connections
            | Self::Malformed
            | Self::NoRule
            | Self::Length
            | Self::Form => Status::Refused,
            Self::Rate => Status::TooFast,
            Self::Handle => Status::NoHandle,
            Self::Handles => Status::Full,
            Self::Root | Self::Row | Self::Data => Status::Integrity,
            Self::Failed => Status::Failed,
        }
    }
}

/// One refusal. [`fmt::Display`] is the line for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The caller's user name, or nothing for a user who is no caller. A caller at the socket of another
    /// is [`Reason::Stranger`] there, and is named here.
    pub caller: Option<&'static str>,
    /// The user's number, as the kernel gave it, or nothing if it gave none.
    pub uid: Option<u32>,
    /// What was asked for, if it came that far.
    pub operation: Option<Operation>,
    /// The name of the kind of key, if it came that far.
    pub kind: Option<&'static str>,
    /// Why.
    pub reason: Reason,
    /// How many refusals of this caller before this one had no line, because there were too many.
    pub left_out: u64,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vault refused: caller={}", self.caller.unwrap_or("-"))?;
        if let Some(uid) = self.uid {
            write!(f, " uid={uid}")?;
        }
        if let Some(operation) = self.operation {
            write!(f, " operation={}", operation.name())?;
        }
        if let Some(kind) = self.kind {
            write!(f, " kind={kind}")?;
        }
        write!(f, " reason=\"{}\"", self.reason.text())?;
        if self.left_out > 0 {
            write!(f, " left-out={}", self.left_out)?;
        }
        Ok(())
    }
}

/// Where the lines go.
///
/// **It must not wait for long.** The connection that was refused something waits for it. If the
/// connection itself was refused, the thread that accepts at that caller's socket waits, and so do all
/// new connections there. Other callers do not.
///
/// **It must not panic.** In a thread that accepts, that ends [`Service::run`](crate::Service::run), and
/// with it the vault for every caller.
pub trait RefusalLog: Send + Sync {
    /// Write one line.
    fn refused(&self, refusal: &Refusal);
}

/// Lines on standard error, which a unit's journal keeps.
#[derive(Clone, Copy, Debug, Default)]
pub struct StderrLog;

impl RefusalLog for StderrLog {
    fn refused(&self, refusal: &Refusal) {
        use std::io::Write;
        // A log that cannot be written does not stop the vault, and must not panic as eprintln! does.
        let _written = writeln!(std::io::stderr(), "{refusal}");
    }
}

/// What one caller did, and was refused, with one operation, since the vault started.
///
/// **A refusal that came before an operation was known has a total of its own,** where `operation` is
/// nothing: too many connections, bytes that are not a request, the socket of another caller, no thread.
/// Whoever is no caller has one such total together, where `caller` is nothing too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count {
    /// The caller's user name, or nothing for strangers.
    pub caller: Option<&'static str>,
    /// The operation, or nothing for what was refused before one was known.
    pub operation: Option<Operation>,
    /// How often it was done.
    pub done: u64,
    /// How often it was refused.
    pub refused: u64,
}

impl fmt::Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "vault count: caller={} operation={} done={} refused={}",
            self.caller.unwrap_or("-"),
            self.operation.map_or("-", Operation::name),
            self.done,
            self.refused
        )
    }
}
