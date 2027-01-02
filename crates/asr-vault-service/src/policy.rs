// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What a vault may do. The product's vault program states it in its code, as constants: every name,
//! context and check here is `'static`, so that nothing read when the program runs can widen it.

use std::time::Duration;

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::key_wrap::WrapContext;
use asr_crypto::sign::SignatureContext;
use asr_memory::secret_buffer_locks;
use asr_vault_protocol::frame::{MAX_DATA, MAX_LABEL, Operation};
use asr_vault_protocol::row::KEY_LEN;

/// The most connections of all callers together: each has a thread.
const MAX_CONNECTIONS: usize = 256;
/// The most keys that one connection may hold.
const MAX_HANDLES: usize = 1024;
/// Room for the mappings of one thread: its stack, the one for signals, the allocator's for the thread, and
/// the guard of each, which makes six.
const THREAD_MAPPINGS: usize = 8;
/// Room for the program's own: its libraries, its heap and large buffers. A program has some tens.
const PROGRAM_MAPPINGS: usize = 1024;

/// What a kind of key is for. One key, one purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Signing with ML-DSA-87, always in this context.
    Sign(SignatureContext),
    /// Sealing and opening data, always for this purpose: `b"example/totp/v1"`.
    Seal(&'static [u8]),
}

/// A kind of key that the vault makes and uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyKind {
    /// Its number, in key rows and requests. Never give a number that was used to another kind.
    pub number: u16,
    /// Its name, for the log. It is bound into the row too, so it does not change either.
    pub name: &'static str,
    /// What its keys do.
    pub purpose: Purpose,
}

/// How often something may be done: `burst` at once, and one more each `every`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// How many may come at once.
    pub burst: u32,
    /// How long until one more is allowed.
    pub every: Duration,
}

/// Someone who may ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The name of its user, as `/etc/passwd` has it. The kernel says which user is at the other end.
    pub user: &'static str,
    /// The path of its socket: `/run/example-vault-app/socket`. Each caller has a socket of its own, in a
    /// folder of its own that no other caller may enter ([`crate::Service::run`]), so that none can keep
    /// the vault from answering another.
    pub socket: &'static str,
    /// The most connections it may have open. Each has a thread.
    pub connections: usize,
    /// How often it may hand over a key row.
    pub loads: Rate,
}

/// One caller may do one operation with one kind of key.
#[derive(Clone, Copy, Debug)]
pub struct Rule {
    /// The caller, by its user.
    pub caller: &'static str,
    /// [`Operation::Sign`], [`Operation::Seal`], [`Operation::Open`], [`Operation::Make`] or
    /// [`Operation::Rewrap`]. A caller may load a kind of key that it may sign, seal or open with.
    ///
    /// **A caller that may rewrap may do nothing else.** Rewrap moves any row that opens, and the vault
    /// cannot tell that a row is of a retired key. So it is for the tool that moves the rows to a new
    /// root, under a user of its own, and not for the product.
    pub operation: Operation,
    /// The kind of key, by its number.
    pub kind: u16,
    /// The longest message (sign), data (seal, open) or row context (make, rewrap).
    pub max_len: usize,
    /// Whether this is something the caller should ask for. It gets the label or row context, then the
    /// message (sign) or the data (seal); the other is empty. For open it gets the label alone.
    ///
    /// It reads what a hostile caller chose: it must not panic, and must be quick. There is no
    /// default, as a check that lets everything through should be seen in the product's code.
    pub form: fn(&[u8], &[u8]) -> bool,
    /// How often.
    pub rate: Rate,
}

/// The bounds on every connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most keys that one connection may hold.
    pub handles: usize,
    /// How long a request may take to arrive, from its first byte, and its reply to be read. A caller
    /// that reads a long reply slowly, a piece at a time, can stretch the second part several times over
    /// ([`asr_vault_protocol::wire`]). It holds up nobody but itself.
    pub request: Duration,
    /// How long a key may go unused, and a connection be quiet, before it ends.
    pub idle: Duration,
}

/// All of it.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// The purpose that every key row of this product is bound to: `b"example/vault-row/v1"`.
    pub rows: WrapContext,
    /// The kinds of key.
    pub kinds: &'static [KeyKind],
    /// The callers.
    pub callers: &'static [Caller],
    /// What each may do.
    pub rules: &'static [Rule],
    /// The bounds.
    pub limits: Limits,
}

/// The most secret memory that a policy's callers can ask for together ([`Policy::memory`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryNeed {
    /// The bytes of all buffers: `max-sensitive-bytes` in the product's signed policy.
    pub bytes: usize,
    /// How many buffers: `max-secret-buffers` there.
    pub buffers: usize,
    /// What they take of `RLIMIT_MEMLOCK`, `LimitMEMLOCK=` in the unit: whole pages and two guard pages
    /// for each buffer, so three pages for each key. It depends on the host's page size.
    pub locked: usize,
    /// The memory mappings of the vault's process: three for each buffer, and room for a thread for each
    /// connection, one for each socket, and the program. The host's `vm.max_map_count` has to allow them.
    pub mappings: usize,
}

impl MemoryNeed {
    /// `count` more buffers of `len` bytes.
    fn add(&mut self, count: usize, len: usize) {
        let more = |total: usize, each: usize| total.saturating_add(count.saturating_mul(each));
        self.bytes = more(self.bytes, len);
        self.buffers = more(self.buffers, 1);
        self.locked = more(self.locked, secret_buffer_locks(len));
        // The guard pages cannot be used as the data is, so each is a mapping of its own.
        self.mappings = more(self.mappings, 3);
    }
}

/// Refuse the policy, with why.
fn unless(good: bool, context: &'static str) -> Result<()> {
    if good {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::PolicyInvalid, context))
    }
}

fn unique<T: PartialEq>(items: impl Iterator<Item = T>) -> bool {
    let items: Vec<T> = items.collect();
    items
        .iter()
        .enumerate()
        .all(|(i, a)| items.iter().skip(i + 1).all(|b| a != b))
}

impl Rate {
    fn check(self) -> Result<()> {
        unless(
            self.burst > 0 && !self.every.is_zero(),
            "a rate allows nothing, or everything",
        )
    }
}

impl Policy {
    pub(crate) fn kind(&self, number: u16) -> Option<&'static KeyKind> {
        self.kinds.iter().find(|k| k.number == number)
    }

    /// The most secret memory that every connection together can ask for, the roots included. The
    /// product's signed policy and the vault's unit allow at least this, and [`crate::Service::new`]
    /// refuses less: otherwise one caller could use up what another caller needs.
    #[must_use]
    pub fn memory(&self) -> MemoryNeed {
        let mut total = MemoryNeed {
            bytes: 0,
            buffers: 0,
            locked: 0,
            mappings: PROGRAM_MAPPINGS,
        };
        total.add(2, KEY_LEN);
        for caller in self.callers {
            // What is sealed or opened now, or the key that is made or loaded now.
            let work = self
                .rules
                .iter()
                .filter(|r| r.caller == caller.user)
                .filter(|r| matches!(r.operation, Operation::Seal | Operation::Open))
                .map(|r| r.max_len)
                .fold(KEY_LEN, usize::max);
            total.add(
                caller.connections.saturating_mul(self.limits.handles),
                KEY_LEN,
            );
            total.add(caller.connections, work);
            let threads = caller.connections.saturating_add(1);
            total.mappings = total
                .mappings
                .saturating_add(threads.saturating_mul(THREAD_MAPPINGS));
        }
        total
    }

    /// Check that the policy says one thing for each caller, operation and kind, and that every bound
    /// is a bound. [`crate::Service::new`] calls it. A product calls it in a test too.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyInvalid`], with what is wrong.
    pub fn check(&self) -> Result<()> {
        unless(
            unique(self.kinds.iter().map(|k| k.number))
                && unique(self.kinds.iter().map(|k| k.name)),
            "two kinds of key have one number or name",
        )?;
        unless(
            unique(self.kinds.iter().map(|k| k.purpose)),
            "two kinds of key have one purpose",
        )?;
        for kind in self.kinds {
            if let Purpose::Seal(context) = kind.purpose {
                unless(
                    !context.is_empty() && context.len() <= 255,
                    "the length of a sealing purpose",
                )?;
            }
        }
        unless(
            !self.callers.is_empty() && unique(self.callers.iter().map(|c| c.user)),
            "no caller, or one listed twice",
        )?;
        // The folder's group is what keeps the callers apart, and it is checked when the vault starts.
        // This finds the plain mistakes in a product's own test.
        let folder = |c: &Caller| {
            let (folder, name) = c.socket.rsplit_once('/')?;
            (folder.starts_with('/') && !name.is_empty()).then_some(folder)
        };
        unless(
            self.callers.iter().all(|c| folder(c).is_some())
                && unique(self.callers.iter().map(folder)),
            "each caller's socket is in a folder of its own, by its whole path",
        )?;
        let may = |c: &Caller, moves| {
            self.rules
                .iter()
                .any(|r| r.caller == c.user && (r.operation == Operation::Rewrap) == moves)
        };
        unless(
            !self.callers.iter().any(|c| may(c, true) && may(c, false)),
            "a caller that may rewrap may do something else too",
        )?;
        let mut connections = 0usize;
        for caller in self.callers {
            caller.loads.check()?;
            unless(caller.connections > 0, "a caller with no connection")?;
            connections = connections.saturating_add(caller.connections);
        }
        unless(connections <= MAX_CONNECTIONS, "too many connections")?;
        unless(
            unique(self.rules.iter().map(|r| (r.caller, r.operation, r.kind))),
            "two rules for one operation",
        )?;
        for rule in self.rules {
            self.check_rule(rule)?;
        }
        let Limits {
            handles,
            request,
            idle,
        } = self.limits;
        unless(
            (1..=MAX_HANDLES).contains(&handles),
            "how many keys a connection may hold",
        )?;
        let (millisecond, hour) = (Duration::from_millis(1), Duration::from_secs(3600));
        unless(
            request >= millisecond && request <= Duration::from_secs(60),
            "how long a request may take",
        )?;
        unless(
            idle >= millisecond && idle <= hour,
            "how long a key may rest",
        )
    }

    fn check_rule(&self, rule: &Rule) -> Result<()> {
        rule.rate.check()?;
        unless(
            self.callers.iter().any(|c| c.user == rule.caller),
            "a rule for a caller that is not listed",
        )?;
        let purpose = self.kind(rule.kind).map(|k| k.purpose);
        let (fits, longest) = match rule.operation {
            Operation::Sign => (matches!(purpose, Some(Purpose::Sign(_))), MAX_DATA),
            Operation::Seal | Operation::Open => {
                (matches!(purpose, Some(Purpose::Seal(_))), MAX_DATA)
            }
            Operation::Make | Operation::Rewrap => (purpose.is_some(), MAX_LABEL),
            Operation::Load | Operation::Unload | Operation::Hello => (false, 0),
        };
        unless(
            fits,
            "a rule for an operation that this kind of key has not",
        )?;
        unless(
            (1..=longest).contains(&rule.max_len),
            "the longest message of a rule",
        )
    }
}
