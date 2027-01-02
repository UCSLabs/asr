// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The product's side of the socket.

use std::path::Path;
use std::time::{Duration, Instant};

use asr_core::{Error, ErrorKind, Result};

use crate::InstalledVault;
use crate::frame::{MAX_BODY, MAX_SECOND, Operation, REPLY_LEN, Reply, Request, Status};
use crate::row::ROW_LEN;
use crate::user::user_of;
use crate::wire::Wire;

/// A key that the vault holds for this connection. It ends with the connection, and after a time
/// without use that the vault sets: load the row again then.
///
/// **Use it with the [`Vault`] that gave it, and no other.** It is a number that begins again on each
/// connection, and nothing here or in the vault notices one that was kept from an ended connection or
/// comes from another: it then names whatever key has that number there, perhaps another tenant's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle(u32);

/// A key that the vault made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    /// The key, wrapped under the vault's root, to store as it is.
    pub row: Vec<u8>,
    /// Its public key, or nothing for a kind that has none.
    pub public_key: Vec<u8>,
}

/// A connection to the vault. One request at a time: a product that asks from several threads opens
/// a connection for each, up to the number that the vault allows it.
///
/// **One process at a time too: connect after the last `fork`, in the process that asks.** After a
/// `fork` without `exec` both processes have the one connection, and a reply does not say which request
/// it answers. If both ask, each can take the other's answer for its own, without an error.
///
/// **After an error of the socket the connection is of no use,** as the two ends may no longer agree
/// where a frame begins: every later call fails. Connect again. There is no other way to do the
/// operation: a product that cannot reach its vault fails.
#[derive(Debug)]
pub struct Vault {
    wire: Wire,
    timeout: Duration,
    broken: bool,
}

impl Vault {
    /// Connect to `vault`, check that its user is the vault's, and ask whether it is there. All of
    /// that takes at most `timeout`, and so does each request after it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the host has no such user; [`ErrorKind::Platform`] if the
    /// vault cannot be reached or does not answer in time; [`ErrorKind::PolicyViolation`] if the
    /// process at the socket runs as another user: nothing was sent to it.
    pub fn connect(vault: &InstalledVault<'_>, timeout: Duration) -> Result<Self> {
        Self::connect_to(Path::new(vault.socket), user_of(vault.user)?.uid, timeout)
    }

    /// [`Self::connect`], for a caller that knows the vault's user by number. The number must come
    /// from the host's own list of users, never from a peer or from configuration.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`].
    pub fn connect_to(socket: &Path, vault_uid: u32, timeout: Duration) -> Result<Self> {
        // One time for both: a vault can be slow to accept and then slow to answer.
        let until = Instant::now() + timeout;
        let wire = Wire::connect(socket, until)?;
        if wire.peer_uid()? != vault_uid {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "the process at the vault's socket is not the vault's user",
            ));
        }
        let mut vault = Self {
            wire,
            timeout,
            broken: false,
        };
        let hello = Request {
            operation: Operation::Hello,
            kind: 0,
            handle: 0,
            label: 0,
            body: 0,
        };
        vault.exchange(&hello, &[], &[], &mut Nothing, until)?;
        Ok(vault)
    }

    /// Hand over a key row with the context it was made for, for a handle.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::IntegrityFailure`] if the row was not made for this context, or was changed;
    /// [`ErrorKind::PolicyViolation`] if the vault does not allow this caller that kind of key;
    /// [`ErrorKind::ResourceLimit`] for too many keys or a rate that is too high; and as every call,
    /// [`ErrorKind::Platform`] if the vault did not answer, [`ErrorKind::InvalidState`] after that,
    /// and [`ErrorKind::CryptoFailure`] if the vault failed.
    pub fn load(&mut self, context: &[u8], row: &[u8]) -> Result<Handle> {
        let mut handle = [0; 4];
        self.ask(
            Operation::Load,
            0,
            0,
            context,
            row,
            &mut Exactly(&mut handle),
        )?;
        Ok(Handle(u32::from_be_bytes(handle)))
    }

    /// Give a handle back: the vault wipes its key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::HandleInvalid`] if it has ended already; and as [`Self::load`].
    pub fn unload(&mut self, handle: Handle) -> Result<()> {
        self.ask(Operation::Unload, 0, handle.0, &[], &[], &mut Nothing)
    }

    /// Sign `message`. What the signature is for is not the caller's to say: the vault's policy has
    /// one context for each kind of key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] if the vault does not allow this caller to sign such a message;
    /// [`ErrorKind::ResourceLimit`] above the rate it allows, and for a message above
    /// [`crate::frame::MAX_DATA`]; [`ErrorKind::HandleInvalid`] if the handle has ended; and as
    /// [`Self::load`].
    pub fn sign(&mut self, key: Handle, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = Parts::default();
        self.ask(Operation::Sign, 0, key.0, &[], message, &mut signature)?;
        Ok(signature.first)
    }

    /// Seal `data`, bound to `label`: it opens only with the same label.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub fn seal(&mut self, key: Handle, label: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let mut sealed = Parts::default();
        self.ask(Operation::Seal, 0, key.0, label, data, &mut sealed)?;
        Ok(sealed.first)
    }

    /// Open what [`Self::seal`] gave, into the front of `out`, which should be a secret buffer. Returns
    /// the length of the data. `out` must have room for it: the sealed data's length, less
    /// [`crate::frame::SEAL_OVERHEAD`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::IntegrityFailure`] if it was sealed with another key or label, or was changed;
    /// [`ErrorKind::InvalidArgument`] if `out` is too short, before anything is sent; and as
    /// [`Self::sign`]. On any error, `out` is zero.
    pub fn open(
        &mut self,
        key: Handle,
        label: &[u8],
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let len = sealed.len().saturating_sub(crate::frame::SEAL_OVERHEAD);
        let result = out
            .get_mut(..len)
            .ok_or_else(|| Error::new(ErrorKind::InvalidArgument, "vault open output length"))
            .and_then(|data| {
                self.ask(Operation::Open, 0, key.0, label, sealed, &mut Exactly(data))
            });
        if result.is_err() {
            out.fill(0);
        }
        result.map(|()| len)
    }

    /// Have the vault make a key of the kind that its policy knows by the number `kind`. The row opens
    /// only with the same `context`, which says where it belongs: a tenant, a purpose, a version.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub fn make(&mut self, kind: u16, context: &[u8]) -> Result<Made> {
        let mut made = Parts::default();
        self.ask(Operation::Make, kind, 0, context, &[], &mut made)?;
        if made.first.len() != ROW_LEN {
            self.broken = true;
            return Err(unexpected());
        }
        Ok(Made {
            row: made.first,
            public_key: made.second,
        })
    }

    /// Have the vault wrap a key row again, under its present root. Store the new row in place of the
    /// old one. Until then the old one still opens, as long as the vault has its root. The key in it
    /// stays the same: whoever has it has it still.
    ///
    /// This is for the tool that moves rows to a new root, under a user of its own. The vault's policy
    /// gives it to no caller that uses keys, and the vault cannot tell a row of a retired key from the
    /// others: ask only for keys on a list of those that stay.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn rewrap(&mut self, context: &[u8], row: &[u8]) -> Result<Vec<u8>> {
        let mut new = vec![0; ROW_LEN];
        self.ask(
            Operation::Rewrap,
            0,
            0,
            context,
            row,
            &mut Exactly(&mut new),
        )?;
        Ok(new)
    }

    fn ask(
        &mut self,
        operation: Operation,
        kind: u16,
        handle: u32,
        label: &[u8],
        body: &[u8],
        answer: &mut impl Answer,
    ) -> Result<()> {
        let request = Request {
            operation,
            kind,
            handle,
            label: label.len(),
            body: body.len(),
        };
        let until = Instant::now() + self.timeout;
        self.exchange(&request, label, body, answer, until)
    }

    /// Send a request and read its reply, all of it by `until`.
    fn exchange(
        &mut self,
        request: &Request,
        label: &[u8],
        body: &[u8],
        answer: &mut impl Answer,
        until: Instant,
    ) -> Result<()> {
        if self.broken {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "the connection to the vault has failed",
            ));
        }
        let request = request.encode()?;
        // Until a whole reply was read, the two ends do not agree where they are.
        self.broken = true;
        self.wire.write(&request, until)?;
        self.wire.write(label, until)?;
        self.wire.write(body, until)?;
        let mut header = [0; REPLY_LEN];
        self.wire.read(&mut header, until)?;
        let reply = Reply::parse(&header)?;
        if reply.status == Status::Done {
            answer.read(&mut self.wire, reply, until)?;
        }
        self.broken = false;
        reply.status.check()
    }
}

const fn unexpected() -> Error {
    Error::new(ErrorKind::UnsupportedFormat, "vault reply length")
}

/// Where a reply goes. The lengths are checked before memory is taken for them.
trait Answer {
    fn read(&mut self, wire: &mut Wire, reply: Reply, until: Instant) -> Result<()>;
}

/// No answer is expected.
struct Nothing;

impl Answer for Nothing {
    fn read(&mut self, _: &mut Wire, reply: Reply, _: Instant) -> Result<()> {
        if (reply.first, reply.second) != (0, 0) {
            return Err(unexpected());
        }
        Ok(())
    }
}

/// An answer of a length that is known before.
struct Exactly<'a>(&'a mut [u8]);

impl Answer for Exactly<'_> {
    fn read(&mut self, wire: &mut Wire, reply: Reply, until: Instant) -> Result<()> {
        if (reply.first, reply.second) != (self.0.len(), 0) {
            return Err(unexpected());
        }
        wire.read(self.0, until)
    }
}

/// An answer whose length the vault says. It holds nothing secret.
#[derive(Default)]
struct Parts {
    first: Vec<u8>,
    second: Vec<u8>,
}

impl Answer for Parts {
    fn read(&mut self, wire: &mut Wire, reply: Reply, until: Instant) -> Result<()> {
        if reply.first == 0 || reply.first > MAX_BODY || reply.second > MAX_SECOND {
            return Err(unexpected());
        }
        self.first = vec![0; reply.first];
        self.second = vec![0; reply.second];
        wire.read(&mut self.first, until)?;
        wire.read(&mut self.second, until)
    }
}
