// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The socket, with a time by which each read and write is over, whatever the other end does.
//!
//! Both ends use it. The operating system's own timeouts are for one call: an end that sends one
//! byte at a time would never meet them. Here the time for reading is for the whole message.
//!
//! **Writing can take longer than its time.** The system starts the time again for each piece of a
//! message that it queues, so an end that reads a long message slowly, a piece at a time, stretches it
//! several times over. An end that reads nothing is cut off at the time.
//!
//! **Nothing but bytes is taken.** The other end can send an open file along with its bytes. Whoever
//! reads those bytes, or closes the socket with them unread, then closes that file, and a close can last
//! as long as the sender likes. So a byte is looked at before it is read, and one that brings a file
//! ends the connection. **Closing the socket can still wait, without an end:** close it on a thread
//! that nobody else needs, after everything that must not wait.

use std::io::{ErrorKind as Io, IoSliceMut, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use asr_core::{Error, ErrorKind, Result};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SocketAddrUnix, SocketFlags,
    SocketType, connect, recvmsg, socket_with, sockopt,
};
use zeroize::Zeroize;

const fn platform(context: &'static str) -> Error {
    Error::new(ErrorKind::Platform, context)
}

const LATE: Error = platform("the vault's socket: out of time");

/// What came first on a quiet connection ([`Wire::begin`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Begin {
    /// This many bytes.
    Got(usize),
    /// The other end closed it.
    Closed,
    /// Nothing, by the time given.
    Quiet,
}

/// One end of a connection.
#[derive(Debug)]
pub struct Wire(UnixStream);

impl Wire {
    /// This end of an accepted connection.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`] if the socket cannot be set up.
    pub fn new(stream: UnixStream) -> Result<Self> {
        // An urgent byte is otherwise dropped on the way, with what it brings, and never looked at.
        sockopt::set_socket_oobinline(&stream, true)
            .map_err(|_| platform("the vault's socket cannot be set up"))?;
        Ok(Self(stream))
    }

    /// Connect to the socket at `path`. A connect to a listener whose queue is full would block, for
    /// as long as it stays full, so this one is asked again instead.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`] if it cannot connect by `until`.
    pub fn connect(path: &Path, until: Instant) -> Result<Self> {
        let failed = |_| platform("the vault's socket cannot be reached");
        let address = SocketAddrUnix::new(path).map_err(failed)?;
        loop {
            let socket = socket_with(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .map_err(failed)?;
            match connect(&socket, &address) {
                Ok(()) => {
                    let stream = UnixStream::from(socket);
                    stream
                        .set_nonblocking(false)
                        .map_err(|_| platform("the vault's socket cannot be set up"))?;
                    return Self::new(stream);
                }
                Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::INTR => {
                    left(until)?;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(failed(e)),
            }
        }
    }

    /// The user at the other end, as the kernel knows it: whoever connected, or whoever began to
    /// listen.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`] if the kernel does not say.
    pub fn peer_uid(&self) -> Result<u32> {
        sockopt::socket_peercred(&self.0)
            .map(|cred| cred.uid.as_raw())
            .map_err(|_| platform("who is at the other end of the vault's socket"))
    }

    /// Wait for the first bytes of a message.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`] if the socket fails, or an open file came with the bytes.
    pub fn begin(&mut self, out: &mut [u8], until: Instant) -> Result<Begin> {
        loop {
            let Ok(left) = left(until) else {
                return Ok(Begin::Quiet);
            };
            return match self.read_once(out, left) {
                Ok(0) => Ok(Begin::Closed),
                Ok(n) => Ok(Begin::Got(n)),
                Err(e) if again(e.kind()) => continue,
                Err(_) => Err(platform("the vault's socket failed")),
            };
        }
    }

    fn read_once(&mut self, out: &mut [u8], left: Duration) -> std::io::Result<usize> {
        self.0.set_read_timeout(Some(left))?;
        // No room for anything but bytes: the kernel says that something else is there
        // (`MSG_CTRUNC`), and as this only looks, it closes nothing.
        let seen = recvmsg(
            &self.0,
            &mut [IoSliceMut::new(out)],
            &mut RecvAncillaryBuffer::default(),
            RecvFlags::PEEK,
        )?;
        if seen.flags.contains(ReturnFlags::CTRUNC) {
            return Err(Io::InvalidData.into());
        }
        // These bytes and no more: what came after them was not looked at.
        self.0.read(out.get_mut(..seen.bytes).unwrap_or_default())
    }

    /// Fill `out`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`] if the other end closed, or the time is over first.
    pub fn read(&mut self, mut out: &mut [u8], until: Instant) -> Result<()> {
        while !out.is_empty() {
            match self.begin(out, until)? {
                Begin::Got(n) => out = out.get_mut(n..).unwrap_or_default(),
                Begin::Closed => return Err(platform("the vault's socket was closed")),
                Begin::Quiet => return Err(LATE),
            }
        }
        Ok(())
    }

    /// Read `len` bytes and keep none, in a small piece of memory of its own. They may be a secret (the
    /// data of a refused `seal`), so that piece is wiped, on an error too.
    ///
    /// # Errors
    ///
    /// As [`Self::read`].
    pub fn discard(&mut self, len: usize, until: Instant) -> Result<()> {
        self.discard_through(&mut [0; 4096], len, until)
    }

    fn discard_through(
        &mut self,
        scratch: &mut [u8; 4096],
        mut len: usize,
        until: Instant,
    ) -> Result<()> {
        let mut result = Ok(());
        while len > 0 && result.is_ok() {
            let part = scratch.get_mut(..len.min(4096)).unwrap_or_default();
            result = self.read(part, until);
            len -= part.len();
        }
        scratch.zeroize();
        result
    }

    /// Write all of `bytes`.
    ///
    /// # Errors
    ///
    /// As [`Self::read`].
    pub fn write(&mut self, mut bytes: &[u8], until: Instant) -> Result<()> {
        while !bytes.is_empty() {
            let left = left(until)?;
            let wrote = self
                .0
                .set_write_timeout(Some(left))
                .and_then(|()| self.0.write(bytes));
            match wrote {
                Ok(n) if n > 0 => bytes = bytes.get(n..).unwrap_or_default(),
                Err(e) if again(e.kind()) => {}
                _ => return Err(platform("the vault's socket was closed")),
            }
        }
        Ok(())
    }
}

const fn again(kind: Io) -> bool {
    matches!(kind, Io::Interrupted | Io::WouldBlock | Io::TimedOut)
}

/// The time that is left, never zero: the operating system reads a timeout of zero as none at all.
fn left(until: Instant) -> Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(LATE)
    } else {
        Ok(left.max(Duration::from_millis(1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
    /// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
    fn to_log(line: &str) {
        use std::io::Write as _;
        let test = std::thread::current();
        let test = test.name().unwrap_or("a test");
        let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
    }

    fn soon(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    #[test]
    fn a_message_that_comes_byte_by_byte_ends_at_its_time() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let mut wire = Wire::new(a).unwrap();
        let slow = std::thread::spawn(move || {
            for _ in 0..40 {
                if b.write_all(&[1]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let started = Instant::now();
        let error = wire.read(&mut [0; 1000], soon(100)).unwrap_err();
        assert_eq!(error, LATE);
        assert!(started.elapsed() < Duration::from_millis(300));
        drop(wire);
        slow.join().unwrap();
    }

    #[test]
    fn a_write_that_nobody_reads_ends_at_its_time() {
        let (a, _b) = UnixStream::pair().unwrap();
        let started = Instant::now();
        let wrote = Wire::new(a).unwrap().write(&vec![0; 1 << 24], soon(100));
        assert_eq!(wrote.unwrap_err(), LATE);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_closed_end_and_a_quiet_one_are_told_apart() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut wire = Wire::new(a).unwrap();
        let mut byte = [0];
        assert_eq!(wire.begin(&mut byte, soon(20)).unwrap(), Begin::Quiet);
        drop(b);
        assert_eq!(wire.begin(&mut byte, soon(20)).unwrap(), Begin::Closed);
        assert!(wire.read(&mut byte, soon(20)).is_err());
    }

    #[test]
    fn what_is_dropped_is_wiped_on_an_error_too() {
        for (sent, closed) in [(5000, false), (4096, false), (5000, true), (100, true)] {
            let (a, mut b) = UnixStream::pair().unwrap();
            b.write_all(&vec![0x5a; sent]).unwrap();
            let len = if closed { sent + 1 } else { sent };
            drop(b);
            let mut scratch = [0xa5; 4096];
            let dropped = Wire::new(a)
                .unwrap()
                .discard_through(&mut scratch, len, soon(1000));
            assert_eq!(dropped.is_err(), closed);
            assert_eq!(scratch, [0; 4096], "{sent}");
        }
    }

    /// An open file that comes with a byte ends the connection before the byte is read,
    /// wherever it is in the message, and also with an urgent byte.
    #[test]
    fn an_open_file_with_a_byte_is_refused_and_not_taken() {
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
        use std::io::IoSlice;
        use std::mem::MaybeUninit;
        use std::os::fd::AsFd;
        for flags in [SendFlags::empty(), SendFlags::OOB] {
            for before in [0, 7] {
                let (a, mut b) = UnixStream::pair().unwrap();
                let mut wire = Wire::new(a).unwrap();
                b.write_all(&vec![1; before]).unwrap();
                // The end of a pipe: the other end sees when its last copy is closed.
                let (mut end, file) = std::io::pipe().unwrap();
                rustix::io::ioctl_fionbio(&end, true).unwrap();
                let files = [file.as_fd()];
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                let mut control = SendAncillaryBuffer::new(&mut space);
                assert!(control.push(SendAncillaryMessage::ScmRights(&files)));
                let sent = sendmsg(&b, &[IoSlice::new(&[2])], &mut control, flags);
                // A kernel without urgent bytes on such a socket (AlmaLinux 10's) refuses this one, and
                // then nobody can send it. The ordinary byte, above, was sent.
                if flags == SendFlags::OOB && sent == Err(rustix::io::Errno::OPNOTSUPP) {
                    continue;
                }
                assert_eq!(sent, Ok(1));
                drop(file);
                let error = wire.read(&mut [0; 20], soon(5000)).unwrap_err();
                assert_eq!(error, platform("the vault's socket failed"));
                let open = end.read(&mut [0]).map_err(|e| e.kind());
                assert_eq!(open, Err(Io::WouldBlock), "it was not closed by a read");
                drop(wire);
                assert_eq!(end.read(&mut [0]).unwrap(), 0, "it ends with the socket");
            }
        }
    }

    /// An urgent byte without a file is a byte like the others.
    #[test]
    fn an_urgent_byte_is_read_in_its_place() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let mut wire = Wire::new(a).unwrap();
        b.write_all(&[1, 2]).unwrap();
        // A kernel without urgent bytes on such a socket refuses this, and then nobody can send one.
        if rustix::net::send(&b, &[3], rustix::net::SendFlags::OOB).is_err() {
            to_log("SKIPPED: this kernel sends no urgent bytes on such a socket");
            return;
        }
        b.write_all(&[4]).unwrap();
        let mut out = [0; 4];
        wire.read(&mut out, soon(5000)).unwrap();
        assert_eq!(out, [1, 2, 3, 4]);
    }

    /// A socket at `path` whose queue is full, and the connections that fill it.
    fn full_queue(path: &Path) -> (UnixListener, Vec<Wire>) {
        let socket = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&socket, &SocketAddrUnix::new(path).unwrap()).unwrap();
        rustix::net::listen(&socket, 0).unwrap();
        let mut waiting = Vec::new();
        let started = Instant::now();
        let error = loop {
            match Wire::connect(path, soon(100)) {
                Ok(wire) => waiting.push(wire),
                Err(error) => break error,
            }
        };
        assert_eq!(error, LATE);
        assert!(waiting.len() < 10 && started.elapsed() < Duration::from_secs(2));
        (socket.into(), waiting)
    }

    #[test]
    fn a_connect_to_a_full_queue_ends_at_its_time() {
        let folder = std::env::temp_dir().join(format!("asr-wire-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("full");
        let _full = full_queue(&path);
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(Wire::connect(&path, soon(100)).is_err());
    }

    /// A vault that is slow twice: its queue has room only after a while, and then it does not answer.
    #[test]
    fn connect_and_its_first_question_share_one_time() {
        let folder = std::env::temp_dir().join(format!("asr-hello-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("slow");
        let (listener, waiting) = full_queue(&path);
        let vault = std::thread::spawn(move || {
            // Room after a third of the caller's time: a busy machine may run this thread much later.
            std::thread::sleep(Duration::from_secs(1));
            // If this thread ran late, the caller gave up before it was in the queue, and never comes.
            listener.set_nonblocking(true).unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            let accept = |_| loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == Io::WouldBlock => {
                        assert!(
                            Instant::now() < until,
                            "this thread ran late: no caller came"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            let mut streams: Vec<_> = (0..=waiting.len()).map(accept).collect();
            let mut hello = [0; crate::frame::REQUEST_LEN];
            streams.last_mut().unwrap().read_exact(&mut hello).unwrap();
            // The end of the caller's connection, not an answer, is what it waits for.
            assert_eq!(streams.last_mut().unwrap().read(&mut [0]).unwrap(), 0);
        });
        let started = Instant::now();
        let own = rustix::process::geteuid().as_raw();
        let connected = crate::Vault::connect_to(&path, own, Duration::from_secs(3));
        let took = started.elapsed();
        assert_eq!(connected.unwrap_err(), LATE);
        // With a time for each, it would be 4 seconds.
        assert!(took >= Duration::from_secs(3), "{took:?}");
        assert!(took < Duration::from_millis(3900), "{took:?}");
        vault.join().unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
