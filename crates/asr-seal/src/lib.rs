// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Sealed frames between two processes that got their keys from the same place.
//!
//! For a crate that may not link signing code, such as the channel of a worker process.
//! `asr-crypto` has the same cipher, but it also signs, and a feature flag is not a boundary.
//!
//! - **Cipher:** AES-256-GCM-SIV (RFC 8452), from `aes-gcm-siv`, as in `asr-crypto`.
//! - **Keys:** one for each direction ([`ChannelKey`]), in a locked `asr-memory` buffer, wiped on
//!   drop and never in a `Debug`. Whoever makes the channel draws them. There is no key exchange.
//! - **Nonce:** the direction (1 byte, 1 or 2), three zero bytes, and the frame's number in its
//!   direction (8 bytes, big-endian, from 0). **It is not sent.** Each side counts for itself, so a
//!   frame that is repeated, dropped, reordered or turned round does not open.
//! - **Header:** authenticated, not sealed. What a frame's header means is the caller's.
//!
//! **It refuses rather than guesses:**
//!
//! - After [`MAX_FRAMES`] frames a direction is at its end. The counter never wraps.
//! - The first frame that does not open ends the channel, in both directions and for good
//!   ([`Opener::open`]). There is no way to go on after it, and the keys are wiped.
//!
//! **What it does not do:** tell a channel that was closed from one whose last frames were cut off
//! (the caller sees the end of the stream, and says at the end of a message that it is whole); hide
//! how long a frame is, or when it was sent; or protect a key from whoever can read the process.
//! As in `asr-crypto`, the primitive's own stack is not wiped (`docs/known-limitations.md`).

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aes_gcm_siv::aead::AeadInOut;
use aes_gcm_siv::{Aes256GcmSiv, KeyInit};
use asr_core::{Error, ErrorKind, Result};
use asr_memory::{MemoryConfig, SecretBuf, SensitiveMemory};

/// The length of a direction's key.
pub const KEY_LEN: usize = 32;
/// The length of a frame's tag.
pub const TAG_LEN: usize = 16;
/// The longest header a frame may have.
pub const MAX_HEADER_LEN: usize = 1024;
/// The longest body a frame may have: 16 MiB.
pub const MAX_BODY_LEN: usize = 16 * 1024 * 1024;
/// The most frames in one direction of one channel: 2^48. No two frames of a key share a nonce, so
/// what bounds it is the cipher's block size. At 2^48 frames of [`MAX_BODY_LEN`] (2^20 blocks) an
/// attacker's advantage from repeated blocks is about 2^48 * 2^40 / 2^129, which is 2^-41. At 50 000
/// frames a second it takes 178 years.
pub const MAX_FRAMES: u64 = 1 << 48;

const NONCE_LEN: usize = 12;

/// Which end of the channel this is. The two ends must differ, and whoever makes the channel says
/// which is which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Seals with the first key and opens with the second.
    First,
    /// Seals with the second key and opens with the first.
    Second,
}

/// The key of one direction, in locked memory. Wiped on drop.
pub struct ChannelKey(SecretBuf);

impl fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelKey")
    }
}

impl ChannelKey {
    /// Moves a key into locked memory. `source` is wiped, also when this fails.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if every byte is zero, which is a key that nobody drew.
    /// [`ErrorKind::CapabilityUnavailable`] if the memory cannot be locked, and
    /// [`ErrorKind::Platform`] if there is none. There is no unlocked key.
    pub fn take(source: &mut [u8; KEY_LEN]) -> Result<Self> {
        let taken = if source.iter().fold(0, |all, byte| all | byte) == 0 {
            Err(Error::new(ErrorKind::InvalidArgument, "channel key"))
        } else {
            SensitiveMemory::new(MemoryConfig::strict(KEY_LEN, 1)).alloc_from(source)
        };
        asr_memory::wipe(source);
        taken.map(Self)
    }

    /// The key's bytes, for the one who makes the channel to hand to its ends. Keep the borrow
    /// short, and wipe every copy.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

/// One direction of the channel: its key, its number and how far it is.
struct Direction {
    key: ChannelKey,
    number: u8,
    next: u64,
    /// Set by either end's failure, and never cleared.
    ended: Arc<AtomicBool>,
}

impl Direction {
    /// The nonce of the next frame.
    fn nonce(&self) -> Result<[u8; NONCE_LEN]> {
        if self.next >= MAX_FRAMES {
            return Err(Error::new(ErrorKind::ResourceLimit, "channel frame limit"));
        }
        let [a, b, c, d, e, f, g, h] = self.next.to_be_bytes();
        Ok([self.number, 0, 0, 0, a, b, c, d, e, f, g, h])
    }

    /// Refuses an ended channel, and what is too long, before anything is changed.
    fn admit(&mut self, header: &[u8], body: &[u8]) -> Result<()> {
        if self.ended.load(Ordering::Acquire) {
            self.key.0.wipe();
            return Err(Error::new(ErrorKind::InvalidState, "channel ended"));
        }
        if header.len() > MAX_HEADER_LEN || body.len() > MAX_BODY_LEN {
            return Err(Error::new(ErrorKind::ResourceLimit, "frame too long"));
        }
        Ok(())
    }

    fn end(&mut self) {
        self.ended.store(true, Ordering::Release);
        self.key.0.wipe();
    }
}

/// The half that seals what this end sends.
pub struct Sealer(Direction);

/// The half that opens what the other end sent.
pub struct Opener(Direction);

/// The two halves of one end of a channel. `first` is the key of what [`End::First`] sends, and
/// `second` of what [`End::Second`] sends. Use a pair of keys for one channel only.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if the two keys are the same.
pub fn channel(end: End, first: ChannelKey, second: ChannelKey) -> Result<(Sealer, Opener)> {
    if first.0.ct_eq(second.expose()) {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "channel keys are the same",
        ));
    }
    let ended = Arc::new(AtomicBool::new(false));
    let direction = |key, number| Direction {
        key,
        number,
        next: 0,
        ended: Arc::clone(&ended),
    };
    let (first, second) = (direction(first, 1), direction(second, 2));
    Ok(match end {
        End::First => (Sealer(first), Opener(second)),
        End::Second => (Sealer(second), Opener(first)),
    })
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sealer")
    }
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Opener")
    }
}

impl Sealer {
    /// Seals the next frame: `body` becomes the ciphertext, in place, and the tag comes back.
    /// `header` is authenticated and stays as it is. Frames must arrive in the order they were
    /// sealed in.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] if the header or the body is too long (nothing was changed, and
    /// the channel goes on) or the direction has had [`MAX_FRAMES`] frames.
    /// [`ErrorKind::InvalidState`] if the channel has ended. **On an error `body` is still the
    /// plaintext:** it must not be sent.
    pub fn seal(&mut self, header: &[u8], body: &mut [u8]) -> Result<[u8; TAG_LEN]> {
        self.0.admit(header, body)?;
        let nonce = self.0.nonce()?;
        // Counted before the cipher runs, so that no failure can bring a nonce back
        self.0.next += 1;
        let sealed = seal(self.0.key.expose(), &nonce, header, body);
        if sealed.is_err() {
            self.0.end();
        }
        sealed
    }

    /// Ends the channel in both directions, as a frame that does not open does. For a caller that
    /// found something else wrong with a frame.
    pub fn end(&mut self) {
        self.0.end();
    }
}

impl Opener {
    /// Checks and opens the next frame, in place.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::IntegrityFailure`] if this is not the next frame, whole and unchanged, that the
    /// other end sealed. `body` is then zero, and **the channel has ended**: every later call, on
    /// this half and on the [`Sealer`], fails with [`ErrorKind::InvalidState`].
    /// [`ErrorKind::ResourceLimit`] if the header or the body is too long, or the direction has had
    /// [`MAX_FRAMES`] frames: the channel has ended then too.
    pub fn open(&mut self, header: &[u8], body: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<()> {
        let opened = self.0.admit(header, body).and_then(|()| {
            let nonce = self.0.nonce()?;
            open(self.0.key.expose(), &nonce, header, body, tag)
        });
        match opened {
            Ok(()) => self.0.next += 1,
            Err(_) => {
                asr_memory::wipe(body);
                self.0.end();
            }
        }
        opened
    }

    /// Ends the channel in both directions: see [`Sealer::end`].
    pub fn end(&mut self) {
        self.0.end();
    }
}

fn cipher(key: &[u8]) -> Result<Aes256GcmSiv> {
    // The key schedule is wiped on drop: `aes` and `polyval` have their `zeroize` feature here
    Aes256GcmSiv::new_from_slice(key).map_err(|_| Error::new(ErrorKind::CryptoFailure, "frame key"))
}

fn seal(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    header: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    cipher(key)?
        .encrypt_inout_detached(&(*nonce).into(), header, body.into())
        .map(Into::into)
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "frame seal"))
}

fn open(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    header: &[u8],
    body: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    cipher(key)?
        .decrypt_inout_detached(&(*nonce).into(), header, body.into(), &(*tag).into())
        .map_err(|_| Error::new(ErrorKind::IntegrityFailure, "frame open"))
}

/// A start-up self-test, for a process that does not link `asr-crypto`: one answer of RFC 8452
/// (appendix C.2, with a header and a body), and the same frame refused after one bit changed.
///
/// # Errors
///
/// [`ErrorKind::CryptoFailure`] if an answer differs. The process must not go on.
pub fn self_test() -> Result<()> {
    self_test_with(&SELF_TEST_TAG)
}

const SELF_TEST_KEY: [u8; KEY_LEN] = {
    let mut key = [0; KEY_LEN];
    key[0] = 1;
    key
};
const SELF_TEST_NONCE: [u8; NONCE_LEN] = [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const SELF_TEST_BODY: [u8; 8] = [2, 0, 0, 0, 0, 0, 0, 0];
const SELF_TEST_SEALED: [u8; 8] = [0x1d, 0xe2, 0x29, 0x67, 0x23, 0x7a, 0x81, 0x32];
const SELF_TEST_TAG: [u8; TAG_LEN] = [
    0x91, 0x21, 0x3f, 0x26, 0x7e, 0x3b, 0x45, 0x2f, 0x02, 0xd0, 0x1a, 0xe3, 0x3e, 0x4e, 0xc8, 0x54,
];

fn self_test_with(expected: &[u8; TAG_LEN]) -> Result<()> {
    let wrong = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let header = [1];
    let mut body = SELF_TEST_BODY;
    let mut tag = seal(&SELF_TEST_KEY, &SELF_TEST_NONCE, &header, &mut body)?;
    if body != SELF_TEST_SEALED || tag != *expected {
        return Err(wrong());
    }
    let mut again = body;
    open(&SELF_TEST_KEY, &SELF_TEST_NONCE, &header, &mut again, &tag)?;
    tag[0] ^= 1;
    if again != SELF_TEST_BODY
        || open(&SELF_TEST_KEY, &SELF_TEST_NONCE, &header, &mut body, &tag).is_ok()
    {
        return Err(wrong());
    }
    Ok(())
}

#[cfg(test)]
mod graph_tests;
#[cfg(test)]
mod tests;
