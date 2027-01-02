// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Commands and sessions.
//!
//! **Sessions.** A session is bound to the sealed object, whose authorisation value is the host secret:
//! its key is `KDFa(host secret, "ATH", nonces)`, HMAC-SHA-384 all through. Every command in it,
//! and every answer that says that the command was done, has an HMAC under that key and the host secret,
//! so such an answer that someone on the wire changed is refused. **An error has no HMAC,** by the
//! specification, nor has the answer to a command outside a session: someone on the wire can make any
//! command fail with any error, so no error is proof of anything. A secret parameter is encrypted with the specification's XOR method: a one-time pad from
//! `KDFa(session key and host secret, "XOR", fresh nonces)`, which is HMAC-SHA-384 in counter mode. The
//! other method, AES in CFB mode, would need a cipher mode that no crate reviewed here has.

use std::io::{Read, Write};

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::{SHA384_LEN, ct_eq, hmac_sha384, sha384};
use asr_crypto::random;
use asr_memory::SecretBuf;
use zeroize::Zeroizing;

use crate::answer::{Answer, HEADER_LEN};
use crate::wire::{ALG_NULL, ALG_SHA384, ALG_XOR, In, MAX_MESSAGE, Out};

pub(crate) const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PASSWORD: u32 = 0x4000_0009;

const CONTINUE: u8 = 0x01;
/// The first parameter of the command is encrypted.
pub(crate) const ENCRYPT_COMMAND: u8 = 0x20;
/// The first parameter of the answer is.
const ENCRYPT_ANSWER: u8 = 0x40;

/// How often a command is sent again when the TPM says that it is busy.
const RETRIES: u32 = 20;

/// The commands that this crate knows. There are no others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Command {
    NvUndefineSpace = 0x0122,
    NvDefineSpace = 0x012a,
    CreatePrimary = 0x0131,
    NvIncrement = 0x0134,
    PolicyNv = 0x0149,
    NvRead = 0x014e,
    Create = 0x0153,
    Load = 0x0157,
    Quote = 0x0158,
    Unseal = 0x015e,
    FlushContext = 0x0165,
    NvReadPublic = 0x0169,
    PolicyAuthValue = 0x016b,
    StartAuthSession = 0x0176,
    GetCapability = 0x017a,
    PcrRead = 0x017e,
    PolicyPcr = 0x017f,
    #[cfg(test)]
    Duplicate = 0x014b,
    #[cfg(test)]
    Hmac = 0x0155,
    #[cfg(test)]
    PolicyCommandCode = 0x016c,
    #[cfg(any(test, feature = "test-hooks"))]
    PcrExtend = 0x0182,
}

impl Command {
    pub(crate) const fn code(self) -> u32 {
        self as u32
    }

    const fn gives_handle(self) -> bool {
        matches!(
            self,
            Self::CreatePrimary | Self::Load | Self::StartAuthSession
        )
    }
}

/// Something that takes commands and gives answers.
pub(crate) trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// The host's TPM.
///
/// Only the process that holds the keys may open its device.
pub struct Tpm {
    stream: Box<dyn Stream>,
    /// What a test says of Secure Boot. `None` for the host's own TPM: the firmware is asked.
    secure_boot: Option<bool>,
}

impl core::fmt::Debug for Tpm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tpm").finish_non_exhaustive()
    }
}

/// A thing in the TPM, by its handle and its name. The name of an object or counter is a digest of
/// what it is, worked out here and never taken from an answer, so the HMAC of a command holds the
/// TPM to the thing that was meant.
#[derive(Clone, Copy)]
pub(crate) struct Entity<'a> {
    pub(crate) handle: u32,
    pub(crate) name: &'a [u8],
}

/// SHA-384's identifier, then the digest of a public area: an object's or a counter's name.
pub(crate) fn name_of(public: &[u8]) -> Vec<u8> {
    [&ALG_SHA384.to_be_bytes()[..], &sha384(public)].concat()
}

/// A hierarchy, a PCR or a session has its handle for a name.
pub(crate) const fn handle_name(handle: u32) -> [u8; 4] {
    handle.to_be_bytes()
}

/// The specification's key derivation (part 1, section 11.4.10.2): HMAC-SHA-384 in counter mode, as
/// NIST SP 800-108 has it. It is **XORed into `out`**, so that no buffer
/// but the caller's holds it.
pub(crate) fn kdfa(key: &[u8], label: &[u8], u: &[u8], v: &[u8], out: &mut [u8]) -> Result<()> {
    let failed = |_| Error::new(ErrorKind::ResourceLimit, "TPM key derivation length");
    let bits = u32::try_from(out.len().saturating_mul(8)).map_err(failed)?;
    for (i, chunk) in (1u32..).zip(out.chunks_mut(SHA384_LEN)) {
        let parts: [&[u8]; 6] = [&i.to_be_bytes(), label, &[0], u, v, &bits.to_be_bytes()];
        let block = Zeroizing::new(hmac_sha384(key, &parts)?);
        for (to, from) in chunk.iter_mut().zip(block.iter()) {
            *to ^= *from;
        }
    }
    Ok(())
}

/// The kind of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionKind {
    Hmac = 0,
    Policy = 1,
}

/// A session with the TPM, keyed with the host secret. It ends with the first command that it
/// authorises.
pub(crate) struct Session<'a> {
    pub(crate) handle: u32,
    key: Zeroizing<[u8; SHA384_LEN]>,
    /// The authorisation value of what the session is used on: the host secret again.
    auth: &'a [u8],
    nonce_tpm: Vec<u8>,
}

/// What authorises a command.
pub(crate) enum Authority<'a> {
    None,
    /// The owner's hierarchy, whose password is empty on a host that nobody set one on.
    EmptyPassword,
    /// The session, and which parameter is encrypted.
    Session(Session<'a>, u8),
}

/// What a command gave.
pub(crate) struct Done {
    pub(crate) handle: Option<u32>,
    /// A secret among them is still encrypted.
    pub(crate) parameters: Vec<u8>,
}

/// The number of a format-one response code, without what it was about.
const fn plain_code(code: u32) -> u32 {
    if code & 0x80 != 0 { code & 0xbf } else { code }
}

/// The error's context when another counter is at an index already.
pub(crate) const NV_TAKEN: &str = "the TPM has something else there";

/// The error's context when a counter was removed, or a file names one that is not there.
pub(crate) const COUNTER_GONE: &str = "the counter is gone from the TPM";

/// The error's context when a PCR, whichever it was, was extended between the policy and its use. The
/// TPM has one count of extends for nearly all of them, so a program that the kernel measures is enough.
pub(crate) const PCRS_MOVED: &str = "the PCRs change faster than the key is opened";

/// What a response code means for the caller.
fn refusal(command: Command, code: u32) -> Error {
    const AUTH_FAIL: u32 = 0x8e;
    const BAD_AUTH: u32 = 0xa2;
    const POLICY_FAIL: u32 = 0x9d;
    const VALUE: u32 = 0x84;
    const POLICY: u32 = 0x126;
    const PCR_CHANGED: u32 = 0x128;
    const LOCKOUT: u32 = 0x921;
    const NV_SPACE: u32 = 0x14b;
    const NV_DEFINED: u32 = 0x14c;
    const COMMAND_CODE: u32 = 0x143;
    const SENSITIVE: u32 = 0x155;
    const HANDLE: u32 = 0x8b;
    const AUTH_UNAVAILABLE: u32 = 0x12f;
    // A code of format one is about something that was sent: a key, a size, a handle. Of the others, a
    // warning says that the TPM cannot do it now: no memory, too many sessions, busy, locked out.
    let about_what_was_sent = code & 0x80 != 0;
    let warning = code & 0x980 == 0x900;
    match (command, plain_code(code)) {
        (_, AUTH_FAIL | BAD_AUTH) => Error::new(
            ErrorKind::AuthenticationFailed,
            "the TPM refused the host's secret, or its owner has a password",
        ),
        // ASR's own counters are all read with a secret.
        (Command::NvRead, AUTH_UNAVAILABLE) => Error::new(
            ErrorKind::AuthenticationFailed,
            "what is at the counter's index is not this host's",
        ),
        (Command::Unseal, PCR_CHANGED) => Error::new(ErrorKind::Platform, PCRS_MOVED),
        (Command::Unseal, POLICY_FAIL | VALUE) => Error::new(
            ErrorKind::PolicyViolation,
            "the TPM does not open the key in this state",
        ),
        (Command::PolicyNv, POLICY) => Error::new(
            ErrorKind::PolicyViolation,
            "the TPM's counter has moved since",
        ),
        (Command::CreatePrimary | Command::StartAuthSession, POLICY_FAIL) => {
            Error::new(ErrorKind::Platform, "the TPM refused a command")
        }
        (Command::CreatePrimary, _) if about_what_was_sent => {
            unqualified("the TPM has no AES-256 storage key with SHA-384")
        }
        (Command::Load, code) if about_what_was_sent || code == SENSITIVE => Error::new(
            ErrorKind::IntegrityFailure,
            "the sealed key is not from this TPM, or was changed",
        ),
        (
            Command::NvRead | Command::NvIncrement | Command::PolicyNv | Command::NvReadPublic,
            HANDLE,
        ) => Error::new(ErrorKind::InvalidState, COUNTER_GONE),
        (_, COMMAND_CODE) => unqualified("the TPM lacks a command"),
        (Command::NvDefineSpace, NV_SPACE) => Error::new(
            ErrorKind::ResourceLimit,
            "the TPM has no room for a counter",
        ),
        (Command::NvDefineSpace, NV_DEFINED) => Error::new(ErrorKind::ResourceLimit, NV_TAKEN),
        (_, LOCKOUT) => Error::new(ErrorKind::Platform, "the TPM is locked out"),
        _ if warning => Error::new(
            ErrorKind::Platform,
            "the TPM is busy or has no room just now",
        ),
        _ => Error::new(ErrorKind::Platform, "the TPM refused a command"),
    }
}

/// A TPM that this record does not accept.
pub(crate) const fn unqualified(context: &'static str) -> Error {
    Error::capability_unavailable(asr_core::Capability::Tpm2, context)
}

impl Tpm {
    /// Open the host's TPM, through the kernel's resource manager (`/dev/tpmrm0`), which gives each
    /// opener its own objects and sessions and clears them at the end.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::CapabilityUnavailable`] for `tpm2` if there is none, or this process may not open
    /// it.
    pub fn open() -> Result<Self> {
        use std::os::unix::fs::FileTypeExt;
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/tpmrm0")
            .map_err(|e| {
                unqualified(if e.kind() == std::io::ErrorKind::NotFound {
                    "the host has no TPM 2.0"
                } else {
                    "the TPM's device cannot be opened"
                })
            })?;
        if !file
            .metadata()
            .is_ok_and(|m| m.file_type().is_char_device())
        {
            return Err(unqualified("the TPM's device is not a device"));
        }
        Ok(Self::over(file, None))
    }

    pub(crate) fn over(stream: impl Stream + 'static, secure_boot: Option<bool>) -> Self {
        Self {
            stream: Box::new(stream),
            secure_boot,
        }
    }

    /// A software TPM at a Unix socket, in place of the host's, and what to say of Secure Boot.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] in a build without debug assertions, which every release is: a
    /// key sealed to a program is sealed to nothing. [`ErrorKind::Platform`] if nothing
    /// answers there.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn software(socket: &std::path::Path, secure_boot: bool) -> Result<Self> {
        if !cfg!(debug_assertions) {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "a software TPM is for tests only",
            ));
        }
        std::os::unix::net::UnixStream::connect(socket)
            .map(|stream| Self::over(stream, Some(secure_boot)))
            .map_err(|_| Error::new(ErrorKind::Platform, "no software TPM answers"))
    }

    /// Extend a PCR of a software TPM with this digest, as firmware and the kernel do. **For tests only.**
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] in a build without debug assertions; the TPM's own.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn extend(&mut self, pcr: u8, digest: &[u8; 48]) -> Result<()> {
        if !cfg!(debug_assertions) {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "a software TPM is for tests only",
            ));
        }
        let parameters = Out::new().u32(1).u16(ALG_SHA384).raw(digest);
        let entity = [Entity {
            handle: pcr.into(),
            name: &[],
        }];
        self.run(
            Command::PcrExtend,
            &entity,
            parameters,
            Authority::EmptyPassword,
        )
        .map(drop)
    }

    /// Refuse unless the firmware says that Secure Boot is on and its keys are locked.
    pub(crate) fn require_secure_boot(&self) -> Result<()> {
        // The value follows four bytes of attributes.
        let says = |name: &str| {
            let path =
                format!("/sys/firmware/efi/efivars/{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c");
            match std::fs::read(path).as_deref() {
                Ok([_, _, _, _, value]) => Some(*value),
                _ => None,
            }
        };
        let on = self
            .secure_boot
            .unwrap_or_else(|| says("SecureBoot") == Some(1) && says("SetupMode") == Some(0));
        if on {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::PolicyViolation,
                "Secure Boot is off: nothing is sealed to this start-up",
            ))
        }
    }

    /// Send one command and read its answer.
    fn exchange(&mut self, command: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let failed = |_| Error::new(ErrorKind::Platform, "the TPM cannot be reached");
        self.stream.write_all(command).map_err(failed)?;
        // The kernel gives an answer in one read and drops what does not fit. A socket may give it in
        // pieces.
        let mut answer = Zeroizing::new(vec![0; MAX_MESSAGE]);
        let mut got = 0;
        loop {
            let room = answer.get_mut(got..).unwrap_or_default();
            let n = match self.stream.read(room) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => other.map_err(failed)?,
            };
            got += n;
            let whole = match answer.first_chunk::<HEADER_LEN>() {
                Some(header) if got >= HEADER_LEN => Some(Answer::length(header)?),
                _ => None,
            };
            if whole.is_some_and(|len| got >= len) {
                break;
            }
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::Platform,
                    "the TPM's answer ended early",
                ));
            }
        }
        answer.truncate(got);
        Ok(answer)
    }

    /// Run a command. `handles` are the ones in front, with their names; a session that authorises
    /// the first of them is used up, whether the command succeeds or not.
    pub(crate) fn run(
        &mut self,
        command: Command,
        handles: &[Entity<'_>],
        parameters: Out,
        authority: Authority<'_>,
    ) -> Result<Done> {
        self.run_for(command, handles, parameters, authority, None)
    }

    /// As [`Self::run`]. With `secret`, the first parameter of the answer comes encrypted and has that
    /// length, and it is decrypted there and nowhere else.
    pub(crate) fn run_for(
        &mut self,
        command: Command,
        handles: &[Entity<'_>],
        mut parameters: Out,
        mut authority: Authority<'_>,
        secret: Option<&mut SecretBuf>,
    ) -> Result<Done> {
        if let (Authority::Session(_, attributes), Some(_)) = (&mut authority, &secret) {
            *attributes |= ENCRYPT_ANSWER;
        }
        let nonce: [u8; SHA384_LEN] = random::array()?;
        let authorisation = match &authority {
            Authority::None => None,
            Authority::EmptyPassword => Some(
                Out::new()
                    .u32(RS_PASSWORD)
                    .sized(&[])
                    .u8(CONTINUE)
                    .sized(&[]),
            ),
            Authority::Session(session, attributes) => {
                if attributes & ENCRYPT_COMMAND != 0 {
                    session.encrypt(parameters.bytes_mut(), &nonce, &session.nonce_tpm)?;
                }
                let mut hashed = command.code().to_be_bytes().to_vec();
                for entity in handles {
                    hashed.extend_from_slice(entity.name);
                }
                hashed.extend_from_slice(parameters.bytes());
                let hmac =
                    session.hmac(&sha384(&hashed), &nonce, &session.nonce_tpm, *attributes)?;
                Some(
                    Out::new()
                        .u32(session.handle)
                        .sized(&nonce)
                        .u8(*attributes)
                        .sized(&hmac),
                )
            }
        };
        let mut body = Out::new();
        for entity in handles {
            body = body.u32(entity.handle);
        }
        let tag = match &authorisation {
            None => 0x8001,
            Some(area) => {
                let len = u32::try_from(area.bytes().len()).unwrap_or(u32::MAX);
                body = body.u32(len).raw(area.bytes());
                0x8002
            }
        };
        body = body.raw(parameters.bytes());
        let len = body.bytes().len().saturating_add(HEADER_LEN);
        if len > MAX_MESSAGE {
            return Err(Error::new(ErrorKind::ResourceLimit, "TPM command length"));
        }
        let message = Out::new()
            .u16(tag)
            .u32(u32::try_from(len).unwrap_or(u32::MAX))
            .u32(command.code())
            .raw(body.bytes());

        let mut tries = 0;
        let bytes = loop {
            let bytes = self.exchange(message.bytes())?;
            let answer = Answer::parse(&bytes, command.gives_handle(), authorisation.is_some());
            // The TPM is testing itself, was interrupted, asks for time, or does not write to its memory
            // just now (TPM_RC_NV_RATE, TPM_RC_NV_UNAVAILABLE): the same command again.
            let busy = matches!(&answer, Ok(a)
                if matches!(a.code, 0x90a | 0x908 | 0x922 | 0x920 | 0x923));
            if !busy || tries == RETRIES {
                break bytes;
            }
            tries += 1;
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let answer = Answer::parse(&bytes, command.gives_handle(), authorisation.is_some())?;
        if answer.code != 0 {
            if let Authority::Session(session, _) = &authority {
                self.flush(session.handle);
            }
            return Err(refusal(command, answer.code));
        }
        if let (Authority::Session(session, _), Some(said)) = (&authority, answer.session) {
            let rp_hash = sha384(
                &[
                    &[0; 4][..],
                    &command.code().to_be_bytes(),
                    answer.parameters,
                ]
                .concat(),
            );
            let expected = session.hmac(&rp_hash, said.nonce, &nonce, said.attributes)?;
            if !ct_eq(&expected, said.hmac) {
                return Err(Error::new(
                    ErrorKind::IntegrityFailure,
                    "the TPM's answer is not from who has the host's secret",
                ));
            }
            if let Some(secret) = secret {
                session.decrypt(answer.parameters, said.nonce, &nonce, secret)?;
            }
        }
        Ok(Done {
            handle: answer.handle,
            parameters: answer.parameters.to_vec(),
        })
    }

    /// Remove an object or session from the TPM. One that stays is only in the way, and goes when the
    /// device is closed, so a failure changes nothing.
    pub(crate) fn flush(&mut self, handle: u32) {
        let _gone = self.run(
            Command::FlushContext,
            &[],
            Out::new().u32(handle),
            Authority::None,
        );
    }

    /// Begin a session that is bound to `bind`, whose authorisation value is `auth`.
    pub(crate) fn session<'a>(
        &mut self,
        kind: SessionKind,
        bind: u32,
        auth: &'a [u8],
    ) -> Result<Session<'a>> {
        let nonce: [u8; SHA384_LEN] = random::array()?;
        let parameters = Out::new()
            .sized(&nonce)
            .sized(&[]) // No salt: that would need an RSA or ECC key in the TPM.
            .u8(kind as u8)
            .u16(ALG_XOR)
            .u16(ALG_SHA384)
            .u16(ALG_SHA384);
        let entities = [RH_NULL, bind].map(|handle| Entity { handle, name: &[] });
        let done = self.run(
            Command::StartAuthSession,
            &entities,
            parameters,
            Authority::None,
        )?;
        let mut input = In(&done.parameters);
        let nonce_tpm = input.sized()?.to_vec();
        input.end()?;
        let mut key = Zeroizing::new([0; SHA384_LEN]);
        kdfa(auth, b"ATH", &nonce_tpm, &nonce, key.as_mut_slice())?;
        Ok(Session {
            handle: done.handle.unwrap_or(RH_NULL),
            key,
            auth,
            nonce_tpm,
        })
    }
}

impl<'a> Session<'a> {
    /// The same session, to authorise something whose authorisation value is `auth`.
    pub(crate) fn used_on(mut self, auth: &'a [u8]) -> Self {
        self.auth = auth;
        self
    }

    /// The same session, to authorise the owner's hierarchy, whose password is empty, or the object that
    /// the session is bound to, whose secret is in the session's key already.
    pub(crate) fn with_key_alone(self) -> Self {
        self.used_on(&[])
    }

    fn with_auth(&self) -> Zeroizing<Vec<u8>> {
        let mut key = Zeroizing::new(Vec::with_capacity(self.key.len() + self.auth.len()));
        key.extend_from_slice(self.key.as_slice());
        key.extend_from_slice(self.auth);
        key
    }

    fn hmac(
        &self,
        hash: &[u8; SHA384_LEN],
        newer: &[u8],
        older: &[u8],
        attributes: u8,
    ) -> Result<[u8; SHA384_LEN]> {
        hmac_sha384(&self.with_auth(), &[hash, newer, older, &[attributes]])
    }

    /// Encrypt the first parameter, a sized buffer, where it stands.
    fn encrypt(&self, parameters: &mut [u8], newer: &[u8], older: &[u8]) -> Result<()> {
        let len = In(parameters).sized()?.len();
        let first = parameters.get_mut(2..2 + len).unwrap_or_default();
        kdfa(&self.with_auth(), b"XOR", newer, older, first)
    }

    /// Decrypt the only parameter, a sized buffer, into `out`.
    fn decrypt(
        &self,
        parameters: &[u8],
        newer: &[u8],
        older: &[u8],
        out: &mut SecretBuf,
    ) -> Result<()> {
        let mut input = In(parameters);
        let encrypted = input.sized()?;
        input.end()?;
        if encrypted.len() != out.len() {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "the length of what was sealed",
            ));
        }
        out.expose_mut().copy_from_slice(encrypted);
        kdfa(&self.with_auth(), b"XOR", newer, older, out.expose_mut())
    }
}

/// The template of a symmetric algorithm that is not there.
pub(crate) const NO_SCHEME: u16 = ALG_NULL;

#[cfg(test)]
mod tests {
    use super::*;

    /// Made by `vectors/kdfa.py`, without ASR.
    #[test]
    fn kdfa_gives_the_known_answers() {
        let vectors = include_str!("vectors/kdfa.txt");
        let mut seen = 0;
        for line in vectors.lines().filter(|l| !l.starts_with('#')) {
            let (len, expected) = line.split_once(' ').unwrap();
            let mut out = vec![0; len.parse().unwrap()];
            kdfa(&[7; 96], b"XOR", &[1; 48], &[2; 48], &mut out).unwrap();
            let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expected);
            seen += 1;
        }
        assert_eq!(seen, 4);
    }

    #[test]
    fn a_response_code_loses_what_it_was_about() {
        for code in [0x99d, 0xa9d, 0x9d, 0x1dd] {
            assert_eq!(plain_code(code), 0x9d, "{code:x}");
        }
        assert_eq!(plain_code(0x921), 0x921);
    }
}
