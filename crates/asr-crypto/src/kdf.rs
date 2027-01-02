// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Key derivation: HKDF-SHA-384 for keys from keys, Argon2id for keys from passwords.

use asr_core::{Error, ErrorKind, Result};

use crate::hash::SHA384_LEN;
use zeroize::Zeroize;

/// The longest output HKDF-SHA-384 can produce (RFC 5869: 255 hash lengths).
pub const HKDF_SHA384_MAX_OUTPUT: usize = 255 * SHA384_LEN;

/// HKDF-SHA-384: extract from `ikm` with `salt`, then expand with `info` into `out`.
///
/// Build `info` with [`label`] so that different purposes and scopes can never produce the same
/// bytes.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if `out` is empty or longer than [`HKDF_SHA384_MAX_OUTPUT`].
pub fn hkdf_sha384(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    if out.is_empty() || out.len() > HKDF_SHA384_MAX_OUTPUT {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "hkdf-sha-384 output length",
        ));
    }
    let salt = if salt.is_empty() { None } else { Some(salt) };
    hkdf::Hkdf::<sha2::Sha384>::new(salt, ikm)
        .expand(info, out)
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "hkdf-sha-384 output length"))
}

/// An unambiguous HKDF `info` (or MAC input): `"ucslabs-asr/v1"`, then the purpose and each part,
/// each prefixed with its length as a big-endian `u16`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if a part is longer than 65 535 bytes.
pub fn label(purpose: &'static str, parts: &[&[u8]]) -> Result<Vec<u8>> {
    const DOMAIN: &[u8] = b"ucslabs-asr/v1";
    let mut out = Vec::with_capacity(
        DOMAIN.len() + purpose.len() + parts.iter().map(|p| p.len() + 2).sum::<usize>() + 4,
    );
    for part in core::iter::once(DOMAIN)
        .chain(core::iter::once(purpose.as_bytes()))
        .chain(parts.iter().copied())
    {
        let len = u16::try_from(part.len())
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "label part too long"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over memory.
    pub iterations: u32,
    /// Lanes.
    pub parallelism: u32,
}

impl Argon2idParams {
    /// The floor: RFC 9106's second recommended option (64 MiB, three passes), with one lane
    /// allowed for single-core devices. Nothing weaker is accepted, in any build.
    pub const FLOOR: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 1,
    };
    /// The ceiling on memory, so that parameters read from a stored header cannot make an unlock
    /// allocate without bound (4 GiB). It only bounds what a policy can ask for. It does not
    /// stop the operating system killing the process: under memory overcommit an allocation of
    /// this size can succeed and the process be killed later, when the pages are touched. The
    /// vault checks what the host has free before deriving (`asr-secrets`).
    pub const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
    /// The ceiling on passes.
    pub const MAX_ITERATIONS: u32 = 64;
    /// The ceiling on lanes.
    pub const MAX_PARALLELISM: u32 = 16;

    /// Check the parameters against the floor and the ceilings.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] below the floor; [`ErrorKind::ResourceLimit`] above a
    /// ceiling.
    pub const fn validate(&self) -> Result<()> {
        if self.memory_kib < Self::FLOOR.memory_kib
            || self.iterations < Self::FLOOR.iterations
            || self.parallelism < Self::FLOOR.parallelism
        {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "argon2id parameters below the floor",
            ));
        }
        if self.memory_kib > Self::MAX_MEMORY_KIB
            || self.iterations > Self::MAX_ITERATIONS
            || self.parallelism > Self::MAX_PARALLELISM
        {
            return Err(Error::new(
                ErrorKind::ResourceLimit,
                "argon2id parameters above the ceiling",
            ));
        }
        Ok(())
    }

    /// Refuse a cost whose working memory the host does not have free, before deriving. Under memory overcommit the allocation would succeed and the process be
    /// killed while Argon2id fills it; this turns that into an error.
    ///
    /// `free` is the host's free memory in bytes, `asr_memory::host::free_memory`'s answer. Where
    /// it is not known (`None`: outside Linux, or the kernel's files unreadable) the cost passes,
    /// as nothing was found against it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] if the working memory is more than `free`.
    pub fn check_free_memory(&self, free: Option<u64>) -> Result<()> {
        let need = u64::from(self.memory_kib) * 1024;
        match free {
            Some(free) if need > free => Err(Error::new(
                ErrorKind::ResourceLimit,
                "argon2id memory above what the host has free",
            )),
            _ => Ok(()),
        }
    }
}

/// Argon2id as OPAQUE's key-stretching function (RFC 9807 section 7: a salt of 16 zero bytes, and
/// an output of the length asked for), as a value a product's OPAQUE library can hold.
///
/// It is [`argon2id`], with ASR's floor and ceilings and its wiped working memory, behind a check
/// that the host has that memory free. ASR has no OPAQUE and does not depend on `opaque-ke`, so
/// the product writes the few lines that give this value that library's trait:
///
/// ```text
/// #[derive(Clone, Copy)]
/// struct Stretch(KeyStretch);
///
/// impl Default for Stretch {
///     fn default() -> Self {
///         Self(KeyStretch::new(COST, asr_memory::host::free_memory))
///     }
/// }
///
/// impl opaque_ke::ksf::Ksf for Stretch {
///     fn hash<L: ArraySize>(&self, input: Array<u8, L>) -> Result<Array<u8, L>, InternalError> {
///         let mut out = Array::default();
///         self.0.stretch(&input, &mut out).map_err(|_| InternalError::KsfError)?;
///         Ok(out)
///     }
/// }
/// ```
///
/// **The cost is part of every OPAQUE record**: a record made at one cost never opens at another.
/// So there is no default here: the product writes its numbers in its own code, and a change to
/// them needs every Member's record made again. RFC 9807's own Argon2id suggestion (2 GiB, one
/// pass) is below ASR's floor of three passes and is refused.
///
/// **The zero salt is right only for this use.** The input is the output of OPAQUE's OPRF, already
/// different for every credential. Never give this a password: use [`argon2id`] with a random salt.
#[derive(Clone, Copy, Debug)]
pub struct KeyStretch {
    params: Argon2idParams,
    free_memory: fn() -> Option<u64>,
}

impl KeyStretch {
    /// A key-stretching function of this cost. `free_memory` answers how many bytes the host has
    /// free: pass `asr_memory::host::free_memory`. This crate cannot name it, since it does not
    /// reach `asr-memory` (`crate-boundaries.toml`).
    ///
    /// The cost is checked at each [`KeyStretch::stretch`], not here, so this can be a constant.
    #[must_use]
    pub const fn new(params: Argon2idParams, free_memory: fn() -> Option<u64>) -> Self {
        Self {
            params,
            free_memory,
        }
    }

    /// Stretch `input`, the OPRF's output, into `out`. On an error `out` is not a key: stop, and
    /// never go on with the input as it was or at a lower cost.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] if the host does not have the working memory free; otherwise
    /// as [`argon2id`].
    pub fn stretch(&self, input: &[u8], out: &mut [u8]) -> Result<()> {
        self.params.validate()?;
        self.params.check_free_memory((self.free_memory)())?;
        argon2id(input, &[0; ARGON2_SALT_LEN], &self.params, out)
    }
}

/// The salt length ASR uses for Argon2id (RFC 9106 recommends 16 bytes).
pub const ARGON2_SALT_LEN: usize = 16;

/// Argon2id of `password` with `salt` into `out` (normally 32 bytes, a wrapping key).
///
/// ASR allocates the `memory_kib` of working memory itself (the primitive's own allocating path
/// frees it without wiping it) and zeroises it after hashing, on success and on failure. That
/// memory is not locked, so it can be swapped or dumped while the hash runs.
///
/// # Errors
///
/// [`ErrorKind::PolicyViolation`] or [`ErrorKind::ResourceLimit`] for parameters outside the
/// bounds; [`ErrorKind::InvalidArgument`] for a salt shorter than 16 bytes or an output shorter
/// than 16 bytes; [`ErrorKind::CryptoFailure`] if the primitive fails (including allocation).
pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    params: &Argon2idParams,
    out: &mut [u8],
) -> Result<()> {
    params.validate()?;
    if salt.len() < ARGON2_SALT_LEN {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "argon2id salt too short",
        ));
    }
    if out.len() < 16 {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "argon2id output too short",
        ));
    }
    let argon_params = argon2::Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(out.len()),
    )
    .map_err(|_| Error::new(ErrorKind::InvalidArgument, "argon2id parameters"))?;
    // The working memory holds password-derived state. `argon2`'s own allocation path
    // (`hash_password_into`) frees it without wiping it, so ASR allocates it here and zeroises
    // it after hashing (below), whether the hash succeeded or not.
    let blocks_len = argon_params.block_count();
    let mut blocks: Vec<argon2::Block> = Vec::new();
    blocks
        .try_reserve_exact(blocks_len)
        .map_err(|_| Error::new(ErrorKind::ResourceLimit, "argon2id memory"))?;
    blocks.resize(blocks_len, argon2::Block::new());
    let result = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon_params,
    )
    .hash_password_into_with_memory(password, salt, out, blocks.as_mut_slice());
    blocks.zeroize();
    result.map_err(|_| Error::new(ErrorKind::CryptoFailure, "argon2id"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hkdf_sha384_matches_an_independent_implementation() {
        // Computed with pyca/cryptography 47.0.0 (OpenSSL): HKDF(SHA384, L, salt, info).derive(ikm).
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..13).collect();
        let info: Vec<u8> = (0xf0..0xfa).collect();
        let mut okm = [0u8; 42];
        hkdf_sha384(&ikm, &salt, &info, &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex(
                "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5"
            )
        );
        let mut okm = [0u8; 96];
        hkdf_sha384(&ikm, b"", b"", &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex(concat!(
                "c8c96e710f89b0d7990bca68bcdec8cf854062e54c73a7abc743fade9b242daacc1cea5670415b52849c97c4e787c1f2",
                "130fdaaed2efee2fd43ab373b705464ffbc36e70ca2a61a5ebf44d1bf8217df59cbe9dcf94a5a4546503e7f9c02e97b0"
            ))
        );
    }

    #[test]
    fn hkdf_sha384_wycheproof_case_12() {
        // C2SP/wycheproof commit e0df04e0c033f2d25c5051dd06230336c7822358,
        // testvectors_v1/hkdf_sha384_test.json, tcId 12 (result "valid").
        let mut okm = [0u8; 64];
        hkdf_sha384(
            &hex("7a00817689a3d79001825a864c69c120"),
            &hex("08bc01c053a6406c7c4a667c9b9b3894"),
            &hex("967ccd75395be6e96a67759f070487c9e2107791"),
            &mut okm,
        )
        .unwrap();
        assert_eq!(
            okm.to_vec(),
            hex(
                "bd02e16b6024f2c3b752d1c1d3047583697731915fbbb34418f479b0c9bf84a86bd8e715eca198da8f9b39b25a1229c311853f862340cdefe46ddf41dcf256d9"
            )
        );
    }

    #[test]
    fn hkdf_output_bounds() {
        assert!(hkdf_sha384(b"k", b"", b"", &mut []).is_err());
        let mut big = vec![0u8; HKDF_SHA384_MAX_OUTPUT + 1];
        assert!(hkdf_sha384(b"k", b"", b"", &mut big).is_err());
        let mut max = vec![0u8; HKDF_SHA384_MAX_OUTPUT];
        assert!(hkdf_sha384(b"k", b"", b"", &mut max).is_ok());
    }

    #[test]
    fn labels_are_unambiguous() {
        let a = label("p", &[b"ab", b"c"]).unwrap();
        let b = label("p", &[b"a", b"bc"]).unwrap();
        let c = label("pa", &[b"b", b"c"]).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(label("p", &[&vec![0u8; 70_000]]).is_err());
    }

    #[test]
    fn argon2id_with_our_own_working_memory_matches_the_crate() {
        let params = Argon2idParams::FLOOR;
        let mut ours = [0u8; 32];
        argon2id(b"password", &[7u8; 16], &params, &mut ours).unwrap();
        let mut theirs = [0u8; 32];
        argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(
                params.memory_kib,
                params.iterations,
                params.parallelism,
                Some(32),
            )
            .unwrap(),
        )
        .hash_password_into(b"password", &[7u8; 16], &mut theirs)
        .unwrap();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn argon2id_rfc9106_vector_through_the_primitive() {
        // RFC 9106 section 5.3 (Argon2id, with secret and associated data). ASR's wrapper never
        // takes those, and its floor refuses 32 KiB, so this checks the dependency directly.
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
            .output_len(32)
            .build()
            .unwrap();
        let ctx = argon2::Argon2::new_with_secret(
            &[0x03; 8],
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params,
        )
        .unwrap();
        let mut out = [0u8; 32];
        ctx.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
            .unwrap();
        assert_eq!(
            out.to_vec(),
            hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    /// RFC 9106's second recommended option, with its four lanes.
    const STRETCH: Argon2idParams = Argon2idParams {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 4,
    };

    #[test]
    fn key_stretch_matches_an_independent_implementation() {
        // Computed with OpenSSL 4.0.4, `openssl kdf ... ARGON2ID`: memcost 65536, iter 3, lanes 4,
        // a salt of 16 zero bytes, the input all 0x2a. The same command at `opaque-ke`'s default
        // cost gives the output `opaque-ke` 5.0.0-pre.0 publishes for its own Argon2id, which is
        // below ASR's floor and so cannot be run here.
        let stretch = KeyStretch::new(STRETCH, || None);
        let mut short = [0u8; 32];
        stretch.stretch(&[0x2a; 32], &mut short).unwrap();
        assert_eq!(
            short.to_vec(),
            hex("6a5aac7cddf21f2ab712bc58f48edc7f0678865062e776eab87bab26ec9ff8bf")
        );
        let mut long = [0u8; 64];
        stretch.stretch(&[0x2a; 64], &mut long).unwrap();
        assert_eq!(
            long.to_vec(),
            hex(concat!(
                "8d17b9351bd1e5f47e65bd9a6b81965a9364c4802c074e2c525330f1d17c29dd",
                "f680840adea50c8efa110a16ec7e10646df3bb88dd4c4d5a6e0e12ebab51273f"
            ))
        );
    }

    #[test]
    fn key_stretch_refuses_a_host_short_of_memory() {
        let mut out = [0u8; 64];
        // One byte short of the 64 MiB the cost needs, and then just enough.
        let short = KeyStretch::new(STRETCH, || Some(64 * 1024 * 1024 - 1));
        let err = short.stretch(&[0x2a; 64], &mut out).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceLimit);
        assert_eq!(out, [0u8; 64], "nothing was derived");
        KeyStretch::new(STRETCH, || Some(64 * 1024 * 1024))
            .stretch(&[0x2a; 64], &mut out)
            .unwrap();
        assert_ne!(out, [0u8; 64]);
    }

    #[test]
    fn key_stretch_keeps_the_floor() {
        // RFC 9807's suggestion: 2 GiB and one pass. Refused for its cost, before the memory.
        let rfc = Argon2idParams {
            memory_kib: 2 * 1024 * 1024,
            iterations: 1,
            parallelism: 4,
        };
        let mut out = [0u8; 64];
        let err = KeyStretch::new(rfc, || Some(0))
            .stretch(&[0x2a; 64], &mut out)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PolicyViolation);
    }

    #[test]
    fn argon2id_refuses_parameters_below_the_floor() {
        let mut out = [0u8; 32];
        for weak in [
            Argon2idParams {
                memory_kib: 32,
                iterations: 3,
                parallelism: 4,
            },
            Argon2idParams {
                memory_kib: 64 * 1024,
                iterations: 2,
                parallelism: 1,
            },
            Argon2idParams {
                memory_kib: 64 * 1024 - 1,
                iterations: 3,
                parallelism: 1,
            },
        ] {
            let err = argon2id(b"pw", &[0u8; 16], &weak, &mut out).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PolicyViolation);
        }
        let huge = Argon2idParams {
            memory_kib: u32::MAX,
            iterations: 3,
            parallelism: 1,
        };
        assert_eq!(
            argon2id(b"pw", &[0u8; 16], &huge, &mut out)
                .unwrap_err()
                .kind(),
            ErrorKind::ResourceLimit
        );
        assert_eq!(
            argon2id(b"pw", &[0u8; 8], &Argon2idParams::FLOOR, &mut out)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn argon2id_at_the_floor_is_deterministic_and_salt_dependent() {
        let (mut a, mut b, mut c) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        argon2id(b"correct horse", &[1u8; 16], &Argon2idParams::FLOOR, &mut a).unwrap();
        argon2id(b"correct horse", &[1u8; 16], &Argon2idParams::FLOOR, &mut b).unwrap();
        argon2id(b"correct horse", &[2u8; 16], &Argon2idParams::FLOOR, &mut c).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
