// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Values of a TPM's PCRs that are the same on every host, so that they say nothing about one.
//!
//! A PCR of SHA-384 starts at a fixed value and only ever becomes the hash of what it was and of what is
//! measured. Firmware and systemd also measure fixed public words into it, to mark a place. A PCR that
//! holds nothing else is not empty, and is what it would be after any other start.
//!
//! It is here because the TPM's side of ASR and a verifier, which links no TPM code, must refuse the same
//! values.

use crate::hash::sha384;

/// How a PCR starts: all zeros, or all ones for those that only a measured launch sets. PCR 0 starts with
/// the locality of the firmware's start in the last byte: 3, or 4 where the processor measured first.
const STARTS: [[u8; 48]; 4] = [[0; 48], [0xff; 48], ends_with(3), ends_with(4)];

/// What firmware measures into PCR 4 before it starts anything.
const ACTIONS: &[&[u8]] = &[
    b"Calling EFI Application from Boot Option",
    b"Calling INT 19h",
];

/// The firmware's mark between its own measurements and the system's. The last two are the number 1, which
/// stands for an error: in the order of bytes that PCs use, and in the other, as not every firmware may
/// agree.
const SEPARATORS: &[&[u8]] = &[
    &[0; 4],
    &[0xff; 4],
    &1u32.to_le_bytes(),
    &1u32.to_be_bytes(),
];

/// systemd's own mark after the firmware's, on a host started with `systemd.tpm2_measured_os=1`.
const SYSTEM: &[&[u8]] = &[b"os-separator"];

/// What systemd measures into PCR 11 as the start goes on, in this order. The first two come from the
/// initrd, so a host whose initrd is not systemd's, or that has none, begins with the third.
const PHASES: [&[u8]; 4] = [b"enter-initrd", b"leave-initrd", b"sysinit", b"ready"];
const PHASES_WITHOUT_INITRD: &[&[u8]] = PHASES.split_at(2).1;

const fn ends_with(last: u8) -> [u8; 48] {
    let mut value = [0; 48];
    value[47] = last;
    value
}

fn extend(value: &[u8; 48], event: &[u8]) -> [u8; 48] {
    let mut both = [0; 96];
    let (was, new) = both.split_at_mut(48);
    was.copy_from_slice(value);
    new.copy_from_slice(&sha384(event));
    sha384(&both)
}

/// Whether a PCR of SHA-384 holds only what is the same on every host: how it starts, with or without the
/// fixed words of firmware and systemd after it, in the order in which they are measured.
///
/// **`false` does not mean that the host was measured.** This knows the words above and no others: a
/// person must still see, once for each host, that another start gives another value.
#[must_use]
pub fn says_nothing(pcr: &[u8; 48]) -> bool {
    let mut known = STARTS.to_vec();
    for words in [ACTIONS, SEPARATORS, SYSTEM] {
        let marked: Vec<_> = known
            .iter()
            .flat_map(|value| words.iter().map(move |word| extend(value, word)))
            .collect();
        known.extend(marked);
    }
    known.into_iter().any(|start| {
        start == *pcr
            || [&PHASES[..], PHASES_WITHOUT_INITRD].iter().any(|phases| {
                let mut value = start;
                phases.iter().any(|word| {
                    value = extend(&value, word);
                    value == *pcr
                })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(words: &[&[u8]]) -> [u8; 48] {
        words.iter().fold([0; 48], |pcr, word| extend(&pcr, word))
    }

    fn hex(value: &[u8; 48]) -> String {
        value.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Every value was computed with Python's `hashlib`. The first 16 bytes of all but the third and the last
    /// two were also read from a TPM: after OVMF, after SeaBIOS, and after systemd on firmware that measures
    /// nothing.
    #[test]
    fn a_pcr_is_extended_as_a_tpm_does_it() {
        for (words, expected) in [
            (
                &[&[0; 4][..]][..],
                "518923b0f955d08da077c96aaba522b9decede61c599cea6c41889cfbea4ae4d50529d96fe4d1afdafb65e7f95bf23c4",
            ),
            (
                &[&[0xff; 4]],
                "b7d78582456c903a9f4d7b0ac602d0b96db99a2e50e92e9afdf9347f990b204e85cffc2eb064dceefeb1cec47bf2bbf4",
            ),
            (
                &[&[1, 0, 0, 0]],
                "8b5e1be0ccf4329409b67f029b457407f3b96454b9ff7eba691d2eadf15e7cea1e45cfe0007dc6bdee987e7b964ff64f",
            ),
            (
                &[b"os-separator"],
                "e3c46883c278dc51c82b9c643f033a641d85b0deca51d9071d0cc90ba2ed8141c69caa3adf87852076ef61835ade1a00",
            ),
            (
                &[&[0xff; 4], b"os-separator"],
                "da76b3ff5aa6db5e4ca5bd641809083712b3c62f96933a6199d3207716c6d554759e1cf432db4709750c0e10b569e393",
            ),
            (
                &[b"enter-initrd"],
                "3e72b3242327ec625b5c3fec3ae2c26a85cb400f62145a2751f40dbb740929d14104d3a87c0ec59deac6f732b7933b3d",
            ),
            (
                &[b"Calling EFI Application from Boot Option", &[0; 4]],
                "70bc457e087464760a8927d6312248dc117663410914ff8b1e42fd5dc91e16f5fe3f15ca64372d3e47af8b4c53b01df9",
            ),
            (
                &[b"Calling INT 19h", &[0xff; 4]],
                "ca46430982425114bdd4bd6ce30ea5730fd3b9218b6de134469cd41de85f5e16cdc81663df63e44dcdffd0c1be43bb4c",
            ),
            (
                &[b"sysinit"],
                "6be6478d0f87b94d057b815c905b3b574fc631b44ac7772618c8b8167e09ba8d943da334a55b341bc017bb84e795976e",
            ),
            (
                &[b"sysinit", b"ready"],
                "56fcdce68eb732f04555e1f7414e20fb022b2cf9f83a6358aef03b2391efadffa4b108f2a644038839feefe4f0e69779",
            ),
        ] {
            let value = value(words);
            assert_eq!(hex(&value), expected);
            assert!(says_nothing(&value), "{expected}");
        }
    }

    #[test]
    fn fixed_words_say_nothing_and_anything_else_does() {
        for start in STARTS {
            assert!(says_nothing(&start));
            for separator in SEPARATORS {
                let marked = extend(&start, separator);
                assert!(says_nothing(&marked));
                let mut system = extend(&marked, b"os-separator");
                assert!(says_nothing(&system));
                for phase in PHASES {
                    system = extend(&system, phase);
                    assert!(says_nothing(&system));
                }
                // One measurement of the host's own, at any place, and the value is this host's.
                let own = extend(&start, b"this host");
                assert!(!says_nothing(&own));
                assert!(!says_nothing(&extend(&own, separator)));
                assert!(!says_nothing(&extend(&marked, b"this host")));
            }
        }
        // Another order is not how a host starts.
        assert!(!says_nothing(&value(&[b"os-separator", &[0; 4]])));
        assert!(!says_nothing(&value(&[b"leave-initrd"])));
        assert!(!says_nothing(&value(&[b"enter-initrd", b"sysinit"])));
        assert!(!says_nothing(&value(&[b"ready"])));
        assert!(!says_nothing(&[1; 48]));
    }
}
