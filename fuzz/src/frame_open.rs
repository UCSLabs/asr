// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What one end of a sealed channel does with whatever arrives (`asr_seal`).

use asr_core::ErrorKind;
use asr_seal::{ChannelKey, End, KEY_LEN, Opener, Sealer, TAG_LEN, channel};

/// The two keys of the channel. Test values: nothing else uses them.
const FIRST: [u8; KEY_LEN] = [0x4e; KEY_LEN];
const SECOND: [u8; KEY_LEN] = [0x4f; KEY_LEN];
/// How many good frames there are to send, repeat and change.
const FRAMES: u8 = 4;

fn end(end: End) -> Option<(Sealer, Opener)> {
    // No locked memory is the machine's trouble, not a finding
    let first = ChannelKey::take(&mut { FIRST }).ok()?;
    let second = ChannelKey::take(&mut { SECOND }).ok()?;
    channel(end, first, second).ok()
}

/// Steps of three bytes: which of the good frames arrives, which byte of it is changed (over its
/// header, body and tag), and with what. The first step of `0xff` sends what follows as one frame:
/// a tag, then a body.
///
/// - A frame opens exactly if it is the next one, unchanged, and gives the body that was sealed.
/// - The first that does not open leaves a body of zeros, and nothing opens or is sealed after it.
pub fn check(data: &[u8]) {
    let (Some((mut out, _)), Some((mut back, mut into))) = (end(End::First), end(End::Second))
    else {
        return;
    };
    let mut good = Vec::new();
    for number in 0..FRAMES {
        let (header, plain) = ([number; 5], vec![0xa0 | number; usize::from(number) * 9]);
        let mut body = plain.clone();
        let Ok(tag) = out.seal(&header, &mut body) else {
            return;
        };
        good.push((header, plain, body, tag));
    }

    let (mut next, mut ended) = (0, false);
    let mut rest = data;
    while let Some((&[which, place, change], after)) = rest.split_first_chunk::<3>() {
        let (header, mut body, tag, plain) = if which == 0xff {
            let Some((tag, body)) = after.split_first_chunk::<TAG_LEN>() else {
                return;
            };
            rest = &[];
            (vec![place], body.to_vec(), *tag, None)
        } else {
            rest = after;
            let which = usize::from(which % FRAMES);
            let Some((header, plain, sealed, tag)) = good.get(which) else {
                return;
            };
            let (mut header, mut body, mut tag) = (header.to_vec(), sealed.clone(), *tag);
            let all = header.len() + body.len() + tag.len();
            if let Some(byte) = header
                .iter_mut()
                .chain(&mut body)
                .chain(&mut tag)
                .nth(usize::from(place) % all)
            {
                *byte ^= change;
            }
            let right = which == next && change == 0;
            (header, body, tag, right.then_some(plain))
        };
        match into.open(&header, &mut body, &tag) {
            Ok(()) => {
                assert!(!ended, "opened after the end");
                assert_eq!(Some(&body), plain, "opened what was not the next frame");
                next += 1;
            }
            Err(e) => {
                assert!(body.iter().all(|b| *b == 0), "the body was not wiped");
                let kind = if ended {
                    ErrorKind::InvalidState
                } else {
                    assert!(plain.is_none(), "refused the next frame");
                    ErrorKind::IntegrityFailure
                };
                assert_eq!(e.kind(), kind);
                ended = true;
            }
        }
        assert_eq!(back.seal(b"", &mut []).is_err(), ended);
    }
}
