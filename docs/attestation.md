# A host proves how it started (`asr-attest`)

**A library and its tests. Nothing is deployed:** there is no verifier machine, no program for one, and no product takes it.

**Tested on a software TPM only,** with start-up values and a list of programs that the tests made up. No real firmware, boot loader or kernel was looked at.
One real TPM took a key for quotes and made a quote, on 2026-12-30 ([tpm.md](tpm.md), "The TPMs that were tried"). No verifier took part, so the exchange below was not tried on a real host.

**It proves something to our own verifier only.** The verifier has the same key and could make such a quote itself. So it is no proof to anyone else, such as a customer.

## How a start goes

| | Host (feature `host`) | Verifier (feature `verifier`) |
|---|---|---|
| 1 | Says that it starts | `Verifier::ask`: a question with a fresh nonce |
| 2 | `Enrolment::answer`: a new ML-KEM-1024 key, and a quote of the TPM over both names, the question and that key | |
| 3 | | `Verifier::check`: compares with its own list, exactly. Good: the host's part, wrapped to that key. Else nothing |
| 4 | `Waiting::open`, then `HostSeal::unwrap` with the part. The part is wiped | |

`host::open_with_a_verifier` does the host's side for a whole start: it asks each verifier in turn, and again after 1, 2, 4 seconds and so on up to a minute. **There is no other way in and no setting that skips it.** The product brings the
connection (`Connection`) and what surrounds it (`Surroundings`): how the root key is opened, how a person is told, how to wait, and the kernel's list of programs if a verifier asks for it.

`Surroundings::programs` reads that list from the kernel's file by default, which root may do. A product with a user of its own gives it another way, from what its service manager passed on for example.
It reads the list each time it is asked, from the beginning: one from before the quote may lack a line that the quote has, and is refused then.

The connection needs no secrecy or authentication of its own for this. Limit how often one address may ask, as with any server.

## Setting a host up, once, by a person

1. Start the host as it will run. Do [tpm.md](tpm.md)'s steps 1, 2 and 5.
2. On **each of the two** verifiers: `fresh(memory, KEY_LEN)`, a key for this host and this verifier alone. One of them makes the part, `fresh(memory, PART_LEN)`. **Both get the same part.**
3. On the host: `HostSeal::enrol` with each key. Keep what it gives in an `Enrolment`. Wipe the keys.
4. On the host: `HostSeal::wrap(Export::Checked, Some(part), …)` for the root key. Wipe the part.
5. On each verifier: `Verifier::enrol`, then `allow_start_up` with the values of `HostSeal::quote`. **On a host with a unified kernel image, read them as late as the product asks:** see "PCR 11" below.
   If the host's programs are to be checked (part 2), **`check_programs` on each verifier too, and again after every `enrol`:** a host is enrolled without that check, and nothing says that it is missing.
6. **Change the kernel's command line once,** restart, and see that both verifiers refuse the host (`Refusal::StartUp`). Then put it back and see that it starts. If the changed one passes, nothing measures the command line on this host, and part 1 does
   not hold there: do not use it. Do the same with Secure Boot turned off ([tpm.md](tpm.md), step 5).

**If the host was bad on that day, every later check is worth nothing.** A host that was running already is set up again, not enrolled.

The verifier's program has to keep the keys and parts between its own starts: under a root key that its own TPM sealed. This crate does not store them.

## What is compared

**Part 1, the start-up:** the SHA-384 PCRs 0, 2, 4, 7, 8, 9, 11, 12 and 14. The list is fixed in the code. PCRs 1, 3, 5 and 6 are left out: they change with a firmware setting
or a disk, not with what runs. **PCR 13 is not in the list either:** `systemd-stub` measures system extensions there, so on a host that takes such extensions from its boot partition, part 1 does not see a change of them. A host whose PCR 0, 4 or 7 holds a value that is known to be the same on every host cannot be allowed: nothing at all, or only the fixed words
that firmware and systemd measure to mark a place (`asr_crypto::pcr::says_nothing`). Nor can one whose PCRs 8, 9, 11 and 12 all hold such values: nothing measured its command line. **The list of those words is not complete,** and a boot loader that measures the initrd alone passes the
check, which is why step 6 above is there.

**PCR 11 on a host with a unified kernel image** changes while the system starts. systemd adds a word to it at each step (`systemd-pcrphase.service(8)`): "sysinit", then "ready" once remote file systems are there, and "shutdown" at the end.
So one good start has several good values, and `Refusal::is_about_the_host` says `true` for a host that did nothing wrong.
- **Start the product after `systemd-pcrphase.service`** (`After=` in its unit), and read the values that you allow after it too. Every check then sees the same value, the regular ones included.
- systemd also measures into PCRs 0 to 7, 9 and 12 to 14 there, from the initrd, so before any product. **An update of systemd can change what it measures, PCR 7 included:** treat it as an update that changes PCR 7 (below).

This is from systemd's manual and units, version 262. No such host was tried. A host that starts with GRUB and no such image has none of it, unless `systemd.tpm2_measured_os=1` is on its command line (systemd 261 and later).

**Part 2, the programs that ran,** once `Verifier::check_programs` was called for a host: the kernel's own list (IMA), which has to come to PCR 10. Each program must be on the list with its SHA-384, and the one that asks for the part must have run.

- The kernel must hash with SHA-384 and write `ima-ng` or `ima-sig` lines.
- The list is `Programs::allow(path, digest)`: our programs from a checked `BINARIES-<project>`, **and every program of the operating system that the kernel's policy measures.** Where that second list comes from is open.
- **The kernel's policy has to be checked too.** It is usually `/etc/ima/ima-policy`, a file on the disk that part 1 does not see. Whoever can write to the disk could have it leave out one program, and change that program. So part 2 needs one of these:
  - **`ima_policy=tcb` on the kernel's command line,** which part 1 checks. The kernel then puts the policy file on its own list. Give the file's digest to `Programs::allow` and its path to `Programs::require`, so that a host which no longer measures it is refused.
    `tcb` also measures every file that root reads, so the list needs those too.
  - **A kernel that takes only a signed policy.**

  This comes from the kernel's documentation and source. **Neither was tried on a kernel,** and nothing here can tell whether a host has one of them.

## An update

A new kernel, boot loader, firmware or program **changes what is good. Renew the list first, or the server does not start after it.**

1. Work out, or read from a host that was updated the same way, what the start-up will be. `allow_start_up` on both verifiers.
2. Update and restart.
3. `refuse_start_up` for what it was before.

**If PCR 7 changes too, these three are not enough.** Firmware, `dbx`, Secure Boot's keys, the boot loader shim and, with a unified kernel image, systemd change it, and then the host's own TPM does not open its half, whatever the verifiers allow. [tpm.md](tpm.md) has the steps for that:
- **Planned:** its `prepare_update` before step 2 here, and `finish_update` after it. The host's quote keys and the verifier's part stay good.
- **Not planned: first find out what changed it.** Compare the values that were refused with those of another host that had the same update. **If nobody can explain them, install the host from scratch, and do not enrol it as it is:** the steps allow whatever the host quotes, so they would take a changed host for a good one.
  Then its `retire` and `create`. **That ends every enrolment,** as the host has a new secret. The row "The host was made anew" below has the rest.

A refusal has the values that were found (`Refusal::StartUp`), and which PCRs differ. Adding them is a person's decision, never a program's.

## When it goes wrong

| | |
|---|---|
| One verifier is down | The other answers. A person is told |
| Both are down | **No server starts.** Those that run go on |
| Both are lost for good | The checked export of the root key, by a person, with two new verifiers. A restore: write it in the log |
| The host was made anew (`create`, after `retire`, a new main board or a cleared TPM) | Its stored quote keys are dead: `quote` says "the TPM refused the host's secret, or its owner has a password", or with another or a cleared TPM "the sealed key is not from this TPM, or was changed". On **each** verifier `Verifier::forget` the host. Then do steps 2 to 5 of "Setting a host up" again, with new keys and a new part, and wrap the root key from the export with that part. **`forget` also drops the list of programs:** if they are checked, call `check_programs` again, or a changed program passes |
| A check fails | The host gets nothing, and learns only that it was refused. **Tell a person of every refusal** |
| `Refusal::is_about_the_host` is `true` | **Proof:** the host's own TPM says that it is not as the lists have it |
| It is `false` | **It proves nothing, and is no all-clear.** Anyone on the network can cause it, and so can a changed host that hides something: it leaves a program out of the list, or spoils its answer. A refusal that comes again, or a host that does not answer, is an alarm too |
| A program ran that is not on the list | **No start until the host is rebooted, or a person allows that digest on both verifiers.** The kernel's list only grows until then, so restarting the product does not help. The refusal names every such program, up to 32, and says how many more there are. Take the digest from where the program came from, never from this host |
| A program was written to while the kernel read it | The same, but only a reboot helps |

While a server runs, ask with `Purpose::Regular` at regular times. It gives nothing out and stops nothing: a failure tells a person.

## What it does not do

- Stop a host that is changed while it runs. It has its key already.
- Show a change that is in memory only, a flaw in a good program, or a program that the kernel's policy does not measure.
- **See a restart that does not go through the firmware.** `kexec` starts another kernel with another command line, and `systemctl soft-reboot` starts the system's programs anew. Neither resets the TPM, so part 1 still sees the last full start, and gives the part.
  With a unified kernel image a soft reboot does show: systemd adds its words to PCR 11 once more, so both verifiers refuse the host until it is restarted in full.
  It takes root on the running host, who has the key already. Turn `kexec` off on such hosts (`kernel.kexec_load_disabled=1`, which stays until the next boot), and restart them in full. This follows from the TPM's rules and systemd's units, and was not tried.
- Stop whoever has a verifier from passing a bad host, or from keeping every server down. A verifier cannot open a root key.
- Make the capability `attestation` `Available`. `asr_runtime::start` runs before the check, so it still reports `NotImplemented`, and P3 and P4 stay closed.

## The key in the TPM

It is a restricted HMAC-SHA-384 key: the TPM uses it on its own statements only. A TPM takes such a key from outside only without the marks `fixedTPM` and `fixedParent`. It still cannot be copied: that needs a policy, and the key has none. A test tries it both ways, tries to
read the key, and tries to have a made-up statement signed.
