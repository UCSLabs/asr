# A root key in the host's TPM (`asr-tpm`)

Linux only.

**Tested on a software TPM** (`swtpm`), **and by hand on one real TPM,** on 2026-12-30: ["Trying it on a real TPM"](#trying-it-on-a-real-tpm) says which, and what that does not show. **Those runs were of the code from before the change of 2026-12-31:** a seal with two counters and a file of version 4 have run on `swtpm` only. Nothing here is claimed for any other TPM.

## What it gives

| | |
|---|---|
| **A root key that opens on one host only** | `HostSeal::wrap` and `unwrap`. The key that wraps it is made from two random halves: one sealed in the TPM, one in a file on the host. A stolen disk or a copied backup has one of the two |
| **Only as the host was started** | The TPM gives its half only while PCR 7 is what it was: Secure Boot on, with the same keys. **It does not say which system started** |
| **An old store is refused** | A `StoredVault` with the host as its `StoreAnchor`: its record is authenticated with HMAC-SHA-384 and has a number that the TPM counts up |
| **Planned firmware updates** | `prepare_update` before, `finish_update` after |
| **An old seal is refused** | The TPM also wants the numbers of two counters: the seal's, which `finish_update` and `retire` raise, and the attempts counter, which goes up before each new seal is made. So a copy of the host's file from before an update does not open, nor what a stopped update left, even if the firmware's old keys are put back |

Everything is AES-256, SHA-384 and HMAC-SHA-384. A TPM without an AES-256 storage key or SHA-384 PCRs **does not qualify**, and there is no fallback.

## Setting a host up, once, by a person

1. Make the root key and an export of it. Keep the export off the host. **Open the export again to see that it works.** A dead main board takes the TPM's half with it.
2. `HostSeal::create(folder, Tpm::open()?, &memory)`. It refuses if Secure Boot is off, and if PCR 7 holds a value that is known to be the same on every host. After an error or a stop, run it again.
   **Write down `host.seal_index()`, away from this host.** It is the name of this seal, and no secret. **A note that the product's user can change is not enough.** The calls that change a seal ask for it: `open` before an update, `finish_update` and `retire`. So does `open` before a restore. **Never read it from the folder:** more than one seal can be good in one TPM, and a folder says only which one it has now.
   **If this host had a seal before, `retire` that one first.** `create` does not look for it in the TPM and gives no warning. An earlier seal that was never ended still opens with a copy of its file.
3. `host.wrap(Export::Checked, part, context, aad, &root)`, and store the result. `Export::NotChecked` is refused.
   `part` is `None`, or the verifier's 32 bytes on a host that a verifier checks at every start.
4. For a store: `host.make_counter()`. A server whose keys are in a database needs none.
   If the file is an earlier copy, the counter that the TPM has is taken up again, and the store goes on. It is not new then, so no other store is made on it.
5. **Turn Secure Boot off once, restart, and see that `HostSeal::open` refuses** (`PolicyViolation`). Then turn it on again and see that it opens. ASR knows some of the values that firmware leaves when it measures nothing, not all.
   If it opens with Secure Boot off, PCR 7 says nothing on this host: do not use it.
6. `StoredVault::create_anchored`, or `StoredVault::anchor_existing` once for a store that is there already. **That second one believes what is in the folder.**
   After `anchor_existing` stopped or failed, open the store with `open_anchored`, which completes it. Only if that says that the record is of a store with no anchor, run `anchor_existing` again.
   **Do not put the files from before that call back:** a copy of what it wrote could then open beside the store that a second call makes, until that store's next commit.
   **One host's counter is for one store.** A second store with it is refused, as it would lock out the first. To replace a store, `retire` the host's halves and set the host up again.
   **ASR does not see it in two cases.** After the event "the anchor was not raised" the counter still looks new: open that store with `open_anchored`, which raises it, before you make another. And two stores that are made at the same time both see a new counter:
   make one at a time. Otherwise both are accepted, and later one locks out the other.

The host's secret crosses the wire to the TPM in the clear in step 2, so whoever records that can read what crosses later.

## Every start

`HostSeal::open`, `unwrap`, and `StoredVault::open_anchored` with the same host. `open` asks which seal you mean: `Expected::Index(seal_index)` refuses any other. A start that has no such note says `Expected::Any`, and **learns which seal it is from the root key,** which opens with the halves that wrapped it and no others. No update can be prepared on such a host, and no store restored with it.
A refusal is final: a product has no other way in, and **a start never makes a root key.**

Only the process that holds the keys opens the TPM's device: with a [vault process](vault-process.md), that is the vault. It says `tpm: true` in `asr_runtime::StartOptions`,
which tries the TPM and reports `tpm2`.

## A planned update of firmware, `dbx`, Secure Boot's keys or the boot loader shim

PCR 7 changes with more than the firmware. On a host that boots through **shim**, shim measures into it too (its `README.tpm`): the SBAT level, whether its own checks are on (`MokSBState`), and the certificate that it
matched for the next stage. So these need the steps below as well: **a package update of shim, a new SBAT level, a boot loader or kernel signed with another key, and a change of the machine owner key (MOK) that is used.**
Prepare an update before any package update that touches the boot loader. If PCR 7 did not change after all, step 3 ends the update. No host that boots through shim was tried.
On a host with a unified kernel image, or with `systemd.tpm2_measured_os=1` on its command line, **systemd measures into PCR 7 too,** from the initrd (`systemd-pcrosseparator.service` in systemd 262). So the update that brings that service changes PCR 7 as well. This is from its manual and was not tried.

1. Before: `host.prepare_update()` in a process that opened the host with `Expected::Index(seal_index)`. If it fails, the update is not prepared, and the host may open with PCR 7 as it is now and with no other: **do not start the update.** Run it again until it succeeds, and only then go on. One error says the opposite: after "an update is prepared already", go on. If the process ended meanwhile and `open` says that an update was prepared, do step 3 first and then this again. The product goes on, its store's commits included, but the host does not open again until step 3.
2. Update, restart. The product does not start.
3. The operator's tool: `HostSeal::finish_update(folder, tpm, &memory, seal_index)`, with the index **from your notes**. It refuses a file of another seal, and it refuses if Secure Boot is off. After a stop at any point, run it again, **before the firmware is changed once more:** for a moment between two writes, only PCR 7 as it is then opens the host.

**Step 1 ends every earlier copy of `host-half`:** it raises a counter in the TPM, and only then makes the object that opens without PCR 7. So nobody can put a copy back to hide that there is one, not even after a step 1 that failed. **A copy that you keep must be made after step 1,** and again after step 3.

**If step 3 says "no update was prepared",** whether step 1 had succeeded or failed, then either an earlier run of step 3 ended the update, or the file is not the one that step 1 wrote. **Try `open` first, with the index from your notes.**
- **The host opens:** the update is finished. No file from before step 1 would open, and nothing opens without PCR 7.
- **It does not** ("the TPM's counter has moved since", or that the host started otherwise): what step 1 made may still be good. Put the file that step 1 wrote back, and run step 3. If no copy of that file is left, or step 3 says that the seal's counter moved, end the seal with `retire`, as below. It works with an earlier `host-half` of this seal, such as the one that is there. With no `host-half` at all it ends nothing: see ["The folder has no half"](#the-folder-has-no-half).

**If `open` says that an update was prepared, and step 3 says "the host did not start as it did when the key was sealed (PCR 7)",** the file is one that step 1 wrote on its way, before it was done, and PCR 7 has changed since. Either step 1 had failed, or somebody put that file there.
- **Step 1 had succeeded, and you kept a copy of its file:** put that back, and run step 3.
- **Otherwise,** if you can, put the firmware back as it was, and run step 3. If not, end the seal with `retire`, as below.

The host stays down until one of these is done. After `retire`, only the export brings the root key back, so see first that you have it.

**If `open` says that an update was prepared, and nobody prepared one,** the file is not the host's present one: somebody changed it or put another in its place. Do not finish that update. Put the kept copy of `host-half` back, and find out who writes to that folder.

It also ends an update that did not take place. **After it, nothing that was sealed before opens:** neither what step 1 made, nor an older `host-half`, nor one that a stopped step 3 left, whatever is put back in the firmware.

If the update revokes something that you no longer trust:
- **It takes effect for the key only when step 3 is done.** Until then the old seal still opens under the old firmware keys, and what step 1 made opens under any.
- It does not take back what was read before. The root key and the two halves stay the same. If the revoked system may have run on this host, make new halves (`retire`, then `create`) **and** a new root key.

## After an update that nobody planned, or when the TPM is gone

**First find out what changed PCR 7,** if the TPM is the same. The steps below take the host as it is now for good, and the change may be an attack: other Secure Boot keys, another boot loader. If nobody can explain it, install the host from scratch
and do these steps on that.

1. **The same TPM** (the firmware or `dbx` changed by itself): `HostSeal::retire(folder, tpm, &memory, Export::Checked, seal_index)`, with the index **from your notes and never from the file**. It ends the old seal and removes `host-half`. Then look at `other_counters` in its result: ["Other seals in the TPM"](#other-seals-in-the-tpm). **Do not just delete the file:** a copy of it would open
   again under the old firmware keys. After a stop, run it again.
   **`InvalidArgument`, "the host's half is of another seal than the one that was named":** the file is of another host or of an earlier set-up, and nothing was changed. Put the right one back.
   **Nobody wrote the index down:** take it from a copy of `host-half` of this host that you kept elsewhere: look for each index in that copy, as in "Counters that are left", steps 1 and 3. It names up to three, one of them the seal's. Try those with `retire`, which refuses a wrong one and changes nothing.
   Without such a copy, `seal_index()` of a host that still opens gives it, **but only if its own root key opens with it and is the one in the export, and this host never had another seal for that root key.** That a host opens is not enough: the folder may have another seal's file, and beside it the root key as an earlier set-up wrapped it.
   With neither, nobody can say which seal the file is of: remove the file, and then **every counter that is left** (below), before step 2.
   **"The folder has no half", or "this host has no halves":** nothing was ended. See ["The folder has no half"](#the-folder-has-no-half).
   **`Platform`** (the TPM is busy, has no room, is locked out or cannot be reached): run it again. **Do not remove the file.** The old seal is still good.
   **`IntegrityFailure`, "the sealed key is not from this TPM, or was changed", after a new main board or a cleared TPM:** there is nothing to end. Remove `host-half` by hand.
   **The same error on the same board, whose TPM nobody cleared:** the file was changed or damaged, and **an unchanged older copy of it still opens.** `UnsupportedFormat` and `AuthenticationFailed` mean the same. Running it again does not help. Put an unchanged copy of `host-half` back and run `retire` on that. If there is none, the old seal ends with its counter: remove the file, and then **every counter that is left** (below), before step 2.
   If that cannot be done, make a new root key as well in step 2. That does not cover a store, which has a keyring of its own: the one that step 3 replaces then still opens with the older copy.
   **"The counter is gone from the TPM":** someone with the rights of the TPM's owner removed one of the seal's two counters, or somebody changed the file to name another, or, on a board with a separate TPM chip, somebody on the wire said it: an error has no HMAC. **Try again first.** If it stays,
   put an unchanged copy of the file back and run `retire` on that. If that says the same, remove `host-half` by hand, and then **every counter that is left** (below) before step 2, in any case: an older copy may still open while the seal's counter is there.
2. `HostSeal::create` again, and `wrap` the root key from the export. **On a host that verifiers check, enrol it again with both of them first:** its quote keys ended with the old halves ([attestation.md](attestation.md), "When it goes wrong").
3. For a store: `make_counter`, put the backup of the store in its place, and `StoredVault::restore` with the store's recovery secret and `RestoreAnchor::New(host)`, as this host's counter is new. (On a host that was not set up again, it is `RestoreAnchor::Same(host)`: the backup must then be authentic under this host.) **A host that was opened for this must be opened with `Expected::Index`, from your notes:** `restore` raises the host's counter for good, and refuses a host that was opened as `Expected::Any`.
   After a stop, run `restore` again **on the folder as it is, without putting the backup back:** with `New`, or with `Same` if it says that the anchor "served a store already". If the backup was put back and both are refused, begin again at step 1. Make no other store with this host's counter before the restore is complete: a later `Same` would lock it out. The store that this one replaces does not open afterwards, **if the old seal was ended in step 1** or its counters were removed.
   Close that store first and never use it again.

`retire` is also for a host that is given up.

`retire` also removes this host's three counters from the TPM, the store's also if the file does not name it. A chip has room for few. **It gives the indices of those that it could not remove** (`Retired::counters_left`), and nothing else names them once the file is gone: write them down.
If it could not look for the store's counter, it names the place where that would be: there may be nothing.
After a power cut in between, the counters may be left without a word.

### Other seals in the TPM

**`Ok` of `retire` is about the seal whose index you gave, and no other.** If somebody changed the file in the folder and the record of its index together, it ended another seal, and the one that you meant still opens with a copy of its file.
An index from notes kept away from the host closes that. As a second look, `retire` lists every other counter in the TPM that looks like one of ASR's (`Retired::other_counters`):

- **An empty list:** the TPM says that it has no other seal. That is as it should be on a host with one product.
- **Some indices:** each seal has two counters, and a third with a store. Account for each one: look for it in the `host-half` of every other product on this machine, as in "Counters that are left", step 3, and in your notes. One that an earlier set-up left is among them too.
  **If nobody can account for one, do not take your seal for ended.** Compare the index that you gave with your notes, put the right `host-half` back and run `retire` with the right index. Without them, remove that counter by hand (below).
- **`None`:** the TPM did not give the whole list, so nothing is known of other seals. The seal that you named has ended all the same. List them by hand, as in "Counters that are left", step 1.

An error gives no list, also not the one that says that the folder has no half. An earlier `retire` may have stopped after the seal had ended, so a caller that wants the list then asks for it before the call: `Tpm::counters_like_ours`.

The TPM's list has no HMAC. On a board with a separate chip, somebody on the wire can leave one out.

### The folder has no half

**Only an `Ok` of `retire` says that a seal has ended,** the one at the index that you gave. A folder with no `host-half` in it does not: an earlier `retire` may have removed the file, and so may anybody who writes there. They may have a copy, and it may open. So `retire` asks the TPM for the seal's counter, by the index that you gave:

- **`InvalidState`, "the folder has no half, and the TPM still has the seal's counter: the seal may be good":** put a copy of `host-half` back and run `retire` again. If there is none, remove that counter by hand, and then every other that is left (below). An earlier `retire` that stopped after the file was gone leaves the same answer: the seal has ended then, and the same steps are safe.
- **`InvalidState`, "this host has no halves" (`NO_HALVES`):** the TPM says that it has no counter of ours with that index. This call ended nothing. If you ran `retire` to the end before, that is as it should be. **If you did not, find out who took the file,** and check the index against your notes: a wrong one gives this answer too. The TPM's answer has no HMAC, so on a board with a separate chip somebody on the wire can say it.
- **`InvalidArgument`, "no seal has this index":** ASR's indices are from `0x1800000` to `0x1BFFFFF`, and this is none of them. The TPM was not asked, and nothing was ended. Check the index against your notes.

Never tell a person that the seal has ended on any of these.

### Counters that are left

A person removes them, as the TPM's owner, with `tpm2-tools`. **Look at each index first: another program's may be among them,** also in what `retire` gave, if somebody changed the file.

1. `tpm2_getcap handles-nv-index` lists every index. ASR's are from `0x1800000` to `0x1BFFFFF`, where other programs may have theirs too.
2. `tpm2_nvreadpublic 0x196652e`: ASR's have the hash `sha384`, the attributes `authwrite|nt=0x1|authread|no_da|written`, the size 8 and no policy. Leave anything else alone.
3. For each product with a `host-half` on this machine, see that the file does not name it. The index is in there as four bytes, so this has to print 0: `od -An -v -tx1 host-half | tr -d ' \n' | grep -c 0196652e`
4. `tpm2_nvundefine -C o 0x196652e`. **There is no way back:** if a `host-half` named it as its seal's or its attempts counter, only the export has that root key.

The seal's counter is the one that ends a seal. The other two alone do not end what an update prepared.

This was tried on `swtpm`, with the counters of a host whose file was lost: an older copy of the file did not open afterwards, and new halves did.

## Trying it on a real TPM

`crates/asr-tpm/examples/real_tpm.rs` takes a TPM through what a product does, with throwaway keys: set-up, opening, wrap and unwrap, a key for quotes and a quote, the two steps of an update, a store with a commit, and `retire`.
It also sees that an older host file, one with another host's secret and an older store are refused, that a counter which is removed and made again goes on from the old number, that the quote has the PCRs that the kernel reads,
that `retire` gets the TPM's list of counters and that it is right, and that the TPM's list of indices is the same afterwards.
**It does not clear the TPM, extend a PCR or remove an index that it did not make.** It makes three counters, removes them and makes three more, and removes those after an error too. Each run wears the TPM's memory a little, so run it once per kind of host, not in a loop.

**Run it on the hardware, not in a virtual machine.** The program takes whatever TPM the kernel has, and in a virtual machine that is a software one. It warns if the processor says that it is a guest's or the TPM's maker is `IBM`, as `swtpm` says,
and then does not call the run a pass. A guest can hide what it is, so look at the first lines too: they name the board.

The host needs Secure Boot on and the SHA-384 PCRs active in its firmware. **Do not switch them on for this alone on a host with sealed keys:** that can change what those were sealed to.

1. Build it as yourself: `cargo build --release --locked -p ucslabs-asr-tpm --example real_tpm`. Only the program needs root, not cargo.
2. Run it with a folder that is not there yet: `sudo target/release/examples/real_tpm run /root/asr-real-tpm`. It tries the TPM first and stores nothing in one that does not qualify.
   **The folder must be on a disk, not in a tmpfs such as `/tmp`:** after a power cut only this folder names the counters.
3. **`RESULT: every step passed`, from `run`,** is a pass, and means that nothing stays, neither the folder nor a counter. **No other line is a pass:** `clean` tests nothing, and says so. To report a run, give:
   - the first lines of the output, which name the board, the processor, the kernel, the TPM's maker and its firmware;
   - what was built: the commit.
4. **After an interrupted run, or if it says `KEPT`:** `sudo target/release/examples/real_tpm clean /root/asr-real-tpm`. It ends the seal and removes the counters that the folder names.
   If it then says that an index is new, look at it as in "Counters that are left" above, and run `clean` once more when it is gone.

Never start it from a script. `cargo test` runs its steps on `swtpm`.

### If `clean` cannot end the seal

After an error that names this section, `clean` says the same each time: somebody removed the seal's counters, the TPM was cleared, or `host-half` was damaged. After any other error of `retire`, run `clean` again and **do not remove the file.**

1. Remove `halves/host-half` in the run's folder by hand. It is a throwaway, and no key rests on it.
2. Run `clean` again. It compares the TPM's list of indices with the one from before the run. If nothing is new, it removes the folder, and this is done.
3. If it names an index that is new, look at that as in "Counters that are left" above, remove it if it is ASR's and no product's `host-half` names it, and run `clean` once more.

### The TPMs that were tried

One: the firmware TPM of an AMD host (maker `AMD`), three times on 2026-12-30 and 2026-12-31. The last run took every step above. The first two did not yet have two of them: the TPM refuses a host file with another host's secret, and a counter that is removed and made again goes on from the old number.

**What this does not show:**

- **The code as it is now.** All three runs were of the code from before the change of 2026-12-31: a seal with one counter, not two, and a host's file of version 2. Since 2027-01-01 `prepare_update` raises a counter too, and `retire` may ask for a counter's public part (`TPM2_NV_ReadPublic`). Since 2027-01-02 it also asks for the list of the TPM's indices (`TPM2_GetCapability`). The test follows the new code, and the next run shows that: it fails if the list does not come, or is not right.
- That the sealed object alone refuses another host's secret. The TPM says no before that, at the seal's counter.
- That the TPM itself refuses the second object of an update after the counter went up. ASR refuses such a file before it asks the TPM.
- Any other TPM, or how often these steps work: it was one chip, three times, and the two later steps once.
- **A restart.** All three runs were within one start of the host, so no key was opened after one.
- **A change of PCR 7.** The updates were ones in which nothing changed: no firmware, `dbx`, key or shim was updated. That another PCR 7 is refused was tested on `swtpm` only.
- The exchange of [attestation.md](attestation.md): the TPM made a quote, and no verifier took part. PCRs 11 and 12 were all zeros on this host.
- A cleared or dead TPM, a power cut, a TPM with no room, and the wire to a separate chip.

## The host's file

`host-half` in the folder given to `HostSeal`, format `ASRT` version 4: `crates/asr-tpm/src/file.rs` has the table. It holds one of the two halves, so it is for its owner only, and **a backup of the disk that
leaves the building is better without it**. It is authenticated under a key from both halves. Versions 1 to 3 are refused: the seal of version 1 demanded no number, that of version 2 one that was counted in the file alone,
and version 3 was made under ASR's earlier label. No product had stored version 1 or 2.

**A host with a file of version 3:** run `retire` with the build that made it, before the update. A newer build refuses the file before it asks the TPM, so it cannot end that seal, and a copy of the file still opens with the older build.
If the older build is gone, remove the file, and then every counter that is left ("Counters that are left", above).

## Errors that mean another file

- **`InvalidState`, "the TPM folder was replaced":** the folder was renamed while the host was open, and another may be in its place. Nothing was written there. Put the right folder back and open the host again.
- **`InvalidState`, "this host has no counter, or its file is an older copy":** on a host that had a counter, `host-half` is from before it was made. Put the present file back. If there is none, `make_counter` finds the counter again.

## Errors that say nothing about the host

- **`Platform`, "the PCRs change faster than the key is opened":** the kernel measured programs all the while. A TPM drops a policy when nearly any PCR is extended meanwhile, so ASR tries 16 times.
- A TPM that puts off a write to its memory is asked again for about a second. If it still does not write, a commit fails half way: open the store again, which completes it.
  `create_anchored` succeeds then, so that the recovery secret is not lost, and records an event; the store must be opened again before it is used.
- **`Platform`, "the TPM is busy or has no room just now":** try again. It is not a sign of another TPM.

## What it does not do

- **End a seal by itself.** Only `finish_update` and `retire` do. An unplanned update that is followed by neither leaves the old seal good for someone with the file and the old firmware keys.
- **Open without the seal's two counters.** Someone with the rights of the TPM's owner can remove them. Then only the export has the root key, as after a cleared TPM.
- **Stop someone who writes the folder from stopping the host.** A file that was changed or put back does not open, and one that says it was prepared for an update waits for a person. If no good copy is left, the root key comes from the export.
- **Stop root on the running host,** who can ask the TPM as we do, or another system that starts under the same Secure Boot keys. [attestation.md](attestation.md) is for that second one.
- **Stop someone who has a copy of the disk and a recording of the wire** between the processor and a separate TPM chip.
- **Keep the count of failed unlocks from being put back.** The TPM counts only when the keyring changes, as its memory wears out.
- **Say which seal an `Expected::Any` is.** That is for the caller to prove, with the root key. The folder alone can hold the file of any seal that is good in this TPM.
- **Cover keys in a database**: an old row can be put back there.
- **Cover the objects of a store.** An older copy of an object under a key that the keyring still has opens.
- **Tell apart two commits from the same number.** Someone who writes the folder, and stops the host between the record and the counter, can put the state before that commit back, once. If another commit is then made, either
  of the two opens until the next one. The keyring that came before both does not.

## Formats of a session

A session with the TPM is bound to the sealed object by the host's secret. A secret parameter is encrypted with the TPM specification's XOR method, a pad from HMAC-SHA-384 in counter mode over fresh random numbers of
both sides. The other method is AES-256 in CFB mode: no crate reviewed here has that mode, and we do not write our own. An HMAC over the answer to each command in a session refuses one that was changed on the way,
**if the answer says that the command was done.** An error has no HMAC, by the specification, and neither has the answer to a command that runs outside a session. So someone on the wire can make a command fail with any error, which stops the host. They cannot have a key opened or a
counter read as another number.
