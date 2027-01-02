# The vault process

A product's keys in a process of their own, which gives out results and never a key. Whoever
takes over the product finds no key in it. **No product has one yet, and nobody outside has reviewed it.** Linux only.

- `asr-vault-service` is the vault, as a library. The program is the product's, because its policy is.
- `asr-vault-protocol` is the product's side of the socket. It links no code that uses a key.
- `crates/asr-vault-service/examples/` has a whole vault program (`vault.rs`), its unit (`example-vault.service`), the folders of its
  sockets (`example-vault.tmpfiles.conf`) and the product's side (`caller.rs`).

## What it does

| Request | The product gives | It gets |
|---|---|---|
| make | the kind of key, and the context it is for | the key row, and the public key if there is one |
| load | a key row and its context | a handle, for this connection |
| sign | a handle and a message | an ML-DSA-87 signature, in the context that the vault has for that kind |
| seal, open | a handle, a label and data | the data sealed, or opened |
| rewrap | a key row and its context | the same key in a new row, under the vault's present root. Not for the product: see "A new root" |

The product stores the rows as they are. A row opens only with the context it was made for, so that one tenant's key cannot be handed
over as another's. The vault stores nothing.

## What is refused

The policy is compiled into the vault's program: constants, never a file. For each caller, operation and kind of key there is at most
one rule, with a longest message, a check of the message's form and a rate. What has no rule is refused. So is a message or label
above its bound, a row or sealed data that does not open, a handle that this connection does not have, and a user who is not the caller
of that socket, root included. So is a connection that sends anything but bytes, such as an open file. The kernel says which user
connected, before a byte is read; a process number is never used, as it can be another process's a moment later. The product checks the
vault's user the same way before it sends a byte.

**A handle from another connection is not noticed.** It is a number that begins again on each connection. One that the product kept from a
connection that ended, or took from another, names whatever key has that number here, perhaps another tenant's. Keep handles with the
connection that gave them.

Each refusal has one line in the log, without the message, the label, a row or a handle. A caller that causes many gets one line a
second, which says how many were left out. Users who are no callers have one such limit together. `Service::counts` has every refusal
in a total: for each caller and operation, for each caller what was refused before an operation was known (too many connections, bytes
that are not a request, another caller's socket), and for all who are no callers together.

## How a product takes it

1. **Write the vault's program**, from the example: `asr_runtime::start` in production mode with a signed policy that requires
   `secret-memory`, then `Policy`, `Roots`, `Service::new` and `Service::run`. Take the roots
   from the memory that `start` gave: `Service::new` checks the kind of its own memory, not where a root is. Test the policy with
   `Policy::check`, and that each rule refuses what it should.
2. **Set the memory limits** to at least `Policy::memory()`: its `bytes` and `buffers` in the signed policy, its `locked` in the unit's
   `LimitMEMLOCK=`, with some room. `Service::new` refuses less, because one caller could otherwise use up another's. A key takes
   **three pages** of `LimitMEMLOCK=`, as its two guard pages count, and a piece of data its whole pages and two more.
   It takes three memory mappings too. `Policy::memory().mappings` has to fit the host's `vm.max_map_count`, which is 65,530
   where nobody changed it: room for about 21,000 keys. Where the vault cannot read it (`ProcSubset=pid`, as in the example's
   unit), it takes that number, **so look at the host yourself if anybody may have lowered it** (`sysctl vm.max_map_count`). **Do not lock the vault's whole process** (`lock_all_memory`, `process-memory-lock`) unless the unit has
   `LimitMEMLOCK=infinity`: every thread's stack counts then, and the vault refuses to start with a limit. `Service::new` and
   `Service::run` ask the kernel, so a lock that ASR did not make (`mlockall`, also by a library) is seen too, and so is a limit that went down
   in between. **Lock nothing and lower no limit once `run` has begun:** it does not look again.
3. **Give the vault a user of its own**, and nothing else to that user. **Each caller has a socket of its own** (`Caller::socket`), in a
   folder of its own: of the vault's user, with the caller's own group, mode 2710, made by the package (tmpfiles.d). The vault does not
   start if a folder is otherwise, or if two callers have one group. Put nobody else in a caller's group, which the vault does not check.
   Set `TasksMax=` above all connections of all callers together, one more thread for each caller, and the program's own.
4. **Make the root offline and keep a copy**, checked before the first key is made ("The root and its copy", below). Then give it to the
   vault's unit alone, as a credential sealed to the host (`LoadCredentialEncrypted=`).
5. **Let nobody but root restart the vault.** Its rates are counted in memory. For the same reason the unit has a start limit that its
   waiting time can reach (`StartLimitIntervalSec=`, `StartLimitBurst=`): a vault that keeps failing stays down.
6. **In the product**, name the socket and the user as constants (`InstalledVault`), pass them to `asr_runtime::start`, and require
   `isolated-service` in the signed policy. Then `Vault::connect`, one connection for each thread that asks. **Connect after
   the last `fork`, in the process that asks:** if two processes ask over one connection, each can get the other's answer without an
   error. After an error of the socket, connect again and load the rows again. If the vault is not there the product fails: there is no
   other way to the keys.

Never give a kind's number, or a root's, to another one later.

## The root and its copy

Every row opens only under its root. The credential on the host opens on that host alone, so **without a copy a lost host, disk or TPM
loses every key of the product**, and a backup of the database does not bring them back. The vault cannot see whether there is a copy.

1. **Make the root on a machine without a network:** 32 random bytes. Write down its number with it.
2. **Store it twice, on media that stay offline** and in two places. Whoever has a copy and the product's rows has its keys.
3. **Check each copy:** read it back from its medium and compare all 32 bytes.
4. **Seal it to the host from a copy,** not from the original, so that what the vault runs with is what was stored. Compare the credential
   with the copy (`systemd-creds decrypt`, into `cmp`). Never write the root to the host's disk. Then wipe the original.
5. **Only now make the first key.**

`example-vault.service` has the commands.

**To restore onto a new host:** install the vault, seal the root from the copy to the new host **with the same number**, and restore the
product's database. If rows of two roots are in it, the vault needs both roots, each with its number. Load one
old row for each root before the product starts. Try a restore once before the keys matter.

**If the old host may be in someone else's hands, a new root is not enough.** It does not change the keys: whoever has the old root and
the rows has every key in them. Make every key anew ("If somebody may have the root", below).

## A new root

1. Make the new root as the first one: offline, with two copies that were checked, before a row is under it.
2. Give the vault the new root with a new number, and the old one beside it (`Roots::new(present, Some(before))`), and restart it. New
   rows are under the new root; old rows still open.
3. The operator's tool asks for each old row again (`rewrap`) and stores the new row in its place. If it stops anywhere, both forms of a
   row open, and nothing is lost. `Row::parse(row)?.root` says which root a row names, so the tool counts what is left.
4. When no row names the old root, in backups that matter either, restart the vault without it and destroy it, its offline copies too.
   Rows of retired keys in a backup are not moved: move the backup without them, or destroy it.

No request makes the vault forget a root. A product that was broken into could otherwise ask for that first, and lose every key that
had not moved.

### Who moves the rows

**The tool has a user of its own, and the product may not rewrap.** `Policy::check` refuses a caller that may rewrap and do anything else.
Rewrap moves every row that opens, and the vault cannot tell that a row is of a retired key.

**The tool goes by a list of its own of the keys that stay,** not by what the database holds: the product writes the database, and could
put an old row back. A row opens only with its context, so give every key a context that no other key had, with a version in it, and let
the tool ask only for the contexts on the list. The rule's form check can hold it to them too.

### To retire a key

The product deletes its row. An old copy of the row still opens while the vault has its root, so a key that must never work again is
followed by a new root. **That ends it only if nobody had its row wrapped again while the vault had both roots,** which is what the list is
for. What was sealed under a retired key cannot be read after that.

If the product may have been taken over during a move, or the list was wrong: clean the product, then go to one more new root and move
the listed rows only.

### If somebody may have the root

Whoever has the root and the rows has the keys, and wrapping them again changes nothing about that. In this order:

1. Give the vault a new root, with the old one beside it, as above. **Rewrap nothing.**
2. Make every key anew (`make`): it is under the new root.
3. Publish the new public keys, and have the old ones refused wherever they are trusted.
4. Open all data with the old keys and seal it again with the new ones.
5. Delete the old rows, restart the vault without the old root, and destroy it.

What that person copied before stays readable to them, and what they signed before still verifies with the old public keys.

## Limits

Times and numbers are the product's to set in `Limits`, inside bounds that `Policy::check` holds: how long a request may take from its
first byte (at most a minute), how long a key may rest before it is wiped by a timer (at most an hour), keys for each connection,
and connections for each caller. A message or a piece of data is at most 1 MiB, a label 1024 bytes. Lengths are
refused before memory is taken for them, and data is read into secret memory.

**No caller waits for another.** Each has its own socket, its own thread that accepts and its own connections, and a connection counts
until its socket is closed. A caller above its number waits up to a second for a place, then is refused.

**A caller can still hold up itself:**
- Closing a socket can wait for as long as its other end wants. The keys of that connection are wiped before. But the caller has one
  connection less, and in the end it can shut itself out, **also after the product was restarted, until root restarts the vault.** Linux
  6.16 and later can refuse what makes this possible (`SO_PASSRIGHTS`); AlmaLinux 10's kernel cannot, and the vault does not ask for it.
- The time for a request holds for reading it. A caller that reads a long reply slowly can stretch the writing several times over.

What it does not protect from is in [known-limitations.md](known-limitations.md).
