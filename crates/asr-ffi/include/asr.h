/* SPDX-FileCopyrightText: 2026 UCS Labs Limited */
/* SPDX-License-Identifier: MIT */

/*
 * asr.h: the C ABI of ASR, the Application Security Runtime.
 *
 * Link libasr_ffi.a (static) or libasr_ffi.so (shared). Written by hand: a test compares every
 * function here with the library's exported symbols (tests/c/run.sh) and with src/abi.rs.
 *
 * THE CONTRACT. Every rule here is part of each function's contract; breaking one is undefined
 * behaviour, which ASR checks for where it can and cannot always catch.
 *
 * - Every function returns an int32_t: ASR_OK (0) or an ASR_E_* code. asr_error_name gives a
 *   code's name. Every out-parameter that is not NULL is set to its empty value before anything
 *   else, so a failure never leaves one unset: NULL for an object, {NULL, 0} for an asr_str,
 *   {NULL, 0, 0} for an asr_bytes, 0 for an asr_handle and every byte of an asr_object_id,
 *   -1 for asr_vault_state's state, and ASR_CAPABILITY_NOT_IMPLEMENTED for asr_capability's
 *   status. A NULL out-parameter is refused with ASR_E_INVALID_ARGUMENT, after the others are
 *   emptied.
 * - Objects (asr_runtime*, asr_vault*) are opaque numbers. Never dereference one. One that names no
 *   live object of this copy of ASR, such as one closed already, is refused with
 *   ASR_E_HANDLE_INVALID; closing twice is refused. Pass only what this copy gave you. A process can
 *   hold several copies (a program and a plug-in, each linked with the static library), each counts
 *   from 1, and an object of one may name a live object of another: objects, handles and asr_bytes
 *   do not cross between copies, and ASR cannot tell.
 * - Inputs are borrowed for the call only. A buffer of length 0 is never read; a buffer with a
 *   length must be non-NULL and valid for reads of that length during the call, and nothing may
 *   write it meanwhile. Strings (asr_str) are UTF-8 with an explicit length, not NUL-terminated.
 * - Output buffers (asr_bytes) belong to ASR until asr_bytes_free. Pass back the same asr_bytes,
 *   unchanged; ASR wipes the bytes and sets it to {NULL, 0, 0}. One it did not give, or already
 *   freed (a stale copy included), is refused. Freeing {NULL, 0, 0} does nothing. asr_bytes never
 *   holds a secret:
 *   only objects, keyrings, signatures and public keys.
 * - Secrets are never written into your memory. A recovery secret or a plaintext is lent to your
 *   callback (asr_secret_fn) and is valid only until it returns: copy nothing you do not need, and
 *   never keep the pointer. A callback must not unwind (C++ exceptions, longjmp) and must not call
 *   ASR: a call into ASR from inside a callback, on the same thread, is refused with
 *   ASR_E_INVALID_STATE. Nor may a callback wait for another thread's ASR call: the call it is
 *   inside holds its vault, and the other may be waiting for it (asr_vault_lock waits for every
 *   call in progress on the vault), so both wait forever. ASR cannot detect that.
 * - Threads: every function may be called from any thread. A close on one thread takes effect when
 *   calls on the same object in progress on others return. The event callback can be called from
 *   any thread that calls ASR, and its context must be safe to use from all of them.
 * - fork: open a vault after the last fork, in the process that uses it. A child made by fork
 *   without exec gets a copy of an open vault. On a stored vault every call that takes a
 *   passphrase, reads a stored object or writes is refused there with ASR_E_INVALID_STATE. On an
 *   unstored one nothing stops the child, and its failed attempts are not counted in the parent:
 *   never use one in a child.
 * - A failure inside ASR that it did not expect (a Rust panic) is caught: the call returns
 *   ASR_E_INVALID_STATE, and the object refuses every later call but its close.
 */
#ifndef ASR_H
#define ASR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The ABI version this header describes. Pass both to asr_open. */
#define ASR_ABI_MAJOR 0
#define ASR_ABI_MINOR 3

/* Return codes. */
#define ASR_OK 0
#define ASR_E_INVALID_ARGUMENT 1
#define ASR_E_CAPABILITY_UNAVAILABLE 2
#define ASR_E_POLICY_VIOLATION 3
#define ASR_E_POLICY_INVALID 4
#define ASR_E_SIGNATURE_INVALID 5
#define ASR_E_AUTHENTICATION_FAILED 6
#define ASR_E_INTEGRITY_FAILURE 7
#define ASR_E_INVALID_STATE 8
#define ASR_E_HANDLE_INVALID 9
#define ASR_E_RESOURCE_LIMIT 10
#define ASR_E_CRYPTO_FAILURE 11
#define ASR_E_PLATFORM_ERROR 12
#define ASR_E_NOT_IMPLEMENTED 13
#define ASR_E_UNSUPPORTED_FORMAT 14

/* A vault's state (asr_vault_state; an asr_event's from_state and to_state). */
#define ASR_STATE_UNINITIALISED 0
#define ASR_STATE_INITIALISING 1
#define ASR_STATE_SEALED 2
#define ASR_STATE_AUTHENTICATING 3
#define ASR_STATE_OPERATIONAL 4
#define ASR_STATE_QUARANTINED 5
#define ASR_STATE_SHUTDOWN 6

/* A capability's status (asr_capability). */
#define ASR_CAPABILITY_AVAILABLE 0
#define ASR_CAPABILITY_UNAVAILABLE 1
#define ASR_CAPABILITY_NOT_IMPLEMENTED 2

/* Trust domains (asr_open_args.trust_domain). */
#define ASR_DOMAIN_IDENTITY 1
#define ASR_DOMAIN_INFRASTRUCTURE 2
#define ASR_DOMAIN_COMMUNICATIONS 3
#define ASR_DOMAIN_NETWORK_ACCESS 4
#define ASR_DOMAIN_PRIVILEGED_MANAGEMENT 5
#define ASR_DOMAIN_PERSONAL_SECRETS 6

/* Secret classes (the `class` argument). A policy allows some of them; the rest are refused. */
#define ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY 0x0001
#define ASR_CLASS_NON_EXPORTABLE_ENCRYPTION_KEY 0x0002
#define ASR_CLASS_RECOVERABLE_PASSWORD 0x0010
#define ASR_CLASS_TEMPORARY_CREDENTIAL 0x0011
#define ASR_CLASS_OAUTH_ACCESS_TOKEN 0x0012
#define ASR_CLASS_OAUTH_REFRESH_TOKEN 0x0013
#define ASR_CLASS_TOTP_SEED 0x0020
#define ASR_CLASS_SSH_PRIVATE_KEY 0x0021
#define ASR_CLASS_MATRIX_ENCRYPTION_KEY 0x0030
#define ASR_CLASS_MEDIA_SESSION_KEY 0x0031
#define ASR_CLASS_RECOVERY_MATERIAL 0x0040
#define ASR_CLASS_PUBLIC_MATERIAL 0x0050

/* asr_open_args.harden flags.
 * SUPPRESS_CORE_DUMPS: Linux, RLIMIT_CORE 0 and PR_SET_DUMPABLE 0; Windows, no Windows Error
 *   Reporting for the process (SEM_NOGPFAULTERRORBOX) and no heap in a report made anyway
 *   (WER_FAULT_REPORTING_FLAG_NOHEAP), set until it has taken once and read back at every asr_open.
 *   Neither stops a process that may open this one for reading, such as a debugger or a dump
 *   tool, on Windows.
 * LOCK_ALL_MEMORY: Linux, mlockall.
 * PROTECT_FROM_DEBUGGERS: Linux, PR_SET_DUMPABLE 0 and no tracer attached to any thread (each
 *   TracerPid 0), once any attach under way has ended. ASR can wait for that where the program can
 *   write its own /proc/thread-self/attr/current; elsewhere on Linux it pauses for 20 ms, and an
 *   attach-wait-unavailable event says so. Not root or CAP_SYS_PTRACE, nor a tracer in a parent PID
 *   namespace. Unavailable on other systems.
 * On Linux they act from asr_open on, before it waits for anything, and stay when it then fails.
 * Memory (/proc/<pid>/mem) that another process of the same user opened before it stays open, and
 * ASR cannot see that: prctl(PR_GET_DUMPABLE) is 1 before the first asr_open if it was possible.
 * Install the program so that its own user can run it but not read it (owner root, mode 0711 or
 * 0111). That closes the time before asr_open to all but the process that starts the program and
 * any that can trace that one, unless the host sets fs.suid_dumpable to 1. Call asr_open first,
 * before the program starts a thread: threads that keep starting and ending can make the check
 * refuse.
 * Each sets its capability's status, which asr_capability reads, and a policy that requires one
 * that did not take is refused. */
#define ASR_HARDEN_SUPPRESS_CORE_DUMPS 1u
#define ASR_HARDEN_LOCK_ALL_MEMORY 2u
#define ASR_HARDEN_PROTECT_FROM_DEBUGGERS 4u

/* The length of a stored object's id. */
#define ASR_OBJECT_ID_LEN 16

/* Bytes you lend ASR for one call. */
typedef struct asr_buf {
    const uint8_t *ptr;
    size_t len;
} asr_buf;

/* UTF-8 with an explicit length, never NUL-terminated. In: yours, for the call. Out: ASR's, for
 * the life of the process. */
typedef struct asr_str {
    const char *ptr;
    size_t len;
} asr_str;

/* A buffer ASR gives you, and keeps until asr_bytes_free. Never a secret. `id` is the number ASR
 * keeps it by: never 0 for a buffer, and never reused, so a stale copy of a freed one is refused
 * even when a new buffer has its address. An empty one is {NULL, 0, 0}. */
typedef struct asr_bytes {
    const uint8_t *ptr;
    size_t len;
    uint64_t id;
} asr_bytes;

/* A stored object's id. */
typedef struct asr_object_id {
    uint8_t bytes[ASR_OBJECT_ID_LEN];
} asr_object_id;

/* A decrypted secret in a vault. 0 is never a handle. */
typedef uint64_t asr_handle;

typedef struct asr_runtime asr_runtime;
typedef struct asr_vault asr_vault;

/* Called with a secret ASR holds; `secret` is valid only during the call. Return 0, or anything
 * else for a failure, which the ASR call then returns as an error. */
typedef int32_t (*asr_secret_fn)(void *context, const uint8_t *secret, size_t len);

/* One security event, valid only during the event callback. `capability` is empty when none
 * applies, `error` 0, and `from_state` and `to_state` -1. `kind` is one of: state-changed,
 * transition-refused, operation-refused, capability-unavailable, policy-accepted,
 * policy-refused, integrity-failure, authentication-failed, handles-invalidated,
 * passphrase-reset, recovery-secret-changed, release-certificate-out-of-date,
 * attach-wait-unavailable, or `other` for a kind this version of the header does not know. An event
 * never carries a secret. */
typedef struct asr_event {
    asr_str kind;
    asr_str capability;
    int32_t error;
    int32_t from_state;
    int32_t to_state;
    asr_str context;
} asr_event;

typedef void (*asr_event_fn)(void *context, const asr_event *event);

/* What asr_open needs. Every buffer, string and array is borrowed for the call; on_event and
 * event_context are not. */
typedef struct asr_open_args {
    /* The product and policy ids the signed policy must name, and its trust domain
     * (ASR_DOMAIN_*). */
    asr_str product;
    uint32_t trust_domain;
    asr_str policy_id;
    /* The policy file, and its detached signature file ({NULL, 0} for none: refused, since a
     * runtime opened through the C ABI is always in production mode). */
    asr_buf policy;
    asr_buf signature;
    /* The product's trust anchors: encoded SLH-DSA-SHA2-256s public keys, at most 16. */
    const asr_buf *anchors;
    size_t anchor_count;
    /* The policy floor's folder, made at install with asr_floor_create. */
    asr_str floor_dir;
    /* ASR_HARDEN_* flags. */
    uint32_t harden;
    /* The signature contexts asr_vault_sign may use, by their index here: 1 to 255 bytes each,
     * at most 16, not starting with "ucslabs-asr/". A process keeps at most 64 distinct ones. */
    const asr_buf *contexts;
    size_t context_count;
    /* Optional: called for every security event, with event_context. Unlike the rest of these
     * arguments, both are kept: they must stay valid, and event_context safe to use from any
     * thread, until the runtime and every vault opened from it are closed. A vault keeps calling
     * on_event after asr_close. */
    asr_event_fn on_event;
    void *event_context;
} asr_open_args;

/* ---- The runtime. ---- */

/* An error code's name, such as "handle invalid"; ASR_OK is "success". */
int32_t asr_error_name(int32_t code, asr_str *out);

/* Make a product's policy floor in `dir`, once, at install. */
int32_t asr_floor_create(asr_str dir, asr_str product, asr_str policy_id);

/* Verify the policy and start ASR. abi_major and abi_minor are ASR_ABI_MAJOR and ASR_ABI_MINOR
 * from the header you built with. Another major is refused with ASR_E_UNSUPPORTED_FORMAT before
 * `args` is read, and while the major is 0, so is any other minor. */
int32_t asr_open(uint16_t abi_major, uint16_t abi_minor, const asr_open_args *args,
                 asr_runtime **out);

/* A capability's status (ASR_CAPABILITY_*), by its name such as "secret-memory", and when it is
 * not available, why. */
int32_t asr_capability(asr_runtime *runtime, asr_str name, int32_t *status, asr_str *reason);

/* Close the runtime. Its vaults stay usable until their own close. */
int32_t asr_close(asr_runtime *runtime);

/* ---- Stored vaults: ASR keeps the keyring, the objects and the counters in a folder. ---- */

/* Create a vault in `dir`, which must not hold one, and open it. Its recovery secret is lent to
 * on_recovery, once: store it where the user can find it. If on_recovery fails, the vault is
 * written but not opened. */
int32_t asr_vault_create(asr_runtime *runtime, asr_str dir, asr_str vault, asr_buf passphrase,
                         asr_secret_fn on_recovery, void *context, asr_vault **out);

/* Open the vault in `dir`. */
int32_t asr_vault_open(asr_runtime *runtime, asr_str dir, asr_str vault, asr_vault **out);

/* Encrypt and store a secret; give its id. */
int32_t asr_vault_store(asr_vault *vault, uint16_t secret_class, asr_buf plaintext,
                        asr_object_id *out);

/* Decrypt a stored object into the vault; give a handle to it. */
int32_t asr_vault_open_stored(asr_vault *vault, const asr_object_id *object,
                              uint16_t secret_class, asr_handle *out);

/* Make a non-exportable ML-DSA-87 signing key and store it; give its id and public key. */
int32_t asr_vault_new_signing_key(asr_vault *vault, asr_object_id *object,
                                  asr_bytes *public_key);

/* ---- Unstored vaults: you keep the keyring and the objects, as bytes. ---- */
/* The failure and wrap counters are then kept only for the life of the vault object, and a
 * keyring restored from an older copy is not detected: prefer a stored vault where you can.
 *
 * ASR gives each object an id when it makes it, and opens it only under the id you expect. Keep
 * each id with what the object is for (the account a password belongs to, say), where whoever can
 * write your copy of the objects cannot change it: ids kept beside the objects, unprotected, can
 * be exchanged together with them. Never take the expected id from the object's own bytes. */

/* Create a vault, lend its recovery secret to on_recovery, and give its first keyring. */
int32_t asr_vault_create_unstored(asr_runtime *runtime, asr_str vault, asr_buf passphrase,
                                  asr_secret_fn on_recovery, void *context, asr_bytes *keyring,
                                  asr_vault **out);

/* Open a vault from a keyring you kept. */
int32_t asr_vault_open_keyring(asr_runtime *runtime, asr_str vault, asr_buf keyring,
                               asr_vault **out);

/* The vault's current keyring. Store it again after a call that changes it: an unlock (which may
 * raise the passphrase's cost), a passphrase reset, a new recovery secret or a recovery. Keep
 * the old recovery secret until the new keyring is stored: the old keyring still takes it. */
int32_t asr_vault_keyring(asr_vault *vault, asr_bytes *out);

/* Encrypt a secret into an object for you to keep; give its id and the object. */
int32_t asr_vault_seal_object(asr_vault *vault, uint16_t secret_class, asr_buf plaintext,
                              asr_object_id *id, asr_bytes *out);

/* Decrypt an object you kept into the vault; give a handle to it. `expected` is the id ASR gave
 * when it made the object you mean. Another object, even one of this vault and class, is refused
 * with ASR_E_INTEGRITY_FAILURE, and answered as the policy says; NULL is refused with
 * ASR_E_INVALID_ARGUMENT. */
int32_t asr_vault_open_object(asr_vault *vault, asr_buf object, uint16_t secret_class,
                              const asr_object_id *expected, asr_handle *out);

/* Make a non-exportable ML-DSA-87 signing key as an object for you to keep; give its id, the
 * object and the public key. */
int32_t asr_vault_new_signing_key_object(asr_vault *vault, asr_object_id *id, asr_bytes *object,
                                         asr_bytes *public_key);

/* ---- Both kinds. A call meant for the other kind is refused with ASR_E_INVALID_ARGUMENT. ---- */

/* The vault's state (ASR_STATE_*). */
int32_t asr_vault_state(asr_vault *vault, int32_t *out);

int32_t asr_vault_unlock(asr_vault *vault, asr_buf passphrase);
int32_t asr_vault_lock(asr_vault *vault);

/* Unseal a quarantined vault with its recovery secret. */
int32_t asr_vault_recover(asr_vault *vault, asr_buf recovery_secret);

/* Set a new passphrase with the recovery secret, from SEALED or QUARANTINED; the vault is SEALED
 * after it. The vault's keyring key is replaced too, so an older copy of the keyring and its
 * passphrase open no newer keyring. The vault keys are kept: after a leak, rotate, rewrap and
 * retire them as well. The recovery secret is kept. */
int32_t asr_vault_reset_passphrase(asr_vault *vault, asr_buf recovery_secret,
                                   asr_buf new_passphrase);

/* The same, and a new recovery secret too: the old one no longer opens the vault. The new secret
 * is lent to on_recovery, once, before anything changes: store it where the user can find it. If
 * on_recovery fails, nothing changes and ASR_E_INVALID_STATE is returned. Keep the old secret
 * until this returns ASR_OK: after a storage error either keyring may be the stored one. */
int32_t asr_vault_reset_passphrase_and_recovery_secret(asr_vault *vault, asr_buf recovery_secret,
                                                       asr_buf new_passphrase,
                                                       asr_secret_fn on_recovery, void *context);

/* Replace the recovery secret with the passphrase, which is kept, from SEALED only (lock an
 * unlocked vault first); the vault is SEALED after it. A wrong passphrase counts as a failed
 * unlock. The new secret is lent to on_recovery as asr_vault_reset_passphrase_and_recovery_secret
 * says. */
int32_t asr_vault_change_recovery_secret(asr_vault *vault, asr_buf passphrase,
                                         asr_secret_fn on_recovery, void *context);

/* Lend a secret's plaintext to f, valid only during the call. */
int32_t asr_vault_with_plaintext(asr_vault *vault, asr_handle handle, asr_secret_fn f,
                                 void *context);

/* Drop a decrypted secret now. The handle is refused afterwards. */
int32_t asr_vault_release(asr_vault *vault, asr_handle handle);

/* Sign `message` with a non-exportable key, under the signature context at index `context` in
 * asr_open_args.contexts; give the signature. */
int32_t asr_vault_sign(asr_vault *vault, asr_handle handle, asr_buf message, uint32_t context,
                       asr_bytes *out);

/* Close the vault. Its secrets are wiped when calls in progress return. */
int32_t asr_vault_close(asr_vault *vault);

/* ---- Output buffers. ---- */

/* Wipe and take back a buffer ASR gave; set it to {NULL, 0, 0}. */
int32_t asr_bytes_free(asr_bytes *bytes);

#ifdef __cplusplus
}
#endif

#endif /* ASR_H */
