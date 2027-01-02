/* SPDX-FileCopyrightText: 2026 UCS Labs Limited */
/* SPDX-License-Identifier: MIT */

/*
 * The C test program for asr.h. It calls every function,
 * every error path, a double close, a use after close, a double free, a foreign pointer to
 * asr_bytes_free and a wrong ABI version. Every input is copied into a heap block of exactly its
 * length, so under AddressSanitizer a read past the end is reported. run.sh builds and runs it.
 *
 * Usage: asr_test POLICY SIGNATURE ANCHOR WORKDIR
 *   POLICY     the example-client profile
 *   SIGNATURE  its detached signature file
 *   ANCHOR     the raw 64-byte SLH-DSA-SHA2-256s public key it was signed with
 *   WORKDIR    an empty folder the program may write in
 */
#define _POSIX_C_SOURCE 200809L
#include "asr.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/wait.h>
#include <unistd.h>

/* The layouts the Rust side has: abi.rs's tests assert the same sizes. */
#if UINTPTR_MAX == 0xFFFFFFFFFFFFFFFFu
_Static_assert(sizeof(asr_open_args) == 144, "asr_open_args layout");
_Static_assert(sizeof(asr_event) == 64, "asr_event layout");
_Static_assert(offsetof(asr_open_args, trust_domain) == 16, "asr_open_args layout");
_Static_assert(offsetof(asr_open_args, anchors) == 72, "asr_open_args layout");
_Static_assert(offsetof(asr_open_args, harden) == 104, "asr_open_args layout");
_Static_assert(offsetof(asr_open_args, on_event) == 128, "asr_open_args layout");
_Static_assert(offsetof(asr_event, error) == 32, "asr_event layout");
_Static_assert(offsetof(asr_event, context) == 48, "asr_event layout");
_Static_assert(sizeof(asr_bytes) == 24, "asr_bytes layout");
_Static_assert(offsetof(asr_bytes, id) == 16, "asr_bytes layout");
#endif
_Static_assert(sizeof(asr_object_id) == ASR_OBJECT_ID_LEN, "asr_object_id layout");

static int failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);   \
            failures++;                                                                \
        }                                                                              \
    } while (0)

#define EXPECT(call, code)                                                             \
    do {                                                                               \
        int32_t rc_ = (call);                                                          \
        if (rc_ != (code)) {                                                           \
            fprintf(stderr, "%s:%d: %s returned %d, expected %d\n", __FILE__, __LINE__, \
                    #call, (int)rc_, (int)(code));                                     \
            failures++;                                                                \
        }                                                                              \
    } while (0)

#define REFUSED(call)                                                                  \
    do {                                                                               \
        int32_t rc_ = (call);                                                          \
        if (rc_ == ASR_OK) {                                                           \
            fprintf(stderr, "%s:%d: %s was accepted\n", __FILE__, __LINE__, #call);     \
            failures++;                                                                \
        }                                                                              \
    } while (0)

/* Every input lives in a heap block of exactly its length, freed at the end. */
#define MAX_HELD 512
static void *held[MAX_HELD];
static size_t nheld;

static void *keep(const void *data, size_t len) {
    if (len == 0) {
        return NULL;
    }
    void *p = malloc(len);
    if (p == NULL || nheld == MAX_HELD) {
        fprintf(stderr, "out of test memory\n");
        exit(2);
    }
    memcpy(p, data, len);
    held[nheld++] = p;
    return p;
}

static asr_buf B(const void *data, size_t len) {
    asr_buf b = {(const uint8_t *)keep(data, len), len};
    return b;
}

static asr_buf BS(const char *s) { return B(s, strlen(s)); }

static asr_str S(const char *s) {
    size_t n = strlen(s);
    asr_str r = {(const char *)keep(s, n), n};
    return r;
}

static int str_is(asr_str s, const char *want) {
    return s.len == strlen(want) && (s.len == 0 || memcmp(s.ptr, want, s.len) == 0);
}

static int bytes_empty(asr_bytes b) { return b.ptr == NULL && b.len == 0 && b.id == 0; }

static asr_buf read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        perror(path);
        exit(2);
    }
    static uint8_t tmp[1 << 20];
    size_t n = fread(tmp, 1, sizeof tmp, f);
    fclose(f);
    return B(tmp, n);
}

static char path_buf[8][4096];
static asr_str sub(int slot, const char *dir, const char *name) {
    snprintf(path_buf[slot], sizeof path_buf[slot], "%s/%s", dir, name);
    return S(path_buf[slot]);
}

/* ---- Callbacks. ---- */

static uint8_t recovery[512];
static size_t recovery_len;

static int32_t keep_recovery(void *context, const uint8_t *secret, size_t len) {
    (void)context;
    if (len == 0 || len > sizeof recovery) {
        return 1;
    }
    memcpy(recovery, secret, len);
    recovery_len = len;
    return 0;
}

static int32_t fail_callback(void *context, const uint8_t *secret, size_t len) {
    (void)context;
    (void)secret;
    (void)len;
    return 3;
}

struct seen {
    uint8_t data[64];
    size_t len;
};

static int32_t copy_plaintext(void *context, const uint8_t *secret, size_t len) {
    struct seen *seen = context;
    if (len > sizeof seen->data) {
        return 1;
    }
    memcpy(seen->data, secret, len);
    seen->len = len;
    return 0;
}

static int32_t call_asr(void *context, const uint8_t *secret, size_t len) {
    (void)secret;
    (void)len;
    asr_str name;
    *(int32_t *)context = asr_error_name(1, &name);
    return 0;
}

struct event_count {
    int all;
    int malformed;
    int integrity;
};

static void count_event(void *context, const asr_event *event) {
    struct event_count *count = context;
    count->all++;
    if (event->kind.len == 0 || event->kind.ptr == NULL || event->context.len == 0) {
        count->malformed++;
    }
    if (event->error == ASR_E_INTEGRITY_FAILURE && str_is(event->kind, "integrity-failure")) {
        count->integrity++;
    }
}

/* ---- Sections. ---- */

static void error_names(void) {
    asr_str name = {"x", 1};
    EXPECT(asr_error_name(ASR_OK, &name), ASR_OK);
    CHECK(str_is(name, "success"));
    EXPECT(asr_error_name(ASR_E_HANDLE_INVALID, &name), ASR_OK);
    CHECK(str_is(name, "handle invalid"));
    for (int32_t code = ASR_E_INVALID_ARGUMENT; code <= ASR_E_UNSUPPORTED_FORMAT; code++) {
        EXPECT(asr_error_name(code, &name), ASR_OK);
        CHECK(name.len > 0);
    }
    EXPECT(asr_error_name(99, &name), ASR_E_INVALID_ARGUMENT);
    CHECK(name.ptr == NULL && name.len == 0);
    EXPECT(asr_error_name(-1, &name), ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_error_name(1, NULL), ASR_E_INVALID_ARGUMENT);
}

static asr_open_args open_args(asr_buf policy, asr_buf signature, const asr_buf *anchor,
                               asr_str floor, const asr_buf *context,
                               struct event_count *events) {
    asr_open_args args;
    memset(&args, 0, sizeof args);
    args.product = S("example-client");
    args.trust_domain = ASR_DOMAIN_PERSONAL_SECRETS;
    args.policy_id = S("example-client");
    args.policy = policy;
    args.signature = signature;
    args.anchors = anchor;
    args.anchor_count = 1;
    args.floor_dir = floor;
    args.harden = 0;
    args.contexts = context;
    args.context_count = 1;
    args.on_event = count_event;
    args.event_context = events;
    return args;
}

static void refused_opens(asr_open_args good) {
    asr_runtime *rt = (asr_runtime *)0x1;
    EXPECT(asr_open(ASR_ABI_MAJOR + 1, 0, &good, &rt), ASR_E_UNSUPPORTED_FORMAT);
    CHECK(rt == NULL);
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR + 1, &good, &rt), ASR_E_UNSUPPORTED_FORMAT);
    /* A wrong version is refused before the arguments are read: a dangling pointer is safe. */
    EXPECT(asr_open(ASR_ABI_MAJOR + 1, 0, (const asr_open_args *)0x10, &rt),
           ASR_E_UNSUPPORTED_FORMAT);
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, NULL, &rt), ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &good, NULL), ASR_E_INVALID_ARGUMENT);

    asr_open_args args = good;
    args.harden = 8;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_E_INVALID_ARGUMENT);
    args = good;
    args.trust_domain = 1000;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_E_INVALID_ARGUMENT);
    args = good;
    args.anchors = NULL;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_E_INVALID_ARGUMENT);
    args = good;
    args.anchor_count = 17;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_E_RESOURCE_LIMIT);
    args = good;
    args.policy.ptr = NULL;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_E_INVALID_ARGUMENT);
    args = good;
    asr_str not_utf8 = {(const char *)keep("\xff\xfe", 2), 2};
    args.product = not_utf8;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_E_INVALID_ARGUMENT);
    args = good;
    args.signature.ptr = NULL;
    args.signature.len = 0;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_E_SIGNATURE_INVALID);
    args = good;
    {
        /* The same policy with one byte changed: its signature no longer matches. */
        uint8_t *copy = keep(good.policy.ptr, good.policy.len);
        copy[good.policy.len - 2] ^= 0x01;
        args.policy.ptr = copy;
    }
    REFUSED(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt));
    CHECK(rt == NULL);
}

static void capabilities(asr_runtime *rt) {
    int32_t status = -5;
    asr_str reason = {"x", 1};
    EXPECT(asr_capability(rt, S("zeroize-on-drop"), &status, &reason), ASR_OK);
    CHECK(status == ASR_CAPABILITY_AVAILABLE);
    EXPECT(asr_capability(rt, S("tpm2"), &status, &reason), ASR_OK);
    CHECK(status == ASR_CAPABILITY_NOT_IMPLEMENTED);
    CHECK(reason.len > 0);
    EXPECT(asr_capability(rt, S("no-such-capability"), &status, &reason),
           ASR_E_INVALID_ARGUMENT);
    CHECK(reason.len == 0);
    EXPECT(asr_capability(rt, S("tpm2"), NULL, &reason), ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_capability(rt, S("tpm2"), &status, NULL), ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_capability((asr_runtime *)0x77, S("tpm2"), &status, &reason),
           ASR_E_HANDLE_INVALID);
}

static int32_t state_of(asr_vault *vault) {
    int32_t state = -9;
    EXPECT(asr_vault_state(vault, &state), ASR_OK);
    return state;
}

static asr_buf passphrase(void) { return BS("correct horse battery staple"); }

static void stored_vault(asr_runtime *rt, const char *work) {
    asr_vault *vault = (asr_vault *)0x1;
    EXPECT(asr_vault_create(rt, sub(0, work, "refused"), S("personal"), passphrase(), NULL, NULL,
                            &vault),
           ASR_E_INVALID_ARGUMENT);
    CHECK(vault == NULL);
    EXPECT(asr_vault_create(rt, sub(0, work, "refused"), S("personal"), passphrase(),
                            fail_callback, NULL, &vault),
           ASR_E_INVALID_STATE);
    CHECK(vault == NULL);

    asr_str dir = sub(1, work, "stored");
    EXPECT(asr_vault_create(rt, dir, S("personal"), passphrase(), keep_recovery, NULL, &vault),
           ASR_OK);
    CHECK(recovery_len > 0);
    REFUSED(asr_vault_create(rt, dir, S("personal"), passphrase(), keep_recovery, NULL,
                             &(asr_vault *){NULL}));
    CHECK(state_of(vault) == ASR_STATE_SEALED);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
    CHECK(state_of(vault) == ASR_STATE_OPERATIONAL);

    asr_object_id id;
    memset(&id, 0xAA, sizeof id);
    EXPECT(asr_vault_store(vault, 0xFFFF, BS("x"), &id), ASR_E_INVALID_ARGUMENT);
    CHECK(id.bytes[0] == 0 && id.bytes[ASR_OBJECT_ID_LEN - 1] == 0);
    EXPECT(asr_vault_store(vault, ASR_CLASS_RECOVERABLE_PASSWORD, BS("hunter2"), &id), ASR_OK);
    EXPECT(asr_vault_store(vault, ASR_CLASS_RECOVERABLE_PASSWORD, BS("x"), NULL),
           ASR_E_INVALID_ARGUMENT);

    asr_handle handle = 99;
    EXPECT(asr_vault_open_stored(vault, NULL, ASR_CLASS_RECOVERABLE_PASSWORD, &handle),
           ASR_E_INVALID_ARGUMENT);
    CHECK(handle == 0);
    const asr_object_id *id_copy = keep(&id, sizeof id);
    EXPECT(asr_vault_open_stored(vault, id_copy, ASR_CLASS_RECOVERABLE_PASSWORD, &handle),
           ASR_OK);

    struct seen seen = {{0}, 0};
    EXPECT(asr_vault_with_plaintext(vault, handle, copy_plaintext, &seen), ASR_OK);
    CHECK(seen.len == 7 && memcmp(seen.data, "hunter2", 7) == 0);
    EXPECT(asr_vault_with_plaintext(vault, handle, fail_callback, NULL), ASR_E_INVALID_STATE);
    EXPECT(asr_vault_with_plaintext(vault, handle, NULL, NULL), ASR_E_INVALID_ARGUMENT);
    int32_t inner = -1;
    EXPECT(asr_vault_with_plaintext(vault, handle, call_asr, &inner), ASR_OK);
    CHECK(inner == ASR_E_INVALID_STATE);
    /* After the callback, ASR can be called again. */
    asr_str name;
    EXPECT(asr_error_name(1, &name), ASR_OK);
    EXPECT(asr_vault_with_plaintext(vault, handle + 1000, copy_plaintext, &seen),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_release(vault, handle), ASR_OK);
    EXPECT(asr_vault_release(vault, handle), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_with_plaintext(vault, handle, copy_plaintext, &seen), ASR_E_HANDLE_INVALID);

    asr_object_id key_id;
    asr_bytes public_key = {(const uint8_t *)0x1, 1, 1};
    EXPECT(asr_vault_new_signing_key(vault, &key_id, NULL), ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_vault_new_signing_key(vault, &key_id, &public_key), ASR_OK);
    CHECK(public_key.len == 2592);
    asr_handle key = 0;
    EXPECT(asr_vault_open_stored(vault, keep(&key_id, sizeof key_id),
                                 ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY, &key),
           ASR_OK);
    asr_bytes signature = {(const uint8_t *)0x1, 1, 1};
    EXPECT(asr_vault_sign(vault, key, BS("message"), 1, &signature), ASR_E_INVALID_ARGUMENT);
    CHECK(bytes_empty(signature));
    EXPECT(asr_vault_sign(vault, key, BS("message"), 0, &signature), ASR_OK);
    CHECK(signature.len == 4627);
    REFUSED(asr_vault_with_plaintext(vault, key, copy_plaintext, &seen));
    EXPECT(asr_bytes_free(&signature), ASR_OK);
    EXPECT(asr_bytes_free(&public_key), ASR_OK);

    /* Calls meant for an unstored vault. */
    asr_bytes ring = {(const uint8_t *)0x1, 1, 1};
    EXPECT(asr_vault_keyring(vault, &ring), ASR_E_INVALID_ARGUMENT);
    CHECK(bytes_empty(ring));
    EXPECT(asr_vault_seal_object(vault, ASR_CLASS_RECOVERABLE_PASSWORD, BS("x"), &id, &ring),
           ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_vault_open_object(vault, BS("x"), ASR_CLASS_RECOVERABLE_PASSWORD, id_copy, &handle),
           ASR_E_INVALID_ARGUMENT);
    asr_bytes a = {NULL, 0, 0}, b = {NULL, 0, 0};
    EXPECT(asr_vault_new_signing_key_object(vault, &id, &a, &b), ASR_E_INVALID_ARGUMENT);

    EXPECT(asr_vault_lock(vault), ASR_OK);
    CHECK(state_of(vault) == ASR_STATE_SEALED);
    EXPECT(asr_vault_unlock(vault, BS("wrong")), ASR_E_AUTHENTICATION_FAILED);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
    EXPECT(asr_vault_close(vault), ASR_OK);
    EXPECT(asr_vault_close(vault), ASR_E_HANDLE_INVALID);
    int32_t state = 7;
    EXPECT(asr_vault_state(vault, &state), ASR_E_HANDLE_INVALID);
    CHECK(state == -1);
    EXPECT(asr_vault_lock(vault), ASR_E_HANDLE_INVALID);

    /* Open again: sealed. Five wrong passphrases quarantine it; the recovery secret unseals it. */
    EXPECT(asr_vault_open(rt, dir, S("personal"), &vault), ASR_OK);
    CHECK(state_of(vault) == ASR_STATE_SEALED);
    for (int i = 0; i < 5; i++) {
        REFUSED(asr_vault_unlock(vault, BS("wrong")));
    }
    CHECK(state_of(vault) == ASR_STATE_QUARANTINED);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_E_INVALID_STATE);
    EXPECT(asr_vault_recover(vault, BS("not the recovery secret")),
           ASR_E_AUTHENTICATION_FAILED);
    EXPECT(asr_vault_recover(vault, B(recovery, recovery_len)), ASR_OK);
    CHECK(state_of(vault) == ASR_STATE_SEALED);
    EXPECT(asr_vault_reset_passphrase(vault, B(recovery, recovery_len), BS("a new passphrase")),
           ASR_OK);
    /* A new recovery secret, from the passphrase: lent to the callback before anything changes,
     * so a failing callback changes nothing. The input is a copy: keep_recovery writes `recovery`
     * during the call, and an input must not change during one. */
    uint8_t *old_recovery = keep(recovery, recovery_len);
    size_t old_len = recovery_len;
    EXPECT(asr_vault_change_recovery_secret(vault, BS("a new passphrase"), NULL, NULL),
           ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_vault_change_recovery_secret(vault, BS("a new passphrase"), fail_callback, NULL),
           ASR_E_INVALID_STATE);
    EXPECT(asr_vault_change_recovery_secret(vault, BS("a new passphrase"), keep_recovery, NULL),
           ASR_OK);
    CHECK(recovery_len == old_len && memcmp(recovery, old_recovery, old_len) != 0);
    EXPECT(asr_vault_reset_passphrase(vault, B(old_recovery, old_len), BS("x")),
           ASR_E_AUTHENTICATION_FAILED);
    /* And from that secret, with a passphrase again. */
    old_recovery = keep(recovery, recovery_len);
    EXPECT(asr_vault_reset_passphrase_and_recovery_secret(vault, B(old_recovery, old_len),
                                                          BS("a new passphrase"), keep_recovery,
                                                          NULL),
           ASR_OK);
    CHECK(recovery_len == old_len && memcmp(recovery, old_recovery, old_len) != 0);
    EXPECT(asr_vault_reset_passphrase(vault, B(old_recovery, old_len), BS("x")),
           ASR_E_AUTHENTICATION_FAILED);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_E_AUTHENTICATION_FAILED);
    EXPECT(asr_vault_unlock(vault, BS("a new passphrase")), ASR_OK);
    EXPECT(asr_vault_open_stored(vault, id_copy, ASR_CLASS_RECOVERABLE_PASSWORD, &handle),
           ASR_OK);
    memset(&seen, 0, sizeof seen);
    EXPECT(asr_vault_with_plaintext(vault, handle, copy_plaintext, &seen), ASR_OK);
    CHECK(seen.len == 7 && memcmp(seen.data, "hunter2", 7) == 0);
    EXPECT(asr_vault_close(vault), ASR_OK);

    REFUSED(asr_vault_open(rt, sub(2, work, "no-such-folder"), S("personal"), &vault));
    CHECK(vault == NULL);
    EXPECT(asr_vault_open(rt, dir, S("personal"), NULL), ASR_E_INVALID_ARGUMENT);
}

/* A child made by fork gets a copy of an open vault. It may not try a passphrase on it:
 * its count of failures would be its own, and so would every other child's. The record in the
 * folder stays as it was, and the vault goes on working in the process that opened it. */
static void forked_child(asr_runtime *rt, const char *work) {
    asr_str dir = sub(5, work, "forked");
    asr_vault *vault = NULL;
    EXPECT(asr_vault_create(rt, dir, S("personal"), passphrase(), keep_recovery, NULL, &vault),
           ASR_OK);
    char record[4200];
    snprintf(record, sizeof record, "%s/state", path_buf[5]);
    asr_buf before = read_file(record);
    fflush(NULL);
    for (int i = 0; i < 8; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            /* The right passphrase in the last child, a guess in the others. */
            int32_t rc = asr_vault_unlock(vault, i == 7 ? passphrase() : BS("a guess"));
            _exit(rc == ASR_E_INVALID_STATE ? 0 : 1);
        }
        int status = -1;
        CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    asr_buf after = read_file(record);
    CHECK(before.len == after.len && memcmp(before.ptr, after.ptr, before.len) == 0);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
    EXPECT(asr_vault_close(vault), ASR_OK);
}

/* asr_open hardens the process before it opens the policy floor, whose lock another process
 * can hold: a floor it cannot open leaves the process hardened all the same. In a child, so that this
 * program can still be debugged. */
static void hardened_before_the_floor(asr_open_args args, const char *work) {
#ifdef __linux__
    args.floor_dir = sub(6, work, "no-such-floor");
    args.harden = ASR_HARDEN_SUPPRESS_CORE_DUMPS | ASR_HARDEN_PROTECT_FROM_DEBUGGERS;
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        asr_runtime *rt = NULL;
        int before = prctl(PR_GET_DUMPABLE);
        int32_t rc = asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt);
        _exit(before == 1 && rc == ASR_E_INVALID_STATE && prctl(PR_GET_DUMPABLE) == 0 ? 0 : 1);
    }
    int status = -1;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
#else
    (void)args;
    (void)work;
#endif
}

static void unstored_vault(asr_runtime *rt) {
    asr_bytes first = {NULL, 0, 0};
    asr_vault *vault = NULL;
    EXPECT(asr_vault_create_unstored(rt, S("personal"), passphrase(), NULL, NULL, &first, &vault),
           ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_vault_create_unstored(rt, S("personal"), passphrase(), fail_callback, NULL,
                                     &first, &vault),
           ASR_E_INVALID_STATE);
    CHECK(bytes_empty(first) && vault == NULL);
    EXPECT(asr_vault_create_unstored(rt, S("personal"), passphrase(), keep_recovery, NULL,
                                     &first, &vault),
           ASR_OK);
    CHECK(first.len > 0);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);

    asr_bytes object = {NULL, 0, 0};
    asr_object_id object_id, key_id;
    memset(&object_id, 0xAA, sizeof object_id);
    EXPECT(asr_vault_seal_object(vault, 0xFFFF, BS("x"), &object_id, &object),
           ASR_E_INVALID_ARGUMENT);
    CHECK(object_id.bytes[0] == 0 && object_id.bytes[ASR_OBJECT_ID_LEN - 1] == 0);
    EXPECT(asr_vault_seal_object(vault, ASR_CLASS_RECOVERABLE_PASSWORD, BS("x"), NULL, &object),
           ASR_E_INVALID_ARGUMENT);
    CHECK(bytes_empty(object));
    EXPECT(asr_vault_seal_object(vault, ASR_CLASS_RECOVERABLE_PASSWORD, BS("hunter2"), &object_id,
                                 &object),
           ASR_OK);
    asr_bytes key_object = {NULL, 0, 0}, public_key = {NULL, 0, 0};
    EXPECT(asr_vault_new_signing_key_object(vault, NULL, &key_object, &public_key),
           ASR_E_INVALID_ARGUMENT);
    CHECK(bytes_empty(key_object) && bytes_empty(public_key));
    EXPECT(asr_vault_new_signing_key_object(vault, &key_id, &key_object, &public_key), ASR_OK);
    CHECK(public_key.len == 2592);
    asr_bytes ring = {NULL, 0, 0};
    EXPECT(asr_vault_keyring(vault, &ring), ASR_OK);

    /* Calls meant for a stored vault. */
    asr_object_id id;
    EXPECT(asr_vault_store(vault, ASR_CLASS_RECOVERABLE_PASSWORD, BS("x"), &id),
           ASR_E_INVALID_ARGUMENT);
    asr_handle handle = 0;
    EXPECT(asr_vault_open_stored(vault, &id, ASR_CLASS_RECOVERABLE_PASSWORD, &handle),
           ASR_E_INVALID_ARGUMENT);
    asr_bytes pk = {NULL, 0, 0};
    EXPECT(asr_vault_new_signing_key(vault, &id, &pk), ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_vault_close(vault), ASR_OK);

    /* Open from the keyring, as bytes the caller kept: copied into a block of their length. */
    asr_buf ring_copy = B(ring.ptr, ring.len);
    asr_buf object_copy = B(object.ptr, object.len);
    asr_buf key_copy = B(key_object.ptr, key_object.len);
    const asr_object_id *object_expected = keep(&object_id, sizeof object_id);
    const asr_object_id *key_expected = keep(&key_id, sizeof key_id);
    EXPECT(asr_vault_open_keyring(rt, S("personal"), ring_copy, &vault), ASR_OK);
    CHECK(state_of(vault) == ASR_STATE_SEALED);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
    EXPECT(asr_vault_open_object(vault, object_copy, ASR_CLASS_RECOVERABLE_PASSWORD,
                                 object_expected, &handle),
           ASR_OK);
    struct seen seen = {{0}, 0};
    EXPECT(asr_vault_with_plaintext(vault, handle, copy_plaintext, &seen), ASR_OK);
    CHECK(seen.len == 7 && memcmp(seen.data, "hunter2", 7) == 0);
    /* A damaged object, and one opened as the wrong class, are refused. */
    {
        uint8_t *bad = keep(object.ptr, object.len);
        bad[object.len - 1] ^= 0x01;
        asr_buf damaged = {bad, object.len};
        REFUSED(asr_vault_open_object(vault, damaged, ASR_CLASS_RECOVERABLE_PASSWORD,
                                      object_expected, &handle));
        CHECK(handle == 0);
    }
    REFUSED(asr_vault_open_object(vault, object_copy, ASR_CLASS_TOTP_SEED, object_expected,
                                  &handle));
    asr_buf null_len = {NULL, 5};
    EXPECT(asr_vault_open_object(vault, null_len, ASR_CLASS_RECOVERABLE_PASSWORD, object_expected,
                                 &handle),
           ASR_E_INVALID_ARGUMENT);
    asr_buf empty = {NULL, 0};
    REFUSED(asr_vault_open_object(vault, empty, ASR_CLASS_RECOVERABLE_PASSWORD, object_expected,
                                  &handle));
    REFUSED(asr_vault_open_keyring(rt, S("personal"), BS("not a keyring"), &vault));

    EXPECT(asr_vault_open_keyring(rt, S("personal"), ring_copy, &vault), ASR_OK);
    asr_handle key = 0;
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
    EXPECT(asr_vault_open_object(vault, key_copy, ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY,
                                 key_expected, &key),
           ASR_OK);
    asr_bytes signature = {NULL, 0, 0};
    EXPECT(asr_vault_sign(vault, key, BS("message"), 0, &signature), ASR_OK);
    CHECK(signature.len == 4627);
    EXPECT(asr_vault_sign(vault, key, BS("message"), 0, NULL), ASR_E_INVALID_ARGUMENT);
    /* A stale copy of a freed buffer frees nothing, even once the allocator gives its address to
     * a new buffer of the same length. Reading the new one afterwards is
     * checked by AddressSanitizer. */
    asr_bytes stale = signature;
    EXPECT(asr_bytes_free(&signature), ASR_OK);
    EXPECT(asr_vault_sign(vault, key, BS("message"), 0, &signature), ASR_OK);
    CHECK(signature.id != stale.id);
    EXPECT(asr_bytes_free(&stale), ASR_E_HANDLE_INVALID);
    CHECK(signature.len == 4627);
    (void)B(signature.ptr, signature.len);
    EXPECT(asr_vault_close(vault), ASR_OK);

    /* Output buffers: freed once, by the exact pointer, length and number. */
    asr_bytes copy = signature;
    EXPECT(asr_bytes_free(&signature), ASR_OK);
    CHECK(bytes_empty(signature));
    EXPECT(asr_bytes_free(&copy), ASR_E_HANDLE_INVALID);
    asr_bytes short_pair = {object.ptr, object.len - 1, object.id};
    EXPECT(asr_bytes_free(&short_pair), ASR_E_HANDLE_INVALID);
    uint8_t mine[8] = {0};
    /* A foreign pointer is refused even with a live buffer's number. */
    asr_bytes foreign = {mine, sizeof mine, object.id};
    EXPECT(asr_bytes_free(&foreign), ASR_E_HANDLE_INVALID);
    CHECK(foreign.ptr == mine);
    asr_bytes nothing = {NULL, 0, 0};
    EXPECT(asr_bytes_free(&nothing), ASR_OK);
    EXPECT(asr_bytes_free(NULL), ASR_E_INVALID_ARGUMENT);
    EXPECT(asr_bytes_free(&first), ASR_OK);
    EXPECT(asr_bytes_free(&ring), ASR_OK);
    EXPECT(asr_bytes_free(&object), ASR_OK);
    EXPECT(asr_bytes_free(&key_object), ASR_OK);
    EXPECT(asr_bytes_free(&public_key), ASR_OK);
}

/* An object opens only under the id ASR gave for it: another object of the same class and
 * vault is refused, with one event, no handle, and the policy's answer (this profile seals). */
static void unstored_object_ids(asr_runtime *rt, const struct event_count *events) {
    asr_bytes ring = {NULL, 0, 0};
    asr_vault *vault = NULL;
    EXPECT(asr_vault_create_unstored(rt, S("personal"), passphrase(), keep_recovery, NULL, &ring,
                                     &vault),
           ASR_OK);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
    asr_object_id ids[4];
    asr_bytes objects[4] = {{NULL, 0, 0}, {NULL, 0, 0}, {NULL, 0, 0}, {NULL, 0, 0}};
    const uint16_t classes[4] = {
        ASR_CLASS_RECOVERABLE_PASSWORD, ASR_CLASS_RECOVERABLE_PASSWORD,
        ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY, ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY};
    EXPECT(asr_vault_seal_object(vault, classes[0], BS("first"), &ids[0], &objects[0]), ASR_OK);
    EXPECT(asr_vault_seal_object(vault, classes[1], BS("second"), &ids[1], &objects[1]), ASR_OK);
    for (int i = 2; i < 4; i++) {
        asr_bytes public_key = {NULL, 0, 0};
        EXPECT(asr_vault_new_signing_key_object(vault, &ids[i], &objects[i], &public_key), ASR_OK);
        EXPECT(asr_bytes_free(&public_key), ASR_OK);
    }
    for (int i = 0; i < 4; i++) {
        asr_buf object = {objects[i].ptr, objects[i].len};
        /* The other object of the same class: 0 and 1, 2 and 3. */
        const asr_object_id *other = &ids[i ^ 1];
        CHECK(memcmp(&ids[i], other, sizeof ids[i]) != 0);
        asr_handle handle = 9;
        EXPECT(asr_vault_open_object(vault, object, classes[i], NULL, &handle),
               ASR_E_INVALID_ARGUMENT);
        CHECK(handle == 0);
        handle = 9;
        int before = events->integrity;
        EXPECT(asr_vault_open_object(vault, object, classes[i], other, &handle),
               ASR_E_INTEGRITY_FAILURE);
        CHECK(handle == 0);
        CHECK(events->integrity == before + 1);
        CHECK(state_of(vault) == ASR_STATE_SEALED);
        EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
        EXPECT(asr_vault_open_object(vault, object, classes[i], &ids[i], &handle), ASR_OK);
        CHECK(handle != 0);
    }
    EXPECT(asr_vault_close(vault), ASR_OK);
    for (int i = 0; i < 4; i++) {
        EXPECT(asr_bytes_free(&objects[i]), ASR_OK);
    }
    EXPECT(asr_bytes_free(&ring), ASR_OK);
}

static void forged_objects(void) {
    asr_vault *forged = (asr_vault *)(uintptr_t)0x4141414141u;
    int32_t state;
    asr_bytes bytes;
    asr_handle handle;
    asr_object_id id;
    memset(&id, 0, sizeof id);
    EXPECT(asr_vault_state(forged, &state), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_state(NULL, &state), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_unlock(forged, passphrase()), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_lock(forged), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_recover(forged, BS("x")), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_reset_passphrase(forged, BS("x"), BS("y")), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_change_recovery_secret(forged, BS("x"), keep_recovery, NULL),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_reset_passphrase_and_recovery_secret(forged, BS("x"), BS("y"), keep_recovery,
                                                          NULL),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_keyring(forged, &bytes), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_store(forged, ASR_CLASS_RECOVERABLE_PASSWORD, BS("x"), &id),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_seal_object(forged, ASR_CLASS_RECOVERABLE_PASSWORD, BS("x"), &id, &bytes),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_open_stored(forged, &id, ASR_CLASS_RECOVERABLE_PASSWORD, &handle),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_open_object(forged, BS("x"), ASR_CLASS_RECOVERABLE_PASSWORD, &id, &handle),
           ASR_E_HANDLE_INVALID);
    asr_bytes b2;
    EXPECT(asr_vault_new_signing_key(forged, &id, &bytes), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_new_signing_key_object(forged, &id, &bytes, &b2), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_with_plaintext(forged, 1, copy_plaintext, NULL), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_release(forged, 1), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_sign(forged, 1, BS("m"), 0, &bytes), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_close(forged), ASR_E_HANDLE_INVALID);
    EXPECT(asr_close((asr_runtime *)forged), ASR_E_HANDLE_INVALID);
    asr_vault *out;
    EXPECT(asr_vault_open((asr_runtime *)forged, S("/nowhere"), S("personal"), &out),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_open_keyring((asr_runtime *)forged, S("personal"), BS("x"), &out),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_create((asr_runtime *)forged, S("/nowhere"), S("personal"), passphrase(),
                            keep_recovery, NULL, &out),
           ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_create_unstored((asr_runtime *)forged, S("personal"), passphrase(),
                                     keep_recovery, NULL, &bytes, &out),
           ASR_E_HANDLE_INVALID);
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s POLICY SIGNATURE ANCHOR WORKDIR\n", argv[0]);
        return 2;
    }
    const char *work = argv[4];
    asr_buf policy = read_file(argv[1]);
    asr_buf signature = read_file(argv[2]);
    asr_buf anchor = read_file(argv[3]);
    const asr_buf *anchors = keep(&anchor, sizeof anchor);
    asr_buf context = BS("asr-ffi-c-test/sign");
    const asr_buf *contexts = keep(&context, sizeof context);
    struct event_count events = {0, 0, 0};

    error_names();

    asr_str floor = sub(3, work, "floor");
    EXPECT(asr_floor_create(floor, S("example-client"), S("example-client")), ASR_OK);
    REFUSED(asr_floor_create(floor, S("example-client"), S("example-client")));
    asr_str bad = {(const char *)keep("\xc3\x28", 2), 2};
    EXPECT(asr_floor_create(sub(4, work, "floor2"), bad, S("example-client")),
           ASR_E_INVALID_ARGUMENT);
    asr_str null_str = {NULL, 3};
    EXPECT(asr_floor_create(null_str, S("example-client"), S("example-client")),
           ASR_E_INVALID_ARGUMENT);

    asr_open_args args = open_args(policy, signature, anchors, floor, contexts, &events);
    refused_opens(args);
    hardened_before_the_floor(args, work);

    asr_runtime *rt = NULL;
    EXPECT(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &rt), ASR_OK);
    if (rt == NULL) {
        fprintf(stderr, "asr_open failed; nothing more to test\n");
        return 1;
    }
    capabilities(rt);
    stored_vault(rt, work);
    forked_child(rt, work);
    unstored_vault(rt);
    unstored_object_ids(rt, &events);
    forged_objects();

    /* A vault outlives its runtime's close; the runtime does not. */
    asr_bytes ring = {NULL, 0, 0};
    asr_vault *vault = NULL;
    EXPECT(asr_vault_create_unstored(rt, S("personal"), passphrase(), keep_recovery, NULL, &ring,
                                     &vault),
           ASR_OK);
    EXPECT(asr_close(rt), ASR_OK);
    EXPECT(asr_close(rt), ASR_E_HANDLE_INVALID);
    int32_t status;
    asr_str reason;
    EXPECT(asr_capability(rt, S("tpm2"), &status, &reason), ASR_E_HANDLE_INVALID);
    EXPECT(asr_vault_unlock(vault, passphrase()), ASR_OK);
    CHECK(state_of(vault) == ASR_STATE_OPERATIONAL);
    EXPECT(asr_vault_close(vault), ASR_OK);
    EXPECT(asr_bytes_free(&ring), ASR_OK);

    CHECK(events.all > 0);
    CHECK(events.malformed == 0);

    for (size_t i = 0; i < nheld; i++) {
        free(held[i]);
    }
    if (failures != 0) {
        fprintf(stderr, "asr_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("asr_test: every check passed (%d events)\n", events.all);
    return 0;
}
