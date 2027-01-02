/* SPDX-FileCopyrightText: 2026 UCS Labs Limited */
/* SPDX-License-Identifier: MIT */

/* See shim.h. */
#define _GNU_SOURCE
#include "shim.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Go's side (callbacks.go), by the types that cgo gives it. */
extern int32_t asrgoLend(uintptr_t lend, uint8_t *secret, size_t len);
extern void asrgoEvent(uintptr_t events, asr_event *event);

static int32_t lend_secret(void *context, const uint8_t *secret, size_t len) {
    return asrgoLend((uintptr_t)context, (uint8_t *)secret, len);
}

static void tell_event(void *context, const asr_event *event) {
    asrgoEvent((uintptr_t)context, (asr_event *)event);
}

uint8_t *asrgo_alloc(size_t len) {
    void *at = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (at == MAP_FAILED) {
        return NULL;
    }
    if (mlock(at, len) != 0 || madvise(at, len, MADV_DONTDUMP) != 0) {
        munmap(at, len);
        return NULL;
    }
    return at;
}

void asrgo_free(uint8_t *at, size_t len) {
    explicit_bzero(at, len);
    munmap(at, len);
}

void asrgo_wipe(uint8_t *at, size_t len) { explicit_bzero(at, len); }

void asrgo_copy(uint8_t *to, const uint8_t *from, size_t len) { memcpy(to, from, len); }

int64_t asrgo_read(int fd, uint8_t *at, size_t from, size_t len) {
    ssize_t n = read(fd, at + from, len);
    return n < 0 ? -(int64_t)errno : n;
}

int64_t asrgo_write(int fd, const uint8_t *at, size_t from, size_t len) {
    ssize_t n = write(fd, at + from, len);
    return n < 0 ? -(int64_t)errno : n;
}

int asrgo_is(const uint8_t *at, size_t from, uint8_t byte) { return at[from] == byte; }

void asrgo_abort(const char *why) {
    fprintf(stderr, "asr: %s\n", why);
    abort();
}

static asr_str text(asr_buf b) {
    asr_str s = {(const char *)b.ptr, b.len};
    return s;
}

static asr_runtime *rt(uintptr_t runtime) { return (asr_runtime *)runtime; }
static asr_vault *vt(uintptr_t vault) { return (asr_vault *)vault; }

asrgo_open *asrgo_open_new(asr_buf product, uint32_t domain, asr_buf policy_id, asr_buf policy,
                           asr_buf signature, asr_buf floor_dir, uint32_t harden, uintptr_t events) {
    asrgo_open *open = calloc(1, sizeof *open);
    if (open == NULL) {
        return NULL;
    }
    open->args.product = text(product);
    open->args.trust_domain = domain;
    open->args.policy_id = text(policy_id);
    open->args.policy = policy;
    open->args.signature = signature;
    open->args.anchors = open->anchors;
    open->args.floor_dir = text(floor_dir);
    open->args.harden = harden;
    open->args.contexts = open->contexts;
    if (events != 0) {
        open->args.on_event = tell_event;
        open->args.event_context = (void *)events;
    }
    return open;
}

int asrgo_open_anchor(asrgo_open *open, asr_buf anchor) {
    if (open->args.anchor_count == sizeof open->anchors / sizeof open->anchors[0]) {
        return -1;
    }
    open->anchors[open->args.anchor_count++] = anchor;
    return 0;
}

int asrgo_open_context(asrgo_open *open, asr_buf context) {
    if (open->args.context_count == sizeof open->contexts / sizeof open->contexts[0]) {
        return -1;
    }
    open->contexts[open->args.context_count++] = context;
    return 0;
}

int32_t asrgo_open_run(const asrgo_open *open, uintptr_t *out) {
    asr_runtime *runtime = NULL;
    int32_t code = asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &open->args, &runtime);
    *out = (uintptr_t)runtime;
    return code;
}

void asrgo_open_free(asrgo_open *open) { free(open); }

int32_t asrgo_floor_create(asr_buf dir, asr_buf product, asr_buf policy_id) {
    return asr_floor_create(text(dir), text(product), text(policy_id));
}

int32_t asrgo_capability(uintptr_t runtime, asr_buf name, int32_t *status, asr_str *reason) {
    return asr_capability(rt(runtime), text(name), status, reason);
}

int32_t asrgo_close(uintptr_t runtime) { return asr_close(rt(runtime)); }

int32_t asrgo_vault_create(uintptr_t runtime, asr_buf dir, asr_buf vault, asr_buf passphrase, uintptr_t lend,
                           uintptr_t *out) {
    asr_vault *made = NULL;
    int32_t code =
        asr_vault_create(rt(runtime), text(dir), text(vault), passphrase, lend_secret, (void *)lend, &made);
    *out = (uintptr_t)made;
    return code;
}

int32_t asrgo_vault_open(uintptr_t runtime, asr_buf dir, asr_buf vault, uintptr_t *out) {
    asr_vault *made = NULL;
    int32_t code = asr_vault_open(rt(runtime), text(dir), text(vault), &made);
    *out = (uintptr_t)made;
    return code;
}

int32_t asrgo_vault_create_unstored(uintptr_t runtime, asr_buf vault, asr_buf passphrase, uintptr_t lend,
                                    asr_bytes *keyring, uintptr_t *out) {
    asr_vault *made = NULL;
    int32_t code = asr_vault_create_unstored(rt(runtime), text(vault), passphrase, lend_secret, (void *)lend,
                                             keyring, &made);
    *out = (uintptr_t)made;
    return code;
}

int32_t asrgo_vault_open_keyring(uintptr_t runtime, asr_buf vault, asr_buf keyring, uintptr_t *out) {
    asr_vault *made = NULL;
    int32_t code = asr_vault_open_keyring(rt(runtime), text(vault), keyring, &made);
    *out = (uintptr_t)made;
    return code;
}

int32_t asrgo_vault_store(uintptr_t vault, uint16_t secret_class, asr_buf plaintext, asr_object_id *out) {
    return asr_vault_store(vt(vault), secret_class, plaintext, out);
}

int32_t asrgo_vault_open_stored(uintptr_t vault, asr_object_id object, uint16_t secret_class, asr_handle *out) {
    return asr_vault_open_stored(vt(vault), &object, secret_class, out);
}

int32_t asrgo_vault_new_signing_key(uintptr_t vault, asr_object_id *object, asr_bytes *public_key) {
    return asr_vault_new_signing_key(vt(vault), object, public_key);
}

int32_t asrgo_vault_keyring(uintptr_t vault, asr_bytes *out) { return asr_vault_keyring(vt(vault), out); }

int32_t asrgo_vault_seal_object(uintptr_t vault, uint16_t secret_class, asr_buf plaintext, asr_object_id *id,
                                asr_bytes *out) {
    return asr_vault_seal_object(vt(vault), secret_class, plaintext, id, out);
}

int32_t asrgo_vault_open_object(uintptr_t vault, asr_buf object, uint16_t secret_class, asr_object_id expected,
                                asr_handle *out) {
    return asr_vault_open_object(vt(vault), object, secret_class, &expected, out);
}

int32_t asrgo_vault_new_signing_key_object(uintptr_t vault, asr_object_id *id, asr_bytes *object,
                                           asr_bytes *public_key) {
    return asr_vault_new_signing_key_object(vt(vault), id, object, public_key);
}

int32_t asrgo_vault_state(uintptr_t vault, int32_t *out) { return asr_vault_state(vt(vault), out); }

int32_t asrgo_vault_unlock(uintptr_t vault, asr_buf passphrase) { return asr_vault_unlock(vt(vault), passphrase); }

int32_t asrgo_vault_lock(uintptr_t vault) { return asr_vault_lock(vt(vault)); }

int32_t asrgo_vault_recover(uintptr_t vault, asr_buf recovery_secret) {
    return asr_vault_recover(vt(vault), recovery_secret);
}

int32_t asrgo_vault_reset_passphrase(uintptr_t vault, asr_buf recovery_secret, asr_buf new_passphrase) {
    return asr_vault_reset_passphrase(vt(vault), recovery_secret, new_passphrase);
}

int32_t asrgo_vault_reset_both(uintptr_t vault, asr_buf recovery_secret, asr_buf new_passphrase, uintptr_t lend) {
    return asr_vault_reset_passphrase_and_recovery_secret(vt(vault), recovery_secret, new_passphrase, lend_secret,
                                                          (void *)lend);
}

int32_t asrgo_vault_change_recovery_secret(uintptr_t vault, asr_buf passphrase, uintptr_t lend) {
    return asr_vault_change_recovery_secret(vt(vault), passphrase, lend_secret, (void *)lend);
}

int32_t asrgo_vault_with_plaintext(uintptr_t vault, asr_handle handle, uintptr_t lend) {
    return asr_vault_with_plaintext(vt(vault), handle, lend_secret, (void *)lend);
}

int32_t asrgo_vault_release(uintptr_t vault, asr_handle handle) { return asr_vault_release(vt(vault), handle); }

int32_t asrgo_vault_sign(uintptr_t vault, asr_handle handle, asr_buf message, uint32_t context, asr_bytes *out) {
    return asr_vault_sign(vt(vault), handle, message, context, out);
}

int32_t asrgo_vault_close(uintptr_t vault) { return asr_vault_close(vt(vault)); }
