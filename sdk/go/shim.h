/* SPDX-FileCopyrightText: 2026 UCS Labs Limited */
/* SPDX-License-Identifier: MIT */

/* What the Go kit has in C. Go code here never makes a C pointer of its own.
 *
 * ASR's objects are numbers in a pointer's place. Go's runtime takes such a number for a bad pointer, so Go
 * holds them as uintptr_t, and this turns them back. */
#ifndef ASR_GO_SHIM_H
#define ASR_GO_SHIM_H

#include "asr.h"

/* Locked pages outside Go's memory, left out of core dumps and wiped before they are given back.
 * NULL if there are none, or if they cannot be locked. */
uint8_t *asrgo_alloc(size_t len);
void asrgo_free(uint8_t *at, size_t len);
void asrgo_wipe(uint8_t *at, size_t len);
void asrgo_copy(uint8_t *to, const uint8_t *from, size_t len);
/* read(2) and write(2) of one piece: the count, or minus errno. */
int64_t asrgo_read(int fd, uint8_t *at, size_t from, size_t len);
int64_t asrgo_write(int fd, const uint8_t *at, size_t from, size_t len);
/* Whether the byte at `from` is `byte`. */
int asrgo_is(const uint8_t *at, size_t from, uint8_t byte);
/* End the program: a Go callback left in a way that would unwind through ASR. */
void asrgo_abort(const char *why);

/* asr_open_args with copies in C's memory of the lists that it points to. */
typedef struct asrgo_open {
    asr_open_args args;
    asr_buf anchors[16];
    asr_buf contexts[16];
} asrgo_open;
asrgo_open *asrgo_open_new(asr_buf product, uint32_t domain, asr_buf policy_id, asr_buf policy,
                           asr_buf signature, asr_buf floor_dir, uint32_t harden, uintptr_t events);
/* 0, or -1 if there is no room: ASR takes 16 of each. */
int asrgo_open_anchor(asrgo_open *open, asr_buf anchor);
int asrgo_open_context(asrgo_open *open, asr_buf context);
int32_t asrgo_open_run(const asrgo_open *open, uintptr_t *out);
void asrgo_open_free(asrgo_open *open);

int32_t asrgo_floor_create(asr_buf dir, asr_buf product, asr_buf policy_id);
int32_t asrgo_capability(uintptr_t runtime, asr_buf name, int32_t *status, asr_str *reason);
int32_t asrgo_close(uintptr_t runtime);

/* `lend` names a Go function that is lent the secret. */
int32_t asrgo_vault_create(uintptr_t runtime, asr_buf dir, asr_buf vault, asr_buf passphrase, uintptr_t lend,
                           uintptr_t *out);
int32_t asrgo_vault_open(uintptr_t runtime, asr_buf dir, asr_buf vault, uintptr_t *out);
int32_t asrgo_vault_create_unstored(uintptr_t runtime, asr_buf vault, asr_buf passphrase, uintptr_t lend,
                                    asr_bytes *keyring, uintptr_t *out);
int32_t asrgo_vault_open_keyring(uintptr_t runtime, asr_buf vault, asr_buf keyring, uintptr_t *out);

int32_t asrgo_vault_store(uintptr_t vault, uint16_t secret_class, asr_buf plaintext, asr_object_id *out);
int32_t asrgo_vault_open_stored(uintptr_t vault, asr_object_id object, uint16_t secret_class, asr_handle *out);
int32_t asrgo_vault_new_signing_key(uintptr_t vault, asr_object_id *object, asr_bytes *public_key);
int32_t asrgo_vault_keyring(uintptr_t vault, asr_bytes *out);
int32_t asrgo_vault_seal_object(uintptr_t vault, uint16_t secret_class, asr_buf plaintext, asr_object_id *id,
                                asr_bytes *out);
int32_t asrgo_vault_open_object(uintptr_t vault, asr_buf object, uint16_t secret_class, asr_object_id expected,
                                asr_handle *out);
int32_t asrgo_vault_new_signing_key_object(uintptr_t vault, asr_object_id *id, asr_bytes *object,
                                           asr_bytes *public_key);
int32_t asrgo_vault_state(uintptr_t vault, int32_t *out);
int32_t asrgo_vault_unlock(uintptr_t vault, asr_buf passphrase);
int32_t asrgo_vault_lock(uintptr_t vault);
int32_t asrgo_vault_recover(uintptr_t vault, asr_buf recovery_secret);
int32_t asrgo_vault_reset_passphrase(uintptr_t vault, asr_buf recovery_secret, asr_buf new_passphrase);
int32_t asrgo_vault_reset_both(uintptr_t vault, asr_buf recovery_secret, asr_buf new_passphrase, uintptr_t lend);
int32_t asrgo_vault_change_recovery_secret(uintptr_t vault, asr_buf passphrase, uintptr_t lend);
int32_t asrgo_vault_with_plaintext(uintptr_t vault, asr_handle handle, uintptr_t lend);
int32_t asrgo_vault_release(uintptr_t vault, asr_handle handle);
int32_t asrgo_vault_sign(uintptr_t vault, asr_handle handle, asr_buf message, uint32_t context, asr_bytes *out);
int32_t asrgo_vault_close(uintptr_t vault);

#endif
