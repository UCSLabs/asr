/* SPDX-FileCopyrightText: 2026 UCS Labs Limited */
/* SPDX-License-Identifier: MIT */

/*
 * A libFuzzer harness for ASR's keyring and object parsers, driven through the C ABI and linked
 * to the static library. The Rust targets keyring_open and
 * object_open fuzz the same parsers from Rust; this one also exercises the C ABI's own input
 * checks and buffer handling under AddressSanitizer. run.sh builds and runs it.
 *
 * The first byte of an input picks the parser: even for a keyring (asr_vault_open_keyring), odd
 * for an object (asr_vault_open_object, into an unlocked unstored vault). The rest is the input.
 * The setup reads FIXTURES (from run.sh) and makes a vault once, at start.
 */
#include "asr.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static asr_runtime *runtime;
static asr_vault *vault;

static void die(const char *what, int32_t code) {
    fprintf(stderr, "asr_fuzz: %s failed with %d\n", what, (int)code);
    abort();
}

static asr_buf read_file(const char *dir, const char *name) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        perror(path);
        abort();
    }
    static uint8_t data[3][1 << 20];
    static int next;
    uint8_t *into = data[next++ % 3];
    size_t n = fread(into, 1, sizeof data[0], f);
    fclose(f);
    asr_buf b = {into, n};
    return b;
}

static asr_str str(const char *s) {
    asr_str r = {s, strlen(s)};
    return r;
}

static int32_t ignore_secret(void *context, const uint8_t *secret, size_t len) {
    (void)context;
    (void)secret;
    (void)len;
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    const char *fixtures = getenv("ASR_FUZZ_FIXTURES");
    if (fixtures == NULL) {
        fprintf(stderr, "asr_fuzz: set ASR_FUZZ_FIXTURES to run.sh's fixtures folder\n");
        abort();
    }
    static char floor[4096];
    snprintf(floor, sizeof floor, "%s/floor", fixtures);
    asr_buf policy = read_file(fixtures, "policy.toml");
    asr_buf signature = read_file(fixtures, "policy.sig");
    asr_buf anchor = read_file(fixtures, "anchor.bin");
    int32_t rc = asr_floor_create(str(floor), str("example-client"), str("example-client"));
    (void)rc; /* It exists already after the first run; asr_open checks it either way. */

    asr_open_args args;
    memset(&args, 0, sizeof args);
    args.product = str("example-client");
    args.trust_domain = ASR_DOMAIN_PERSONAL_SECRETS;
    args.policy_id = str("example-client");
    args.policy = policy;
    args.signature = signature;
    args.anchors = &anchor;
    args.anchor_count = 1;
    args.floor_dir = str(floor);
    if ((rc = asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &runtime)) != ASR_OK) {
        die("asr_open", rc);
    }
    static const uint8_t pass[] = "fuzzing passphrase";
    asr_buf passphrase = {pass, sizeof pass - 1};
    asr_bytes ring = {NULL, 0, 0};
    rc = asr_vault_create_unstored(runtime, str("personal"), passphrase, ignore_secret, NULL,
                                   &ring, &vault);
    if (rc != ASR_OK) {
        die("asr_vault_create_unstored", rc);
    }
    if ((rc = asr_vault_unlock(vault, passphrase)) != ASR_OK) {
        die("asr_vault_unlock", rc);
    }
    asr_bytes_free(&ring);
    return 0;
}

/* ASR catches a Rust panic at the boundary, returns ASR_E_INVALID_STATE and fails the object it
 * was called on; libFuzzer would see nothing, and every later input would be refused before it
 * reached a parser. So after each input, a failed runtime or vault ends the run as a crash, on the
 * input that caused it. Neither call below fails on a live object. */
static void still_live(void) {
    int32_t state = -1;
    int32_t rc = asr_vault_state(vault, &state);
    if (rc != ASR_OK) {
        die("the vault (a panic in ASR?)", rc);
    }
    int32_t status = -1;
    asr_str reason = {NULL, 0};
    rc = asr_capability(runtime, str("secret-memory"), &status, &reason);
    if (rc != ASR_OK) {
        die("the runtime (a panic in ASR?)", rc);
    }
}

/* The object id at its place in an object's header: 10 fixed bytes, then the product, the vault and
 * the policy, each a length byte and that many bytes. Left as it is if `data` is too short. */
static void claimed_id(const uint8_t *data, size_t len, asr_object_id *id) {
    size_t at = 10;
    for (int i = 0; i < 3; i++) {
        if (at >= len) {
            return;
        }
        at += (size_t)1 + data[at];
    }
    if (at <= len && len - at >= sizeof id->bytes) {
        memcpy(id->bytes, data + at, sizeof id->bytes);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }
    /* A copy of exactly the input's length, so a read past its end is reported. */
    size_t len = size - 1;
    uint8_t *input = malloc(len == 0 ? 1 : len);
    if (input == NULL) {
        return 0;
    }
    memcpy(input, data + 1, len);
    asr_buf buf = {len == 0 ? NULL : input, len};
    if (data[0] % 2 == 0) {
        asr_vault *opened = NULL;
        if (asr_vault_open_keyring(runtime, str("personal"), buf, &opened) == ASR_OK) {
            /* A close runs under no object, so still_live cannot see a panic in it; a vault just
             * opened fails to close for no other reason. */
            int32_t rc = asr_vault_close(opened);
            if (rc != ASR_OK) {
                die("closing a vault opened from the input (a panic in ASR?)", rc);
            }
        }
    } else {
        uint16_t class = (uint16_t)(data[0] >> 1) & 0x7F;
        /* The id the object itself claims, so an input that parses gets past the id check to the
         * decryption. A product never does this: it takes the id it kept (asr.h). */
        asr_object_id claimed;
        memset(&claimed, 0, sizeof claimed);
        claimed_id(input, len, &claimed);
        asr_handle handle = 0;
        if (asr_vault_open_object(vault, buf, class, &claimed, &handle) == ASR_OK) {
            asr_vault_release(vault, handle);
        }
    }
    free(input);
    still_live();
    return 0;
}
