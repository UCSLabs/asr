// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

//go:build linux && amd64

package asr

// #include "shim.h"
import "C"

import "runtime"

// State is a vault's state.
type State int32

// The states.
const (
	Uninitialised  State = C.ASR_STATE_UNINITIALISED
	Initialising   State = C.ASR_STATE_INITIALISING
	Sealed         State = C.ASR_STATE_SEALED
	Authenticating State = C.ASR_STATE_AUTHENTICATING
	Operational    State = C.ASR_STATE_OPERATIONAL
	Quarantined    State = C.ASR_STATE_QUARANTINED
	Shutdown       State = C.ASR_STATE_SHUTDOWN
)

// Class is what kind of secret something is. A policy allows some of them.
type Class uint16

// The classes.
const (
	NonExportableSigningKey    Class = C.ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY
	NonExportableEncryptionKey Class = C.ASR_CLASS_NON_EXPORTABLE_ENCRYPTION_KEY
	RecoverablePassword        Class = C.ASR_CLASS_RECOVERABLE_PASSWORD
	TemporaryCredential        Class = C.ASR_CLASS_TEMPORARY_CREDENTIAL
	OAuthAccessToken           Class = C.ASR_CLASS_OAUTH_ACCESS_TOKEN
	OAuthRefreshToken          Class = C.ASR_CLASS_OAUTH_REFRESH_TOKEN
	TOTPSeed                   Class = C.ASR_CLASS_TOTP_SEED
	SSHPrivateKey              Class = C.ASR_CLASS_SSH_PRIVATE_KEY
	MatrixEncryptionKey        Class = C.ASR_CLASS_MATRIX_ENCRYPTION_KEY
	MediaSessionKey            Class = C.ASR_CLASS_MEDIA_SESSION_KEY
	RecoveryMaterial           Class = C.ASR_CLASS_RECOVERY_MATERIAL
	PublicMaterial             Class = C.ASR_CLASS_PUBLIC_MATERIAL
)

// ObjectID is an object's id.
type ObjectID [C.ASR_OBJECT_ID_LEN]byte

func goID(id C.asr_object_id) (out ObjectID) {
	for i, b := range id.bytes {
		out[i] = byte(b)
	}
	return out
}

func (id ObjectID) c() (out C.asr_object_id) {
	for i, b := range id {
		out.bytes[i] = C.uint8_t(b)
	}
	return out
}

// Handle is a secret that is open in a vault, until Vault.Release, Vault.Lock or Vault.Close.
type Handle uint64

// Vault is an open vault. Any goroutine may use it.
type Vault struct {
	id      C.uintptr_t
	cleanup runtime.Cleanup
}

func newVault(id C.uintptr_t, err error) (*Vault, error) {
	if err != nil {
		return nil, err
	}
	v := &Vault{id: id}
	v.cleanup = runtime.AddCleanup(v, func(id C.uintptr_t) { C.asrgo_vault_close(id) }, id)
	return v, nil
}

// State is the vault's state.
func (v *Vault) State() (State, error) {
	defer runtime.KeepAlive(v)
	var out C.int32_t
	code := C.asrgo_vault_state(v.id, &out)
	return State(out), failed("state", code)
}

// Unlock opens the vault with its passphrase.
func (v *Vault) Unlock(passphrase *Secret) error {
	defer runtime.KeepAlive(v)
	return failed("unlock", passphrase.use(func(p C.asr_buf) C.int32_t { return C.asrgo_vault_unlock(v.id, p) }))
}

// Lock seals the vault, and drops every secret that is open in it.
func (v *Vault) Lock() error {
	defer runtime.KeepAlive(v)
	return failed("lock", C.asrgo_vault_lock(v.id))
}

// Recover ends a quarantine with the recovery secret.
func (v *Vault) Recover(recovery *Secret) error {
	defer runtime.KeepAlive(v)
	return failed("recover", recovery.use(func(r C.asr_buf) C.int32_t { return C.asrgo_vault_recover(v.id, r) }))
}

// ResetPassphrase sets a new passphrase with the recovery secret, which is kept. The vault is sealed after it.
func (v *Vault) ResetPassphrase(recovery, passphrase *Secret) error {
	defer runtime.KeepAlive(v)
	return failed("reset passphrase", recovery.use(func(r C.asr_buf) C.int32_t {
		return passphrase.use(func(p C.asr_buf) C.int32_t { return C.asrgo_vault_reset_passphrase(v.id, r, p) })
	}))
}

// ResetPassphraseAndRecoverySecret does that and makes a new recovery secret, which is lent to onRecovery before
// anything changes. If that fails, nothing changes. Keep the old secret until this returns nil.
func (v *Vault) ResetPassphraseAndRecoverySecret(recovery, passphrase *Secret, onRecovery func(*Lent) error) error {
	defer runtime.KeepAlive(v)
	return lend("reset passphrase and recovery secret", onRecovery, func(l C.uintptr_t) C.int32_t {
		return recovery.use(func(r C.asr_buf) C.int32_t {
			return passphrase.use(func(p C.asr_buf) C.int32_t { return C.asrgo_vault_reset_both(v.id, r, p, l) })
		})
	})
}

// ChangeRecoverySecret makes a new recovery secret with the passphrase, which is kept, while the vault is
// sealed. onRecovery is as above.
func (v *Vault) ChangeRecoverySecret(passphrase *Secret, onRecovery func(*Lent) error) error {
	defer runtime.KeepAlive(v)
	return lend("change recovery secret", onRecovery, func(l C.uintptr_t) C.int32_t {
		return passphrase.use(func(p C.asr_buf) C.int32_t { return C.asrgo_vault_change_recovery_secret(v.id, p, l) })
	})
}

// Store encrypts and stores a secret in a stored vault.
func (v *Vault) Store(class Class, plaintext *Secret) (ObjectID, error) {
	defer runtime.KeepAlive(v)
	var id C.asr_object_id
	code := plaintext.use(func(p C.asr_buf) C.int32_t { return C.asrgo_vault_store(v.id, C.uint16_t(class), p, &id) })
	return goID(id), failed("store", code)
}

// OpenStored decrypts a stored object into the vault.
func (v *Vault) OpenStored(id ObjectID, class Class) (Handle, error) {
	defer runtime.KeepAlive(v)
	var out C.asr_handle
	code := C.asrgo_vault_open_stored(v.id, id.c(), C.uint16_t(class), &out)
	return Handle(out), failed("open stored", code)
}

// NewSigningKey makes and stores an ML-DSA-87 key that never leaves ASR, and gives its public key.
func (v *Vault) NewSigningKey() (ObjectID, []byte, error) {
	defer runtime.KeepAlive(v)
	var id C.asr_object_id
	var public C.asr_bytes
	code := C.asrgo_vault_new_signing_key(v.id, &id, &public)
	return goID(id), take(&public), failed("new signing key", code)
}

// Keyring is an unstored vault's keyring. Store it again after each call that asr.h names.
func (v *Vault) Keyring() ([]byte, error) {
	defer runtime.KeepAlive(v)
	var out C.asr_bytes
	code := C.asrgo_vault_keyring(v.id, &out)
	return take(&out), failed("keyring", code)
}

// SealObject encrypts a secret into an object for you to keep. Keep the id where whoever can write your objects
// cannot change it (asr.h).
func (v *Vault) SealObject(class Class, plaintext *Secret) (ObjectID, []byte, error) {
	defer runtime.KeepAlive(v)
	var id C.asr_object_id
	var object C.asr_bytes
	code := plaintext.use(func(p C.asr_buf) C.int32_t {
		return C.asrgo_vault_seal_object(v.id, C.uint16_t(class), p, &id, &object)
	})
	return goID(id), take(&object), failed("seal object", code)
}

// OpenObject decrypts an object that you kept. expected is the id that ASR gave when it made the object you
// mean. Never take it from the object.
func (v *Vault) OpenObject(object []byte, class Class, expected ObjectID) (Handle, error) {
	defer runtime.KeepAlive(v)
	var out C.asr_handle
	code := C.asrgo_vault_open_object(v.id, buf(object), C.uint16_t(class), expected.c(), &out)
	return Handle(out), failed("open object", code)
}

// NewSigningKeyObject makes such a key as an object for you to keep. It gives the id, the object and the public
// key.
func (v *Vault) NewSigningKeyObject() (id ObjectID, object, publicKey []byte, err error) {
	defer runtime.KeepAlive(v)
	var made C.asr_object_id
	var sealed, public C.asr_bytes
	code := C.asrgo_vault_new_signing_key_object(v.id, &made, &sealed, &public)
	return goID(made), take(&sealed), take(&public), failed("new signing key object", code)
}

// WithPlaintext lends an open secret to f. It returns what f failed with. f must not call ASR, nor wait for a
// goroutine that does.
func (v *Vault) WithPlaintext(h Handle, f func(*Lent) error) error {
	defer runtime.KeepAlive(v)
	return lend("with plaintext", f, func(l C.uintptr_t) C.int32_t {
		return C.asrgo_vault_with_plaintext(v.id, C.asr_handle(h), l)
	})
}

// Release drops an open secret.
func (v *Vault) Release(h Handle) error {
	defer runtime.KeepAlive(v)
	return failed("release", C.asrgo_vault_release(v.id, C.asr_handle(h)))
}

// Sign signs with a key that never leaves ASR, under Options.Contexts[context].
func (v *Vault) Sign(h Handle, message []byte, context uint32) ([]byte, error) {
	defer runtime.KeepAlive(v)
	var out C.asr_bytes
	code := C.asrgo_vault_sign(v.id, C.asr_handle(h), buf(message), C.uint32_t(context), &out)
	return take(&out), failed("sign", code)
}

// Close closes the vault. Its secrets are wiped when the calls in progress return. A second Close is
// ErrHandleInvalid.
func (v *Vault) Close() error {
	defer runtime.KeepAlive(v)
	code := C.asrgo_vault_close(v.id)
	// Refused inside a function that ASR called: then it is still open, and the collector still closes it.
	if code == C.ASR_OK {
		v.cleanup.Stop()
	}
	return failed("close vault", code)
}
