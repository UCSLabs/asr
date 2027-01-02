// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

//go:build linux && amd64

// Package asr is ASR, the Application Security Runtime, for Go, over its C ABI.
//
// asr.h is the contract, and all of it holds here. What this package adds:
//
//   - A [Runtime] and a [Vault] are closed with Close, and code must call it. One that is forgotten is closed
//     when Go's collector gets to it, which may be never.
//   - No secret is put into Go's memory, where the collector copies it and nothing wipes it. What goes in is a
//     [Secret], which lives outside. What comes out is lent to a function as a [Lent], for as long as the
//     function runs.
//   - A panic in such a function does not cross ASR: the call ends, and then panics with it.
//     runtime.Goexit there (t.FailNow in a test) cannot be held back, and ends the program.
//
// The package does not import unsafe. Its C is in shim.c.
//
// # Building
//
// It links libasr_ffi.a of the same checkout, which you build first:
//
//	cargo build --release --locked -p asr-ffi
//	CGO_LDFLAGS=-L<target>/release go build ./...
//
// A product names the checkout in its go.mod. docs/cpp-and-go.md has the lines, and the build whose binary
// passes a release's check.
package asr

/*
#cgo CFLAGS: -std=c11 -Wall -Wextra -I${SRCDIR}/../../crates/asr-ffi/include
#cgo LDFLAGS: -Wl,--push-state,-Bstatic -lasr_ffi -Wl,--pop-state -lpthread -ldl -lm
#include "shim.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"runtime/cgo"
)

// Code is why ASR refused a call (ASR_E_*). It is an error, and errors.Is finds it in what a call returns.
type Code int32

// The codes.
const (
	ErrInvalidArgument       Code = C.ASR_E_INVALID_ARGUMENT
	ErrCapabilityUnavailable Code = C.ASR_E_CAPABILITY_UNAVAILABLE
	ErrPolicyViolation       Code = C.ASR_E_POLICY_VIOLATION
	ErrPolicyInvalid         Code = C.ASR_E_POLICY_INVALID
	ErrSignatureInvalid      Code = C.ASR_E_SIGNATURE_INVALID
	ErrAuthenticationFailed  Code = C.ASR_E_AUTHENTICATION_FAILED
	ErrIntegrityFailure      Code = C.ASR_E_INTEGRITY_FAILURE
	ErrInvalidState          Code = C.ASR_E_INVALID_STATE
	ErrHandleInvalid         Code = C.ASR_E_HANDLE_INVALID
	ErrResourceLimit         Code = C.ASR_E_RESOURCE_LIMIT
	ErrCryptoFailure         Code = C.ASR_E_CRYPTO_FAILURE
	ErrPlatform              Code = C.ASR_E_PLATFORM_ERROR
	ErrNotImplemented        Code = C.ASR_E_NOT_IMPLEMENTED
	ErrUnsupportedFormat     Code = C.ASR_E_UNSUPPORTED_FORMAT
)

// Error is ASR's name for the code.
func (c Code) Error() string {
	if c < 0 || int(c) >= len(names) {
		return fmt.Sprintf("unknown code %d", int32(c))
	}
	return names[c]
}

// names is read once, before any call: ASR refuses to be asked from inside a function that it called.
var names = func() (all []string) {
	for code := C.int32_t(0); ; code++ {
		var name C.asr_str
		if C.asr_error_name(code, &name) != C.ASR_OK {
			return all
		}
		all = append(all, text(name))
	}
}()

// failed is a call's error: its name and the code, and nothing that was passed in.
func failed(call string, code C.int32_t) error {
	if code == C.ASR_OK {
		return nil
	}
	return fmt.Errorf("asr: %s: %w", call, Code(code))
}

// text copies a string of ASR's, which is never a secret. A C string's length is an int: they are all short.
func text(s C.asr_str) string {
	if s.len == 0 || s.len > math.MaxInt32 {
		return ""
	}
	return C.GoStringN(s.ptr, C.int(s.len))
}

// at is where the bytes start, for one call.
func at(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(&b[0])
}

func buf(b []byte) C.asr_buf { return C.asr_buf{ptr: at(b), len: C.size_t(len(b))} }

func str(s string) C.asr_buf { return buf([]byte(s)) }

// take copies a buffer that ASR gave, which is never a secret, and gives it back.
func take(b *C.asr_bytes) []byte {
	out := make([]byte, int(b.len))
	if len(out) > 0 {
		C.asrgo_copy(at(out), b.ptr, b.len)
	}
	C.asr_bytes_free(b)
	return out
}

// Domain is a trust domain.
type Domain uint32

// The trust domains.
const (
	Identity             Domain = C.ASR_DOMAIN_IDENTITY
	Infrastructure       Domain = C.ASR_DOMAIN_INFRASTRUCTURE
	Communications       Domain = C.ASR_DOMAIN_COMMUNICATIONS
	NetworkAccess        Domain = C.ASR_DOMAIN_NETWORK_ACCESS
	PrivilegedManagement Domain = C.ASR_DOMAIN_PRIVILEGED_MANAGEMENT
	PersonalSecrets      Domain = C.ASR_DOMAIN_PERSONAL_SECRETS
)

// Harden is what Open does to the whole process, as asr.h says.
type Harden uint32

// The hardening steps.
const (
	SuppressCoreDumps    Harden = C.ASR_HARDEN_SUPPRESS_CORE_DUMPS
	LockAllMemory        Harden = C.ASR_HARDEN_LOCK_ALL_MEMORY
	ProtectFromDebuggers Harden = C.ASR_HARDEN_PROTECT_FROM_DEBUGGERS
)

// Event is what ASR tells of. It never carries a secret. Code is 0 if there is none, and FromState and ToState
// are -1.
type Event struct {
	Kind       string
	Capability string
	Code       Code
	FromState  State
	ToState    State
	Context    string
}

// Options is what Open needs.
type Options struct {
	Product     string
	TrustDomain Domain
	PolicyID    string
	// Policy is the policy file, and Signature its detached signature file.
	Policy, Signature []byte
	// Anchors are the product's encoded SLH-DSA-SHA2-256s public keys, at most 16.
	Anchors [][]byte
	// FloorDir is the folder that CreateFloor made.
	FloorDir string
	Harden   Harden
	// Contexts are what Vault.Sign may sign under, by their index here, at most 16.
	Contexts [][]byte
	// OnEvent may be called from any goroutine that calls ASR, and by several at once. It must not call ASR.
	// If it panics, the program ends. Once Open succeeded, it is kept for the life of the process.
	OnEvent func(Event)
}

// CreateFloor makes a product's policy floor in dir, once, at install.
func CreateFloor(dir, product, policyID string) error {
	return failed("create floor", C.asrgo_floor_create(str(dir), str(product), str(policyID)))
}

// Runtime is ASR, started under a verified policy.
type Runtime struct {
	id      C.uintptr_t
	cleanup runtime.Cleanup
}

// Open verifies the policy and starts ASR. **A Go program has threads before main runs,** so read what asr.h
// says of the hardening flags.
func Open(o Options) (*Runtime, error) {
	var pinned runtime.Pinner
	defer pinned.Unpin()
	// C keeps these in memory of its own until the call, so Go may not move them.
	pin := func(b []byte) C.asr_buf {
		if len(b) > 0 {
			pinned.Pin(&b[0])
		}
		return buf(b)
	}
	var events C.uintptr_t
	opened := false
	if o.OnEvent != nil {
		handle := cgo.NewHandle(o.OnEvent)
		events = C.uintptr_t(handle)
		defer func() {
			// ASR keeps nothing of an open that failed.
			if !opened {
				handle.Delete()
			}
		}()
	}
	args := C.asrgo_open_new(pin([]byte(o.Product)), C.uint32_t(o.TrustDomain), pin([]byte(o.PolicyID)),
		pin(o.Policy), pin(o.Signature), pin([]byte(o.FloorDir)), C.uint32_t(o.Harden), events)
	if args == nil {
		return nil, failed("open", C.ASR_E_RESOURCE_LIMIT)
	}
	defer C.asrgo_open_free(args)
	for _, anchor := range o.Anchors {
		if C.asrgo_open_anchor(args, pin(anchor)) != 0 {
			return nil, failed("open", C.ASR_E_RESOURCE_LIMIT)
		}
	}
	for _, context := range o.Contexts {
		if C.asrgo_open_context(args, pin(context)) != 0 {
			return nil, failed("open", C.ASR_E_RESOURCE_LIMIT)
		}
	}
	r := &Runtime{}
	if err := failed("open", C.asrgo_open_run(args, &r.id)); err != nil {
		return nil, err
	}
	opened = true
	r.cleanup = runtime.AddCleanup(r, func(id C.uintptr_t) { C.asrgo_close(id) }, r.id)
	return r, nil
}

// CapabilityStatus is whether a capability is there.
type CapabilityStatus int32

// What a capability can be.
const (
	Available      CapabilityStatus = C.ASR_CAPABILITY_AVAILABLE
	Unavailable    CapabilityStatus = C.ASR_CAPABILITY_UNAVAILABLE
	NotImplemented CapabilityStatus = C.ASR_CAPABILITY_NOT_IMPLEMENTED
)

// Capability is a capability's status, by its name such as "secret-memory", and if it is not available, why.
func (r *Runtime) Capability(name string) (CapabilityStatus, string, error) {
	defer runtime.KeepAlive(r)
	var status C.int32_t
	var reason C.asr_str
	code := C.asrgo_capability(r.id, str(name), &status, &reason)
	return CapabilityStatus(status), text(reason), failed("capability", code)
}

// Close closes the runtime. Its vaults stay usable. A second Close is ErrHandleInvalid.
func (r *Runtime) Close() error {
	defer runtime.KeepAlive(r)
	code := C.asrgo_close(r.id)
	if code == C.ASR_OK {
		r.cleanup.Stop()
	}
	return failed("close", code)
}

// CreateVault makes a vault in dir and opens it. Its recovery secret is lent to onRecovery, once. If that fails
// the vault is on the disk, is not opened, and nobody saw its recovery secret: delete it.
func (r *Runtime) CreateVault(dir, name string, passphrase *Secret, onRecovery func(*Lent) error) (*Vault, error) {
	defer runtime.KeepAlive(r)
	var id C.uintptr_t
	err := lend("create vault", onRecovery, func(l C.uintptr_t) C.int32_t {
		return passphrase.use(func(p C.asr_buf) C.int32_t {
			return C.asrgo_vault_create(r.id, str(dir), str(name), p, l, &id)
		})
	})
	return newVault(id, err)
}

// OpenVault opens the vault in dir.
func (r *Runtime) OpenVault(dir, name string) (*Vault, error) {
	defer runtime.KeepAlive(r)
	var id C.uintptr_t
	code := C.asrgo_vault_open(r.id, str(dir), str(name), &id)
	return newVault(id, failed("open vault", code))
}

// CreateUnstoredVault makes a vault whose keyring and objects you keep. Store the keyring that it gives. Prefer
// a stored vault where you can (asr.h).
func (r *Runtime) CreateUnstoredVault(name string, passphrase *Secret, onRecovery func(*Lent) error) (*Vault, []byte, error) {
	defer runtime.KeepAlive(r)
	var id C.uintptr_t
	var keyring C.asr_bytes
	err := lend("create unstored vault", onRecovery, func(l C.uintptr_t) C.int32_t {
		return passphrase.use(func(p C.asr_buf) C.int32_t {
			return C.asrgo_vault_create_unstored(r.id, str(name), p, l, &keyring, &id)
		})
	})
	first := take(&keyring)
	v, err := newVault(id, err)
	return v, first, err
}

// OpenKeyring opens a vault from a keyring that you kept.
func (r *Runtime) OpenKeyring(name string, keyring []byte) (*Vault, error) {
	defer runtime.KeepAlive(r)
	var id C.uintptr_t
	code := C.asrgo_vault_open_keyring(r.id, str(name), buf(keyring), &id)
	return newVault(id, failed("open keyring", code))
}

var errNoFunction = errors.New("asr: no function to lend the secret to")
