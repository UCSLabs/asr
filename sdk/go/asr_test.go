// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

//go:build linux && amd64

package asr

// crates/asr-ffi/tests/c/run.sh sdk runs these: go vet, then go test, with -race and with -asan. Without
// ASR_SDK_FIXTURES, a folder with a signed policy that the script makes, they fail.

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const password = "correct horse battery staple"

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func refused(t *testing.T, err error, want Code) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func secret(t *testing.T, text string) *Secret {
	t.Helper()
	s := must(TakeSecret([]byte(text)))(t)
	t.Cleanup(s.Close)
	return s
}

func options(t *testing.T) Options {
	t.Helper()
	from := os.Getenv("ASR_SDK_FIXTURES")
	if from == "" {
		t.Fatal("ASR_SDK_FIXTURES is not set: run crates/asr-ffi/tests/c/run.sh sdk")
	}
	file := func(name string) []byte { return must(os.ReadFile(filepath.Join(from, name)))(t) }
	floor := filepath.Join(t.TempDir(), "floor")
	ok(t, CreateFloor(floor, "example-client", "example-client"))
	return Options{
		Product: "example-client", TrustDomain: PersonalSecrets, PolicyID: "example-client",
		Policy: file("policy.toml"), Signature: file("policy.sig"), Anchors: [][]byte{file("anchor.bin")},
		FloorDir: floor, Contexts: [][]byte{[]byte("sdk-test/v1")},
	}
}

func open(t *testing.T) *Runtime {
	t.Helper()
	return must(Open(options(t)))(t)
}

// plaintext is only for tests: it takes a copy into Go's memory.
func plaintext(t *testing.T, v *Vault, h Handle) string {
	t.Helper()
	var out []byte
	ok(t, v.WithPlaintext(h, func(l *Lent) error {
		out = make([]byte, l.Len())
		_, err := l.CopyTo(out)
		return err
	}))
	return string(out)
}

func keep(into **Secret) func(*Lent) error {
	return func(l *Lent) (err error) {
		*into, err = l.Keep()
		return err
	}
}

func nothing(*Lent) error { return nil }

func TestOpenRefusesWhatIsNotSigned(t *testing.T) {
	o := options(t)
	o.Signature = nil
	_, err := Open(o)
	refused(t, err, ErrSignatureInvalid)
	o = options(t)
	for range 17 {
		o.Contexts = append(o.Contexts, []byte("x"))
	}
	_, err = Open(o)
	refused(t, err, ErrResourceLimit)

	r := open(t)
	status, _, err := r.Capability("zeroize-on-drop")
	if err != nil || status != Available {
		t.Fatal(status, err)
	}
	status, reason, err := r.Capability("pkcs11")
	if err != nil || status != NotImplemented || reason == "" {
		t.Fatal(status, reason, err)
	}
	_, _, err = r.Capability("no-such-thing")
	refused(t, err, ErrInvalidArgument)
	ok(t, r.Close())
	refused(t, r.Close(), ErrHandleInvalid)
	if got := ErrHandleInvalid.Error(); got != "handle invalid" {
		t.Fatal(got)
	}
	if got := Code(99).Error(); got != "unknown code 99" {
		t.Fatal(got)
	}
}

func TestStoredVault(t *testing.T) {
	r := open(t)
	dir := filepath.Join(t.TempDir(), "vault")
	pass := secret(t, password)
	var recovery *Secret
	v := must(r.CreateVault(dir, "personal", pass, keep(&recovery)))(t)
	defer recovery.Close()
	refused(t, v.Unlock(secret(t, "wrong")), ErrAuthenticationFailed)
	ok(t, v.Unlock(pass))
	if s := must(v.State())(t); s != Operational {
		t.Fatal(s)
	}

	id := must(v.Store(RecoverablePassword, secret(t, "hunter2")))(t)
	h := must(v.OpenStored(id, RecoverablePassword))(t)
	if got := plaintext(t, v, h); got != "hunter2" {
		t.Fatal(got)
	}
	// A call into ASR from inside is refused.
	ok(t, v.WithPlaintext(h, func(*Lent) error {
		_, err := v.State()
		refused(t, err, ErrInvalidState)
		if got := err.Error(); got != "asr: state: invalid state" {
			t.Error(got)
		}
		return nil
	}))
	ok(t, v.Release(h))
	refused(t, v.Release(h), ErrHandleInvalid)

	keyID, public, err := v.NewSigningKey()
	if err != nil || len(public) != 2592 {
		t.Fatal(len(public), err)
	}
	key := must(v.OpenStored(keyID, NonExportableSigningKey))(t)
	if signature := must(v.Sign(key, []byte("message"), 0))(t); len(signature) != 4627 {
		t.Fatal(len(signature))
	}
	if _, err := v.Sign(key, []byte("message"), 1); err == nil {
		t.Fatal("signed under a context that was not given")
	}
	refused(t, v.WithPlaintext(key, nothing), ErrPolicyViolation)

	// Passphrases and recovery secrets.
	ok(t, v.Lock())
	second := secret(t, "another long passphrase")
	var changed, last *Secret
	ok(t, v.ResetPassphrase(recovery, second))
	ok(t, v.ChangeRecoverySecret(second, keep(&changed)))
	defer changed.Close()
	refused(t, v.ResetPassphrase(recovery, pass), ErrAuthenticationFailed)
	ok(t, v.ResetPassphraseAndRecoverySecret(changed, pass, keep(&last)))
	defer last.Close()
	ok(t, v.Close())
	refused(t, v.Close(), ErrHandleInvalid)

	v = must(r.OpenVault(dir, "personal"))(t)
	ok(t, r.Close()) // A vault outlives its runtime.
	ok(t, v.Unlock(pass))
	h = must(v.OpenStored(id, RecoverablePassword))(t)
	if got := plaintext(t, v, h); got != "hunter2" {
		t.Fatal(got)
	}
	ok(t, v.Close())
}

func TestUnstoredVault(t *testing.T) {
	r := open(t)
	defer r.Close()
	pass := secret(t, password)
	var recovery *Secret
	v, keyring, err := r.CreateUnstoredVault("travel", pass, keep(&recovery))
	ok(t, err)
	defer recovery.Close()
	if len(keyring) == 0 {
		t.Fatal("no first keyring")
	}
	ok(t, v.Unlock(pass))
	id, object, err := v.SealObject(RecoverablePassword, secret(t, "hunter2"))
	ok(t, err)
	keyID, keyObject, public, err := v.NewSigningKeyObject()
	if err != nil || len(public) != 2592 {
		t.Fatal(len(public), err)
	}
	keyring = must(v.Keyring())(t)
	ok(t, v.Close())

	v = must(r.OpenKeyring("travel", keyring))(t)
	defer v.Close()
	ok(t, v.Unlock(pass))
	h := must(v.OpenObject(object, RecoverablePassword, id))(t)
	if got := plaintext(t, v, h); got != "hunter2" {
		t.Fatal(got)
	}
	must(v.OpenObject(keyObject, NonExportableSigningKey, keyID))(t)
	other := id
	other[0] ^= 1
	_, err = v.OpenObject(object, RecoverablePassword, other)
	refused(t, err, ErrIntegrityFailure)
	if must(v.State())(t) == Quarantined {
		ok(t, v.Recover(recovery))
	}
	if s := must(v.State())(t); s == Quarantined {
		t.Fatal(s)
	}
	_, err = r.OpenKeyring("travel", []byte("no keyring"))
	if err == nil {
		t.Fatal("opened no keyring")
	}
}

func TestAFunctionThatFailsOrPanics(t *testing.T) {
	r := open(t)
	defer r.Close()
	pass := secret(t, password)
	mine := errors.New("mine")
	_, err := r.CreateVault(filepath.Join(t.TempDir(), "a"), "personal", pass, func(*Lent) error { return mine })
	if err != mine {
		t.Fatal(err)
	}
	if _, err = r.CreateVault(filepath.Join(t.TempDir(), "b"), "personal", pass, nil); err == nil {
		t.Fatal("made a vault whose recovery secret nobody can see")
	}
	v := must(r.CreateVault(filepath.Join(t.TempDir(), "c"), "personal", pass, nothing))(t)
	defer v.Close()
	ok(t, v.Unlock(pass))
	h := must(v.OpenStored(must(v.Store(RecoverablePassword, secret(t, "hunter2")))(t), RecoverablePassword))(t)
	func() {
		defer func() {
			if got := recover(); got != "mine" {
				t.Errorf("the panic came out as %v", got)
			}
		}()
		_ = v.WithPlaintext(h, func(*Lent) error { panic("mine") })
	}()
	// The vault is as it was: nothing unwound through ASR.
	if got := plaintext(t, v, h); got != "hunter2" {
		t.Fatal(got)
	}
	ok(t, v.Lock())
}

func TestAFunctionThatClosesWhatItsCallUses(t *testing.T) {
	r := open(t)
	defer r.Close()
	dir := filepath.Join(t.TempDir(), "v")
	pass := must(TakeSecret([]byte(password)))(t)
	// Not a wait for itself without an end.
	v := must(r.CreateVault(dir, "personal", pass, func(*Lent) error {
		pass.Close()
		if pass.Len() != 0 {
			t.Error("a closed secret has a length")
		}
		return nil
	}))(t)
	if pass.at != nil {
		t.Fatal("not wiped when the call returned")
	}
	refused(t, v.Unlock(pass), ErrHandleInvalid)
	ok(t, v.Unlock(secret(t, password)))
	h := must(v.OpenStored(must(v.Store(RecoverablePassword, secret(t, "hunter2")))(t), RecoverablePassword))(t)
	ok(t, v.WithPlaintext(h, func(*Lent) error {
		refused(t, v.Close(), ErrInvalidState)
		return nil
	}))
	ok(t, v.Close())
}

func TestALentSecretIsGoneAfterwards(t *testing.T) {
	r := open(t)
	defer r.Close()
	var kept *Lent
	v := must(r.CreateVault(filepath.Join(t.TempDir(), "v"), "personal", secret(t, password), func(l *Lent) error {
		kept = l
		if _, err := l.CopyTo(make([]byte, l.Len()-1)); err == nil {
			t.Error("copied into too little room")
		}
		return nil
	}))(t)
	defer v.Close()
	if _, err := kept.Keep(); err != ErrClosed {
		t.Fatal(err)
	}
	if _, err := kept.CopyTo(make([]byte, 100)); err != ErrClosed || kept.Len() != 0 {
		t.Fatal(err)
	}
	if err := kept.WriteToFile(os.Stderr); err != ErrClosed {
		t.Fatal(err)
	}
}

func TestSecretsComeAndGoByFiles(t *testing.T) {
	r := open(t)
	defer r.Close()
	in, out := pipe(t)
	go func() {
		// In pieces, so that the reader has to wait.
		for _, piece := range []string{"correct horse", " battery", " staple\nand more"} {
			out.WriteString(piece)
			time.Sleep(10 * time.Millisecond)
		}
		out.Close()
	}()
	pass := must(ReadSecretLine(in, 100))(t)
	defer pass.Close()
	if pass.Len() != len(password) {
		t.Fatal(pass.Len())
	}
	rest := must(ReadSecret(in, 100))(t)
	defer rest.Close()
	if rest.Len() != len("and more") {
		t.Fatal(rest.Len())
	}
	v := must(r.CreateVault(filepath.Join(t.TempDir(), "v"), "personal", pass, nothing))(t)
	defer v.Close()
	ok(t, v.Unlock(secret(t, password)))
	h := must(v.OpenStored(must(v.Store(RecoverablePassword, rest))(t), RecoverablePassword))(t)

	in, to := pipe(t)
	ok(t, v.WithPlaintext(h, func(l *Lent) error { return l.WriteToFile(to) }))
	to.Close()
	got := make([]byte, 100)
	n, _ := in.Read(got)
	if string(got[:n]) != "and more" {
		t.Fatal(string(got[:n]))
	}

	in, to = pipe(t)
	to.WriteString("four.")
	to.Close()
	_, err := ReadSecret(in, 4)
	refused(t, err, ErrResourceLimit)
	in, to = pipe(t)
	to.WriteString("four")
	to.Close()
	if s := must(ReadSecret(in, 4))(t); s.Len() != 4 {
		t.Fatal(s.Len())
	}
	if _, err := ReadSecret(in, 0); err != nil {
		t.Fatal(err) // An empty one at the end of the file.
	}
	in.Close()
	if _, err := ReadSecret(in, 4); err == nil {
		t.Fatal("read a closed file")
	}
}

// from is a file that holds text and then ends.
func from(t *testing.T, text string) *os.File {
	t.Helper()
	in, out := pipe(t)
	must(out.WriteString(text))(t)
	ok(t, out.Close())
	return in
}

func TestReadSecretLineEnds(t *testing.T) {
	// A line that never came, or was cut off, is no secret: ASR takes an empty passphrase.
	null := must(os.Open(os.DevNull))(t)
	defer null.Close()
	for _, in := range []*os.File{null, from(t, "")} {
		if s, err := ReadSecretLine(in, 100); s != nil || err != io.EOF {
			t.Errorf("no line: %v, %v", s, err)
		}
	}
	for _, text := range []string{"cut off", "cut off\r", "\r"} {
		if s, err := ReadSecretLine(from(t, text), 100); s != nil || err != io.ErrUnexpectedEOF {
			t.Errorf("%q: %v, %v", text, s, err)
		}
	}

	for _, line := range []struct {
		text, want string
		max        int
	}{
		{"\n", "", 4},
		{"\r\n", "", 0},
		{"four\n", "four", 4},
		{"four\r\n", "four", 4}, // The line's end does not count.
		{"fou\r\r\n", "fou\r", 4},
		{"f\rur\n", "f\rur", 4},
	} {
		s, err := ReadSecretLine(from(t, line.text), line.max)
		if err != nil {
			t.Errorf("%q: %v", line.text, err)
			continue
		}
		if !holds(s, line.want) {
			t.Errorf("%q is not %q", line.text, line.want)
		}
		s.Close()
	}
	for _, text := range []string{"five.\n", "five.\r\n", "four\r\r\n", "five. and more"} {
		_, err := ReadSecretLine(from(t, text), 4)
		refused(t, err, ErrResourceLimit)
	}
	_, err := ReadSecretLine(from(t, "\n"), -1)
	refused(t, err, ErrInvalidArgument)

	// The two bytes of the end come apart, and what follows them is left where it is.
	in, out := pipe(t)
	go func() {
		out.WriteString("four\r")
		time.Sleep(20 * time.Millisecond)
		out.WriteString("\nnext\n")
	}()
	for _, want := range []string{"four", "next"} {
		s := must(ReadSecretLine(in, 4))(t)
		if !holds(s, want) {
			t.Errorf("not %q", want)
		}
		s.Close()
	}
}

// holds is only for tests: it compares through Go's memory.
func holds(s *Secret, want string) bool {
	got := make([]byte, s.Len())
	n, err := (&Lent{at: s.at, len: s.len}).CopyTo(got)
	return err == nil && string(got[:n]) == want
}

func TestAnEmptySecretIsKept(t *testing.T) {
	r := open(t)
	defer r.Close()
	v := must(r.CreateVault(filepath.Join(t.TempDir(), "v"), "personal", secret(t, password), nothing))(t)
	defer v.Close()
	ok(t, v.Unlock(secret(t, password)))
	h := must(v.OpenStored(must(v.Store(RecoverablePassword, secret(t, "")))(t), RecoverablePassword))(t)
	var kept *Secret
	ok(t, v.WithPlaintext(h, keep(&kept)))
	defer kept.Close()
	if kept.Len() != 0 {
		t.Fatal(kept.Len())
	}
	// It is a secret like any other.
	must(v.Store(RecoverablePassword, kept))(t)
}

func pipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	in, out, err := os.Pipe()
	ok(t, err)
	t.Cleanup(func() { in.Close(); out.Close() })
	return in, out
}

func TestSecretIsWipedAndRefusedAfterClose(t *testing.T) {
	r := open(t)
	defer r.Close()
	given := []byte(password)
	s := must(TakeSecret(given))(t)
	if !bytes.Equal(given, make([]byte, len(given))) {
		t.Fatal("the slice was not wiped")
	}
	s.Close()
	s.Close()
	for _, gone := range []*Secret{s, nil} {
		if _, err := r.CreateVault(filepath.Join(t.TempDir(), "v"), "personal", gone, nothing); err == nil {
			t.Fatal("made a vault with no passphrase")
		}
	}
	if s := must(TakeSecret(nil))(t); s.Len() != 0 {
		t.Fatal(s.Len())
	}
	// More than can be locked is refused, and never taken from memory that is not.
	var limit syscall.Rlimit
	ok(t, syscall.Getrlimit(8, &limit)) // RLIMIT_MEMLOCK
	if limit.Cur < 1<<30 && os.Geteuid() != 0 && !underASan {
		_, err := newSecret(int(limit.Cur) + 1<<20)
		refused(t, err, ErrResourceLimit)
	}
}

func TestManyGoroutinesAndACloseAmongThem(t *testing.T) {
	r := open(t)
	defer r.Close()
	pass := secret(t, password)
	v := must(r.CreateVault(filepath.Join(t.TempDir(), "v"), "personal", pass, nothing))(t)
	ok(t, v.Unlock(pass))
	id := must(v.Store(RecoverablePassword, secret(t, "hunter2")))(t)
	var good atomic.Int32
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			for {
				h, err := v.OpenStored(id, RecoverablePassword)
				if err == nil {
					err = v.WithPlaintext(h, func(l *Lent) error {
						if l.Len() == 7 {
							good.Add(1)
						}
						return nil
					})
				}
				if err != nil {
					if !errors.Is(err, ErrHandleInvalid) {
						t.Error(err)
					}
					return
				}
				_ = v.Release(h)
			}
		})
	}
	for good.Load() < 100 {
		time.Sleep(time.Millisecond)
	}
	ok(t, v.Close())
	all.Wait()
}

func TestEvents(t *testing.T) {
	var unlocked, all atomic.Int32
	o := options(t)
	o.OnEvent = func(e Event) {
		all.Add(1)
		if e.Kind == "" || e.Context == "" {
			t.Error("an event with no kind or context")
		}
		if e.ToState == Operational {
			unlocked.Add(1)
		}
		if e.Code == ErrAuthenticationFailed && e.Code.Error() != "authentication failed" {
			t.Error(e.Code)
		}
	}
	r := must(Open(o))(t)
	v := must(r.CreateVault(filepath.Join(t.TempDir(), "v"), "personal", secret(t, password), nothing))(t)
	ok(t, r.Close()) // The vault still tells.
	before := all.Load()
	refused(t, v.Unlock(secret(t, "wrong")), ErrAuthenticationFailed)
	ok(t, v.Unlock(secret(t, password)))
	if all.Load() <= before || unlocked.Load() != 1 {
		t.Fatal(before, all.Load(), unlocked.Load())
	}
	ok(t, v.Close())
}

func TestAFailedOpenDoesNotKeepOnEvent(t *testing.T) {
	for why, spoil := range map[string]func(*Options){
		"refused by ASR":    func(o *Options) { o.Signature = nil },
		"too many anchors":  func(o *Options) { o.Anchors = make([][]byte, 17) },
		"too many contexts": func(o *Options) { o.Contexts = make([][]byte, 17) },
	} {
		gone := make(chan struct{})
		func() {
			o := options(t)
			spoil(&o)
			held := new([64]byte)
			runtime.AddCleanup(held, func(c chan struct{}) { close(c) }, gone)
			o.OnEvent = func(Event) { held[0]++ }
			if _, err := Open(o); err == nil {
				t.Fatal("opened")
			}
		}()
		for i := 0; ; i++ {
			runtime.GC()
			select {
			case <-gone:
			case <-time.After(10 * time.Millisecond):
				if i < 200 {
					continue
				}
				t.Errorf("%s: OnEvent is still held", why)
			}
			break
		}
	}
}

func TestTheCollectorClosesWhatIsForgotten(t *testing.T) {
	r := open(t)
	defer r.Close()
	dir := filepath.Join(t.TempDir(), "v")
	func() { must(r.CreateVault(dir, "personal", secret(t, password), nothing))(t) }()
	// An open vault holds its folder. Nobody closed this one, and nobody can.
	for i := 0; ; i++ {
		runtime.GC()
		if v, err := r.OpenVault(dir, "personal"); err == nil {
			ok(t, v.Close())
			return
		}
		if i == 500 {
			t.Fatal("the collector closed no vault")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// silent is an error whose Error method fails as well: it reads through a nil pointer.
type silent struct{ text string }

func (s *silent) Error() string { return s.text }

// leaves is an error whose Error method does not return.
type leaves struct{}

func (leaves) Error() string {
	runtime.Goexit()
	return ""
}

// What cannot be held back ends the program. Each in a process of its own.
func TestWhatWouldUnwindThroughASREndsTheProgram(t *testing.T) {
	const (
		which  = "ASR_SDK_CHILD"
		wentOn = "the program went on"
		left   = "asr: a function that ASR called was left by a panic or by runtime.Goexit"
	)
	lent := map[string]func(*Lent) error{
		"goexit": func(*Lent) error {
			runtime.Goexit()
			return nil
		},
		"goexit, then a panic": func(*Lent) error {
			defer func() { panic("mine") }()
			runtime.Goexit()
			return nil
		},
		"goexit, then a panic with nil": func(*Lent) error {
			defer func() { panic(nil) }()
			runtime.Goexit()
			return nil
		},
	}
	event := map[string]any{"event": "mine", "event, silent": (*silent)(nil), "event, leaves": leaves{}}
	if child := os.Getenv(which); child != "" {
		o := options(t)
		if with, is := event[child]; is {
			o.OnEvent = func(Event) { panic(with) }
		}
		f := nothing
		if lent[child] != nil {
			f = lent[child]
		}
		pass := secret(t, password)
		dir := filepath.Join(t.TempDir(), "v")
		done := make(chan struct{})
		go func() {
			defer close(done)
			// A product, or net/http, may recover what comes out of its call.
			defer func() { _ = recover() }()
			if r, err := Open(o); err == nil {
				_, _ = r.CreateVault(dir, "personal", pass, f)
			}
		}()
		<-done
		println(wentOn)
		return
	}
	for child, says := range map[string]string{
		"goexit":                        "runtime.Goexit",
		"event":                         "OnEvent panicked: mine",
		"goexit, then a panic":          left,
		"goexit, then a panic with nil": left,
		"event, silent":                 left,
		"event, leaves":                 left,
	} {
		// nosemgrep: dangerous-exec-command -- this test running itself again with fixed arguments and no shell
		c := exec.Command(os.Args[0], "-test.run=^TestWhatWouldUnwindThroughASREndsTheProgram$")
		c.Env = append(os.Environ(), which+"="+child)
		out, err := c.CombinedOutput()
		if err == nil || !strings.Contains(string(out), says) || strings.Contains(string(out), wentOn) {
			t.Errorf("%s: %v\n%s", child, err, out)
		}
	}
}

// The package's own Go code makes no pointer: no secret can be reached but through ASR and shim.c.
func TestNoFileImportsUnsafe(t *testing.T) {
	files := must(filepath.Glob("*.go"))(t)
	for _, file := range files {
		for _, quote := range []string{`"`, "`"} {
			if bytes.Contains(must(os.ReadFile(file))(t), []byte(quote+"unsafe"+quote)) && file != "asr_test.go" {
				t.Errorf("%s imports unsafe", file)
			}
		}
	}
	if len(files) < 4 {
		t.Fatal(files)
	}
}
