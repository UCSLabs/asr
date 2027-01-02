// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

//go:build linux && amd64

package asr

// #include "shim.h"
import "C"

import (
	"errors"
	"io"
	"os"
	"runtime"
	"sync"
	"syscall"
)

// ErrClosed is the use of a [Secret] after its Close, or of a [Lent] after its function returned.
var ErrClosed = errors.New("asr: the secret is gone")

// Secret is a passphrase, a recovery secret or a plaintext on its way to ASR. Its bytes are outside Go's
// memory, locked, left out of core dumps, and wiped by Close. Call Close. It may be used by several goroutines.
type Secret struct {
	mu      sync.Mutex
	at      *C.uint8_t
	len     int
	room    int
	uses    int // Calls that are using it.
	closed  bool
	cleanup runtime.Cleanup
}

type pages struct {
	at   *C.uint8_t
	room int
}

func newSecret(room int) (*Secret, error) {
	if room <= 0 {
		return nil, failed("secret", C.ASR_E_INVALID_ARGUMENT)
	}
	at := C.asrgo_alloc(C.size_t(room))
	if at == nil {
		// Never in memory that is not locked: raise the limit (RLIMIT_MEMLOCK) instead.
		return nil, failed("secret: no memory that can be locked", C.ASR_E_RESOURCE_LIMIT)
	}
	s := &Secret{at: at, room: room}
	s.cleanup = runtime.AddCleanup(s, func(p pages) { C.asrgo_free(p.at, C.size_t(p.room)) }, pages{at, room})
	return s, nil
}

// ReadSecret reads a secret of at most max bytes from f, to its end, without passing it through Go's memory.
// This is the way in to prefer: a file, a pipe, or a credential of the service manager.
func ReadSecret(f *os.File, max int) (*Secret, error) { return read(f, max, false) }

// ReadSecretLine reads one line of at most max bytes, as a person types it, and leaves out its end: \n, or \r\n,
// of which one \r is dropped. A file that ends before the line does gives no secret: io.EOF if there was no byte,
// so that a closed input is never an empty passphrase, and io.ErrUnexpectedEOF if there was one. Read a file that
// has no line's end with ReadSecret. It does not turn a terminal's echo off.
func ReadSecretLine(f *os.File, max int) (*Secret, error) { return read(f, max, true) }

func read(f *os.File, max int, line bool) (*Secret, error) {
	room := max + 1
	if line && room > 0 {
		room++ // For the \r of the line's end.
	}
	s, err := newSecret(room)
	if err != nil {
		return nil, err
	}
	conn, err := f.SyscallConn()
	for err == nil {
		// Of a line, one byte at a time: what follows it is not ours.
		size := s.room - s.len
		if line {
			size = 1
		}
		var n int
		n, err = transfer(conn.Read, func(fd uintptr) C.int64_t {
			return C.asrgo_read(C.int(fd), s.at, C.size_t(s.len), C.size_t(size))
		})
		if err != nil {
			break
		}
		if n == 0 {
			if line && s.len == 0 {
				err = io.EOF
			} else if line {
				err = io.ErrUnexpectedEOF
			}
			break
		}
		ended := line && s.is(s.len, '\n')
		if !ended {
			s.len += n
		} else if s.len > 0 && s.is(s.len-1, '\r') {
			s.len--
		}
		if s.len == s.room || ended && s.len > max {
			err = failed("read secret: too long", C.ASR_E_RESOURCE_LIMIT)
		}
		if ended {
			break
		}
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// is tells whether one byte, below room, has this value.
func (s *Secret) is(at int, value byte) bool {
	return C.asrgo_is(s.at, C.size_t(at), C.uint8_t(value)) != 0
}

// transfer makes one read or write, and waits for the file if it is one that does not block.
func transfer(wait func(func(uintptr) bool) error, piece func(uintptr) C.int64_t) (int, error) {
	var n C.int64_t
	err := wait(func(fd uintptr) bool {
		for {
			n = piece(fd)
			if n != -C.int64_t(syscall.EINTR) {
				return n != -C.int64_t(syscall.EAGAIN)
			}
		}
	})
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, syscall.Errno(-n)
	}
	return int(n), nil
}

// TakeSecret copies b out of Go's memory and wipes b. Use it where b is there already. Go may have made other
// copies of b before: a string that it came from, or a slice that grew.
func TakeSecret(b []byte) (*Secret, error) {
	defer wipe(b)
	s, err := newSecret(max(len(b), 1))
	if err != nil {
		return nil, err
	}
	s.len = len(b)
	if len(b) > 0 {
		C.asrgo_copy(s.at, at(b), C.size_t(len(b)))
	}
	return s, nil
}

func wipe(b []byte) {
	if len(b) > 0 {
		C.asrgo_wipe(at(b), C.size_t(len(b)))
	}
}

// Len is the number of bytes, 0 after Close.
func (s *Secret) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0
	}
	return s.len
}

// Close wipes the secret: now, or when the last call that is using it returns. No call can begin to use it
// after this. A second Close does nothing.
func (s *Secret) Close() {
	defer runtime.KeepAlive(s)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.free()
}

// free wipes a closed secret that nothing uses. The caller holds mu.
func (s *Secret) free() {
	if s.closed && s.uses == 0 && s.at != nil {
		s.cleanup.Stop()
		C.asrgo_free(s.at, C.size_t(s.room))
		s.at, s.len = nil, 0
	}
}

// use lends the bytes to one call. One that is closed, or none at all, is refused as ASR refuses an object that
// is gone.
func (s *Secret) use(call func(C.asr_buf) C.int32_t) C.int32_t {
	if s == nil {
		return C.ASR_E_INVALID_ARGUMENT
	}
	defer runtime.KeepAlive(s)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return C.ASR_E_HANDLE_INVALID
	}
	s.uses++
	s.mu.Unlock()
	// The lock is not held meanwhile: a function that ASR calls may close this very secret.
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.uses--
		s.free()
	}()
	return call(C.asr_buf{ptr: s.at, len: C.size_t(s.len)})
}

// Lent is a secret of ASR's that a function may use until it returns. After that it is empty, whoever kept it.
type Lent struct {
	mu  sync.RWMutex
	at  *C.uint8_t
	len int
}

func (l *Lent) end() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at, l.len = nil, 0
}

// Len is the number of bytes.
func (l *Lent) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.len
}

// Keep copies the secret into one of your own, outside Go's memory. Close it.
func (l *Lent) Keep() (*Secret, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.at == nil {
		return nil, ErrClosed
	}
	s, err := newSecret(max(l.len, 1))
	if err != nil {
		return nil, err
	}
	C.asrgo_copy(s.at, l.at, C.size_t(l.len))
	s.len = l.len
	return s, nil
}

// WriteToFile writes the secret to f, a pipe or a file, without passing it through Go's memory.
func (l *Lent) WriteToFile(f *os.File) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.at == nil {
		return ErrClosed
	}
	conn, err := f.SyscallConn()
	for done := 0; err == nil && done < l.len; {
		var n int
		n, err = transfer(conn.Write, func(fd uintptr) C.int64_t {
			return C.asrgo_write(C.int(fd), l.at, C.size_t(done), C.size_t(l.len-done))
		})
		if err == nil && n == 0 {
			err = io.ErrShortWrite
		}
		done += n
	}
	return err
}

// CopyTo copies the secret **into Go's memory**, for a library that takes nothing else, and gives the number
// of bytes. dst must have room for all of it, or nothing is copied. Make dst once, of the right length, so that
// Go does not copy it, and call Wipe on it as soon as you can.
func (l *Lent) CopyTo(dst []byte) (int, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.at == nil {
		return 0, ErrClosed
	}
	if len(dst) < l.len {
		return 0, io.ErrShortBuffer
	}
	if l.len > 0 {
		C.asrgo_copy(at(dst), l.at, C.size_t(l.len))
	}
	return l.len, nil
}

// Wipe overwrites b, in a way that the compiler does not leave out.
func Wipe(b []byte) { wipe(b) }
