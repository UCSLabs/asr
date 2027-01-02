// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

//go:build linux && amd64

package asr

// #include "shim.h"
import "C"

import "runtime/cgo"

// lending is one function that is lent a secret, for one call into ASR.
type lending struct {
	f        func(*Lent) error
	err      error
	panicked any
}

// lend makes a call that lends a secret to f, and gives what f failed with, if it did.
func lend(name string, f func(*Lent) error, call func(C.uintptr_t) C.int32_t) error {
	if f == nil {
		return errNoFunction
	}
	l := &lending{f: f}
	handle := cgo.NewHandle(l)
	defer handle.Delete()
	code := call(C.uintptr_t(handle))
	if l.panicked != nil {
		panic(l.panicked)
	}
	if l.err != nil {
		return l.err
	}
	return failed(name, code)
}

// contain ends the program if a callback was left by runtime.Goexit: it would unwind through ASR, whose locks
// would stay held. A panic is given to caught.
func contain(finished *bool, caught func(any)) {
	if *finished {
		return
	}
	p := recover()
	if p == nil {
		C.asrgo_abort(C.CString("a function that ASR called left by runtime.Goexit"))
	}
	caught(p)
}

// back ends the program unless a callback returned to ASR in the ordinary way. It is the outermost frame of each,
// as contain cannot see everything: recover gives it a deferred function's panic while a Goexit is under way, and
// Go resumes the Goexit after that; and what caught calls can be left in either way too.
func back(returned *bool) {
	if !*returned {
		C.asrgo_abort(C.CString("a function that ASR called was left by a panic or by runtime.Goexit"))
	}
}

//export asrgoLend
func asrgoLend(handle C.uintptr_t, secret *C.uint8_t, n C.size_t) C.int32_t {
	returned := false
	defer back(&returned)
	code := lendTo(handle, secret, n)
	returned = true
	return code
}

func lendTo(handle C.uintptr_t, secret *C.uint8_t, n C.size_t) (code C.int32_t) {
	l := cgo.Handle(handle).Value().(*lending)
	lent := &Lent{at: secret, len: int(n)}
	finished := false
	defer contain(&finished, func(p any) { l.panicked, code = p, 1 })
	defer lent.end()
	l.err = l.f(lent)
	finished = true
	if l.err != nil {
		return 1
	}
	return 0
}

//export asrgoEvent
func asrgoEvent(handle C.uintptr_t, e *C.asr_event) {
	returned := false
	defer back(&returned)
	tell(handle, e)
	returned = true
}

func tell(handle C.uintptr_t, e *C.asr_event) {
	finished := false
	defer contain(&finished, func(p any) {
		print("asr: OnEvent panicked: ")
		if err, ok := p.(error); ok {
			println(err.Error())
		} else if s, ok := p.(string); ok {
			println(s)
		}
		C.asrgo_abort(C.CString("OnEvent panicked"))
	})
	cgo.Handle(handle).Value().(func(Event))(Event{
		Kind:       text(e.kind),
		Capability: text(e.capability),
		Code:       Code(e.error),
		FromState:  State(e.from_state),
		ToState:    State(e.to_state),
		Context:    text(e.context),
	})
	finished = true
}
