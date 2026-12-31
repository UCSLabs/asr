# ASR from C++ and from Go

Two kits over the [C ABI](c-abi.md): [`sdk/cpp`](../sdk/cpp) and [`sdk/go`](../sdk/go). `asr.h` is the contract, and all of it holds. **Linux x86-64 only. No product uses either.**

Both cover all 28 functions. Neither parses anything, so neither has a fuzz target: the C fuzz harness covers the parsers behind them.

## What both do

| | C++ | Go |
|---|---|---|
| **Objects are closed** | By the destructor, or `close()` | By `Close`, which code must call. The collector closes what was forgotten, some time or never |
| **An error** | Thrown as `asr::error`, with `code()` | Returned. `errors.Is(err, asr.ErrHandleInvalid)` |
| **A secret comes out** | Lent to your function as a `std::span`, until it returns | Lent to your function as a `*Lent`, which is empty once it returned |
| **A secret goes in** | A `std::span` over your memory, which you wipe | A `*Secret`, outside Go's memory: locked, not in core dumps, wiped by `Close` |
| **Your function throws or panics** | The call ends first, then it is thrown | The call ends first, then it panics |
| **`on_event` throws or panics** | The program ends | The program ends |

A function that is lent a secret, and `on_event`, must not call ASR, nor wait for a thread or goroutine that does (`asr.h`).

## C++

C++20, header only. In a product's `CMakeLists.txt`:

```cmake
add_subdirectory(<repository>/sdk/cpp asr)
target_link_libraries(app PRIVATE asr::asr)
```

CMake stops on anything but Linux x86-64. It builds `libasr_ffi.a` from the checkout with cargo, in release mode from the lock file. `ASR_LIBRARY` names one that you built; `ASR_GUARDED_MEMORY` builds guard pages and `memfd_secret` in.

```cpp
asr::runtime rt(options);                          // first, before the program starts a thread
asr::vault vault = rt.open_vault(dir, "personal");
vault.unlock(passphrase);
asr::secret secret = vault.open_stored(id, ASR_CLASS_RECOVERABLE_PASSWORD);
secret.with_plaintext([&](asr::view bytes) { log_in(bytes); });
```

A `secret`, `vault` or `bytes` destroyed inside a function that ASR called is closed when that call returns, as ASR refuses a close there. That holds too if another module made the call, such as a library of yours with the kit in it, whatever visibility
either is built with. Three cases take longer: the close then comes with the thread's next call through the module that destroyed it, or when the thread ends. Until then a secret stays open and a vault locked.

- The call was made through `asr.h` itself.
- Your build hides the kit's `asr::detail::closes_1`, as a linker version script does.
- One of the two is a plug-in, loaded with `dlopen`. Link the program with `-Wl,--export-dynamic-symbol=_ZN3asr6detail8closes_1E`, and the close comes when the call returns, as elsewhere. Both must use one `libasr_ffi.so` (below).

**Do not move, replace or destroy a `runtime` inside a function that ASR called for it.** The kit still uses it after your function returns. The event handler lives as long as the last object that can tell it something.

**Objects do not cross between copies of ASR.** A plug-in that is linked with `libasr_ffi.a` and loaded with `dlopen` can have its own copy, and would take an object of the program's for one of its own ([c-abi.md](c-abi.md)).

A `runtime`, `vault` or `secret` may be a static or `thread_local` object: the kit keeps nothing that is destroyed before it.

## Go

In a product's `go.mod`, where the module's version means nothing and the path is that of a checkout of this repository:

```text
require github.com/UCSLabs/asr/sdk/go v0.0.0

replace github.com/UCSLabs/asr/sdk/go => <repository>/sdk/go
```

**Vendoring is not supported.** The kit takes `asr.h` from the checkout, outside its module, and `go mod vendor` does not copy it: `go build -mod=vendor` then fails with `asr.h: No such file or directory`.

The build, for a binary that passes a release's check:

```
cargo build --release --locked -p asr-ffi          # in this repository
CGO_ENABLED=1 CGO_LDFLAGS=-L<target>/release go build -trimpath -buildmode=pie \
  -ldflags="-linkmode=external '-extldflags=-Wl,-z,relro,-z,now'" -o dist/my-app ./cmd/my-app
```

It links glibc dynamically. The kit works in one static file too (`-static-pie`), but a release's check refuses every static program.

```go
pass, err := asr.ReadSecretLine(os.Stdin, 1024)    // never through Go's memory
defer pass.Close()
err = vault.Unlock(pass)
err = vault.WithPlaintext(h, func(l *asr.Lent) error { return l.WriteToFile(pipe) })
```

- **No secret is in Go's memory,** where the collector copies it and nothing wipes it, unless you ask: `Lent.CopyTo`, for a library that takes nothing else. Use `Wipe` on that slice. `TakeSecret` is for bytes that are in Go's memory already.
- **`ReadSecretLine` wants a whole line.** A file that ends before any byte is `io.EOF`, and one that ends inside the line is `io.ErrUnexpectedEOF`, so a closed input is never an empty passphrase, which ASR would take.
  It leaves out the line's end, `\n` or `\r\n`. For a file with no line's end, use `ReadSecret`: there an empty file is an empty secret.
- **No slice over ASR's memory is given out.** An earlier plan in `c-abi.md` had one. A Go slice can be kept, and would then point at memory that is gone. It would also need Go's `unsafe` package, which the kit does not import; a test holds it to that.
- **A `Secret` that cannot be locked is refused,** never kept in memory that is not. Raise `RLIMIT_MEMLOCK`.
- **`runtime.Goexit` in a function that is lent a secret ends the program,** `t.Fatal` in a test included, and also when a deferred function panics on the way. It would unwind through ASR and leave the vault's lock held, and Go has no way to stop it. The same holds for `OnEvent`.
- **A Go program has threads before `main` runs,** so `asr.h`'s advice to open ASR before the first thread cannot be followed. If a thread starts or ends meanwhile, `ProtectFromDebuggers` may be refused.
- A `Secret` closed while a call uses it is wiped when that call returns. `Vault.Close` and `Runtime.Close` inside a function that ASR called are refused with `ErrInvalidState`: close them after it.
- `OnEvent` is kept for the life of the process, once `Open` succeeded.

## Tests

`crates/asr-ffi/tests/c/run.sh sdk`, which we run on every change: C++ under AddressSanitizer and UndefinedBehaviorSanitizer with leak checking (one program over every function, and one with a library of its own, both of those built with hidden visibility), a product's CMake build, `gofmt`, `go vet`, `go test` plain, with `-race` and with `-asan`, and a Go product built by the recipe above, run, and checked with `asr-inspect`.
A static PIE is built and run too, and the check has to refuse it. A machine without a static C library skips it, unless `ASR_REQUIRE_STATIC_LIBC` is set. The library
under them is the plain build; the C test program is what runs it instrumented.
