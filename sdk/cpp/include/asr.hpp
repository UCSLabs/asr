// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// asr.hpp: ASR for C++20, over the C ABI (asr.h). Header only.
//
// asr.h is the contract, and all of it holds here. What this header adds:
//
// - Every object is owned by one C++ object, which closes it when it is destroyed. They can be moved and not
//   copied. After a move or close() an object is empty, and ASR refuses every call on it.
// - A code other than ASR_OK is thrown as asr::error.
// - A secret is lent to your function as a std::span that is valid only until it returns. Copy nothing you do
//   not need. An exception that your function throws does not cross ASR: the call ends, and then throws it.
// - What you pass in is borrowed for the call. A passphrase or plaintext is yours to wipe.
//
// Threads: as asr.h says. Moving or destroying an object while another thread uses it is, as always, an error
// that nothing here catches; close() from another thread is not, and takes effect when calls in progress return.
//
// A runtime must stay where it is while one of its own functions runs, on the same thread too: do not move, replace
// or destroy it inside a function that ASR called for it. A secret, vault or bytes may be destroyed there.
//
// Objects belong to the copy of ASR that made them. Never hand one to a module that has a copy of its own.
#ifndef ASR_HPP
#define ASR_HPP

#include <algorithm>
#include <array>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <iterator>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "asr.h"

namespace asr {

using view = std::span<const std::uint8_t>;
using object_id = std::array<std::uint8_t, ASR_OBJECT_ID_LEN>;

/// A call that ASR refused or that failed. what() is the call and ASR's name for the code: never a
/// secret, nor anything that you passed in.
class error : public std::runtime_error {
public:
    error(std::int32_t code, const char* call)
        : std::runtime_error(std::string(call) + ": " + name(code)), code_(code) {}

    /// ASR_E_*.
    [[nodiscard]] std::int32_t code() const noexcept { return code_; }

    /// ASR's name for a code. "unknown code" for one that it has not, and inside a function that ASR called if
    /// this module has asked for no name before: a module that opens no runtime may not have.
    [[nodiscard]] static std::string name(std::int32_t code) {
        const std::vector<std::string>* const all = names();
        const auto at = static_cast<std::size_t>(code);
        return all == nullptr || code < 0 || at >= all->size() ? "unknown code" : (*all)[at];
    }

private:
    friend class runtime;
    // Read once by each module, and before its first runtime: ASR refuses to be asked from inside a function that
    // it called. Null then, and read at the next call. Never destroyed: a static object may still call ASR, and
    // fail, after this would have been.
    static const std::vector<std::string>* names() {
        constinit static std::atomic<const std::vector<std::string>*> kept{nullptr};
        const std::vector<std::string>* all = kept.load(std::memory_order_acquire);
        if (all != nullptr) {
            return all;
        }
        auto read = std::make_unique<std::vector<std::string>>();
        asr_str text{};
        for (std::int32_t code = 0; asr_error_name(code, &text) == ASR_OK; code++) {
            read->emplace_back(text.ptr, text.len);
        }
        if (read->empty()) {
            return nullptr;
        }
        // Another thread may have been first: then its list is the one.
        if (kept.compare_exchange_strong(all, read.get(), std::memory_order_acq_rel, std::memory_order_acquire)) {
            all = read.release();
        }
        return all;
    }

    std::int32_t code_;
};

/// What ASR tells of. The strings are valid only during the call.
struct event {
    std::string_view kind;
    std::string_view capability;
    std::int32_t error;
    std::int32_t from_state;
    std::int32_t to_state;
    std::string_view context;
};

/// Called from any thread that calls ASR, and by several at once. It must not call ASR. If it throws, the
/// program ends (std::terminate).
using event_handler = std::function<void(const event&)>;

namespace detail {

using handler_ptr = std::shared_ptr<const event_handler>;

/// A close that waits. ASR refuses every call from inside a function that it called, a close included. What a
/// destructor would close there is kept, and closed when that function's call has returned, on the same thread.
///
/// Modules built apart, by other compilers too, may share a list of these: nothing here depends on a library's
/// types, and `close` is the code of the module that made it.
struct later {
    bool (*close)(later*) noexcept;  ///< Closes, deletes this and gives true; or gives false if ASR still refuses.
    later* next;
};

/// What waits on this thread. Visible whatever the visibility a module is built with, so that a program and the
/// libraries that it is linked with have one list: the function may have been called through another module than the
/// one that closes. A plug-in that is loaded with dlopen has a list of its own, unless the program is linked with
/// `-Wl,--export-dynamic-symbol=_ZN3asr6detail8closes_1E` (docs/cpp-and-go.md). Give it another name if `later`
/// changes, there too.
///
/// It has no destructor. Static objects, and thread_local ones made earlier, are destroyed after it would have
/// been, and use it. Nothing is leaked: see last_chance.
[[gnu::visibility("default")]] inline constinit thread_local later* closes_1 = nullptr;

/// Whether a function that ASR called is running on this thread. Only ASR knows: the call may have been made
/// through another module, or through asr.h itself. It refuses this question exactly then.
inline bool inside() noexcept {
    asr_str name{};
    return asr_error_name(ASR_OK, &name) == ASR_E_INVALID_STATE;
}

/// Close what waits, but for what ASR still refuses.
inline void settle() noexcept {
    later* refused = nullptr;
    // Each is off the list before it runs: a close can tell of an event, whose handler may come back here.
    while (closes_1 != nullptr) {
        later* const one = std::exchange(closes_1, closes_1->next);
        if (!one->close(one)) {
            one->next = std::exchange(refused, one);
        }
    }
    closes_1 = refused;
}

/// Closes what waits when the thread ends. A call through this header does it as it returns; after one through
/// asr.h there may be no other.
struct last_chance {
    last_chance() noexcept = default;
    ~last_chance() { settle(); }
    last_chance(const last_chance&) = delete;
    last_chance& operator=(const last_chance&) = delete;
};

inline void watch() noexcept {
    // Made once for each thread, and never touched again: at the end of the program it may be gone already.
    constinit thread_local bool watched = false;
    if (!watched) {
        watched = true;
        thread_local const last_chance end;
        static_cast<void>(end);
    }
}

template <typename F>
struct closing : later {
    explicit closing(F f) noexcept : later{run, nullptr}, what(std::move(f)) {}
    static bool run(later* self) noexcept {
        if (inside()) {
            return false;
        }
        const std::unique_ptr<closing> me(static_cast<closing*>(self));
        me->what();
        return true;
    }
    F what;
};

/// Close something from a destructor: now, or as soon as ASR allows it. Without memory to note it, the
/// program ends, as no secret may be left open unnoticed.
template <typename F>
void dispose(F close) noexcept {
    if (!inside()) {
        close();
        settle();
        return;
    }
    auto* const one = new closing<F>(std::move(close));
    one->next = std::exchange(closes_1, one);
    watch();
}

inline void check(std::int32_t code, const char* call) {
    settle();
    if (code != ASR_OK) {
        throw error(code, call);
    }
}

inline asr_buf buf(view bytes) noexcept { return {bytes.data(), bytes.size()}; }
inline asr_str str(std::string_view text) noexcept { return {text.data(), text.size()}; }
inline std::string_view text(asr_str s) noexcept {
    return s.len == 0 ? std::string_view{} : std::string_view{s.ptr, s.len};
}

/// Lends a secret to `f`, and holds what `f` throws until ASR has returned: nothing may unwind through ASR.
template <typename F>
struct lender {
    F& f;
    std::exception_ptr thrown;

    static std::int32_t call(void* context, const std::uint8_t* secret, std::size_t len) noexcept {
        auto* self = static_cast<lender*>(context);
        try {
            self->f(view{secret, len});
            return 0;
        } catch (...) {
            self->thrown = std::current_exception();
            return 1;
        }
    }

    void check(std::int32_t code, const char* call) const {
        if (thrown) {
            settle();
            std::rethrow_exception(thrown);
        }
        detail::check(code, call);
    }
};

/// One ASR object, and the handler that it tells of its close. ASR never reuses the value and refuses a closed
/// one, so a stale one does no harm.
template <typename T, std::int32_t (*Close)(T*)>
class owned {
public:
    owned() noexcept = default;
    owned(T* object, handler_ptr events) noexcept : object_(object), events_(std::move(events)) {}
    owned(owned&& other) noexcept
        : object_(std::exchange(other.object_, nullptr)), events_(std::move(other.events_)) {}
    owned& operator=(owned&& other) noexcept {
        if (this != &other) {
            reset();
            object_ = std::exchange(other.object_, nullptr);
            events_ = std::move(other.events_);
        }
        return *this;
    }
    owned(const owned&) = delete;
    owned& operator=(const owned&) = delete;
    ~owned() { reset(); }

    [[nodiscard]] T* get() const noexcept { return object_; }
    [[nodiscard]] const handler_ptr& events() const noexcept { return events_; }
    /// The first close's code. The object keeps its value: ASR refuses it from here on.
    std::int32_t close() const noexcept { return Close(object_); }

private:
    void reset() noexcept {
        if (object_ != nullptr) {
            dispose([object = object_, events = events_] { static_cast<void>(Close(object)); });
        }
    }
    T* object_ = nullptr;
    handler_ptr events_;
};

}  // namespace detail

/// A function that is lent a secret.
template <typename F>
concept secret_reader = std::invocable<F&, view>;

/// Bytes that ASR made: an object, a keyring, a signature or a public key. Never a secret.
class bytes {
public:
    bytes() noexcept = default;
    bytes(bytes&& other) noexcept : raw_(std::exchange(other.raw_, asr_bytes{})) {}
    bytes& operator=(bytes&& other) noexcept {
        if (this != &other) {
            reset();
            raw_ = std::exchange(other.raw_, asr_bytes{});
        }
        return *this;
    }
    bytes(const bytes&) = delete;
    bytes& operator=(const bytes&) = delete;
    ~bytes() { reset(); }

    /// Valid as long as this object.
    [[nodiscard]] view get() const noexcept { return {raw_.ptr, raw_.len}; }

private:
    friend class vault;
    friend class runtime;
    friend class secret;
    void reset() noexcept {
        if (raw_.ptr != nullptr) {
            detail::dispose([raw = raw_]() mutable { static_cast<void>(asr_bytes_free(&raw)); });
        }
    }
    asr_bytes raw_{};
};

namespace detail {
inline void on_event(void* context, const asr_event* e) noexcept {
    const auto& handler = *static_cast<const event_handler*>(context);
    handler({text(e->kind), text(e->capability), e->error, e->from_state, e->to_state, text(e->context)});
}
}  // namespace detail

/// What a runtime needs (asr_open_args). All but on_event is borrowed for the call.
struct options {
    std::string_view product;
    std::uint32_t trust_domain = 0;  ///< ASR_DOMAIN_*
    std::string_view policy_id;
    view policy;
    view signature;
    std::vector<view> anchors;
    std::string_view floor_dir;
    std::uint32_t harden = 0;  ///< ASR_HARDEN_*
    std::vector<view> contexts;
    event_handler on_event;
};

struct capability {
    std::int32_t status;      ///< ASR_CAPABILITY_*
    std::string_view reason;  ///< Why it is not available. Valid for the life of the process.
};

/// A secret that is open in a vault. Destroying it drops the secret there: at once, or, inside a function that
/// ASR called, when that call returns (docs/cpp-and-go.md says when, if it was made through asr.h). It may
/// outlive its vault, which dropped the secret then.
class secret {
public:
    secret(secret&& other) noexcept
        : vault_(other.vault_), handle_(std::exchange(other.handle_, 0)), events_(std::move(other.events_)) {}
    secret& operator=(secret&& other) noexcept {
        if (this != &other) {
            reset();
            vault_ = other.vault_;
            handle_ = std::exchange(other.handle_, 0);
            events_ = std::move(other.events_);
        }
        return *this;
    }
    secret(const secret&) = delete;
    secret& operator=(const secret&) = delete;
    ~secret() { reset(); }

    /// Lend the plaintext to `f`. A key that may not be exported is refused.
    template <secret_reader F>
    void with_plaintext(F&& f) const {
        detail::lender<std::remove_reference_t<F>> lend{f, nullptr};
        lend.check(asr_vault_with_plaintext(vault_, handle_, lend.call, &lend), "with_plaintext");
    }

    /// Sign with a key that may not be exported, under options::contexts[context].
    [[nodiscard]] std::vector<std::uint8_t> sign(view message, std::uint32_t context) const {
        bytes made;
        detail::check(asr_vault_sign(vault_, handle_, detail::buf(message), context, &made.raw_), "sign");
        const view all = made.get();
        return {all.begin(), all.end()};
    }

private:
    friend class vault;
    secret(asr_vault* vault, asr_handle handle, detail::handler_ptr events) noexcept
        : vault_(vault), handle_(handle), events_(std::move(events)) {}
    void reset() noexcept {
        if (handle_ != 0) {
            detail::dispose([vault = vault_, handle = handle_, events = events_] {
                static_cast<void>(asr_vault_release(vault, handle));
            });
        }
    }
    asr_vault* vault_;
    asr_handle handle_;
    // A call on this secret may still be running, and tell of something, when the vault is destroyed.
    detail::handler_ptr events_;
};

/// A new signing key in a stored vault.
struct stored_key {
    object_id id;
    bytes public_key;
};

/// An object of an unstored vault, for you to keep. Keep the id where whoever can write your objects cannot
/// change it (asr.h).
struct sealed_object {
    object_id id;
    bytes object;
};

/// A new signing key of an unstored vault.
struct sealed_key {
    object_id id;
    bytes object;
    bytes public_key;
};

class vault {
public:
    [[nodiscard]] std::int32_t state() const {
        std::int32_t out = -1;
        detail::check(asr_vault_state(raw(), &out), "state");
        return out;
    }
    void unlock(view passphrase) {
        detail::check(asr_vault_unlock(raw(), detail::buf(passphrase)), "unlock");
    }
    void lock() { detail::check(asr_vault_lock(raw()), "lock"); }
    void recover(view recovery_secret) {
        detail::check(asr_vault_recover(raw(), detail::buf(recovery_secret)), "recover");
    }
    void reset_passphrase(view recovery_secret, view new_passphrase) {
        detail::check(asr_vault_reset_passphrase(raw(), detail::buf(recovery_secret),
                                                 detail::buf(new_passphrase)),
                      "reset_passphrase");
    }
    /// The new recovery secret is lent to `f` before anything changes. If `f` throws, nothing changes.
    template <secret_reader F>
    void reset_passphrase_and_recovery_secret(view recovery_secret, view new_passphrase, F&& f) {
        detail::lender<std::remove_reference_t<F>> lend{f, nullptr};
        lend.check(asr_vault_reset_passphrase_and_recovery_secret(
                       raw(), detail::buf(recovery_secret), detail::buf(new_passphrase), lend.call, &lend),
                   "reset_passphrase_and_recovery_secret");
    }
    /// As above.
    template <secret_reader F>
    void change_recovery_secret(view passphrase, F&& f) {
        detail::lender<std::remove_reference_t<F>> lend{f, nullptr};
        lend.check(asr_vault_change_recovery_secret(raw(), detail::buf(passphrase), lend.call, &lend),
                   "change_recovery_secret");
    }

    // A stored vault.

    [[nodiscard]] object_id store(std::uint16_t secret_class, view plaintext) {
        asr_object_id id{};
        detail::check(asr_vault_store(raw(), secret_class, detail::buf(plaintext), &id), "store");
        return std::to_array(id.bytes);
    }
    [[nodiscard]] secret open_stored(const object_id& id, std::uint16_t secret_class) {
        const asr_object_id wanted = c_id(id);
        asr_handle handle = 0;
        detail::check(asr_vault_open_stored(raw(), &wanted, secret_class, &handle), "open_stored");
        return {raw(), handle, raw_.events()};
    }
    [[nodiscard]] stored_key new_signing_key() {
        asr_object_id id{};
        stored_key out{};
        detail::check(asr_vault_new_signing_key(raw(), &id, &out.public_key.raw_), "new_signing_key");
        out.id = std::to_array(id.bytes);
        return out;
    }

    // An unstored vault: you keep the keyring and the objects.

    /// Store it again after each call that asr.h names.
    [[nodiscard]] bytes keyring() const {
        bytes out;
        detail::check(asr_vault_keyring(raw(), &out.raw_), "keyring");
        return out;
    }
    [[nodiscard]] sealed_object seal_object(std::uint16_t secret_class, view plaintext) {
        asr_object_id id{};
        sealed_object out{};
        detail::check(asr_vault_seal_object(raw(), secret_class, detail::buf(plaintext), &id,
                                            &out.object.raw_),
                      "seal_object");
        out.id = std::to_array(id.bytes);
        return out;
    }
    /// `expected` is the id that ASR gave when it made the object you mean. Never take it from the object.
    [[nodiscard]] secret open_object(view object, std::uint16_t secret_class, const object_id& expected) {
        const asr_object_id wanted = c_id(expected);
        asr_handle handle = 0;
        detail::check(asr_vault_open_object(raw(), detail::buf(object), secret_class, &wanted, &handle),
                      "open_object");
        return {raw(), handle, raw_.events()};
    }
    [[nodiscard]] sealed_key new_signing_key_object() {
        asr_object_id id{};
        sealed_key out{};
        detail::check(asr_vault_new_signing_key_object(raw(), &id, &out.object.raw_, &out.public_key.raw_),
                      "new_signing_key_object");
        out.id = std::to_array(id.bytes);
        return out;
    }

    /// Close it now, and learn whether that worked. A second close throws.
    void close() { detail::check(raw_.close(), "close"); }

private:
    friend class runtime;
    vault(asr_vault* raw, detail::handler_ptr events) noexcept : raw_(raw, std::move(events)) {}
    [[nodiscard]] asr_vault* raw() const noexcept { return raw_.get(); }
    static asr_object_id c_id(const object_id& id) noexcept {
        asr_object_id out{};
        std::copy(id.begin(), id.end(), std::begin(out.bytes));
        return out;
    }

    detail::owned<asr_vault, asr_vault_close> raw_;
};

/// A new unstored vault, and its first keyring for you to store.
struct unstored_vault;

class runtime {
public:
    /// Verify the policy and start ASR. Call it first, before the program starts a thread (asr.h).
    explicit runtime(const options& o) {
        detail::handler_ptr events = o.on_event ? std::make_shared<const event_handler>(o.on_event) : nullptr;
        static_cast<void>(error::names());
        std::vector<asr_buf> anchors;
        for (const view anchor : o.anchors) {
            anchors.push_back(detail::buf(anchor));
        }
        std::vector<asr_buf> contexts;
        for (const view context : o.contexts) {
            contexts.push_back(detail::buf(context));
        }
        asr_open_args args{};
        args.product = detail::str(o.product);
        args.trust_domain = o.trust_domain;
        args.policy_id = detail::str(o.policy_id);
        args.policy = detail::buf(o.policy);
        args.signature = detail::buf(o.signature);
        args.anchors = anchors.data();
        args.anchor_count = anchors.size();
        args.floor_dir = detail::str(o.floor_dir);
        args.harden = o.harden;
        args.contexts = contexts.data();
        args.context_count = contexts.size();
        if (events) {
            args.on_event = detail::on_event;
            // ASR hands it back as it is, and on_event only reads it.
            args.event_context = const_cast<event_handler*>(events.get());
        }
        asr_runtime* raw = nullptr;
        detail::check(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &raw), "open");
        raw_ = detail::owned<asr_runtime, asr_close>(raw, std::move(events));
    }

    /// Make a product's policy floor, once, at install.
    static void create_floor(std::string_view dir, std::string_view product, std::string_view policy_id) {
        detail::check(asr_floor_create(detail::str(dir), detail::str(product), detail::str(policy_id)),
                      "create_floor");
    }

    [[nodiscard]] asr::capability capability(std::string_view name) const {
        std::int32_t status = ASR_CAPABILITY_NOT_IMPLEMENTED;
        asr_str reason{};
        detail::check(asr_capability(raw(), detail::str(name), &status, &reason), "capability");
        return {status, detail::text(reason)};
    }

    /// Create a vault in `dir` and open it. Its recovery secret is lent to `f`, once. If `f` throws, the vault
    /// is on the disk, is not opened, and nobody saw its recovery secret: delete it.
    template <secret_reader F>
    [[nodiscard]] vault create_vault(std::string_view dir, std::string_view name, view passphrase, F&& f) {
        detail::lender<std::remove_reference_t<F>> lend{f, nullptr};
        asr_vault* out = nullptr;
        lend.check(asr_vault_create(raw(), detail::str(dir), detail::str(name), detail::buf(passphrase),
                                    lend.call, &lend, &out),
                   "create_vault");
        return {out, raw_.events()};
    }
    [[nodiscard]] vault open_vault(std::string_view dir, std::string_view name) {
        asr_vault* out = nullptr;
        detail::check(asr_vault_open(raw(), detail::str(dir), detail::str(name), &out), "open_vault");
        return {out, raw_.events()};
    }

    /// Prefer a stored vault where you can (asr.h).
    template <secret_reader F>
    [[nodiscard]] unstored_vault create_unstored_vault(std::string_view name, view passphrase, F&& f);
    [[nodiscard]] vault open_keyring(std::string_view name, view keyring) {
        asr_vault* out = nullptr;
        detail::check(asr_vault_open_keyring(raw(), detail::str(name), detail::buf(keyring), &out),
                      "open_keyring");
        return {out, raw_.events()};
    }

    /// Close it now. Its vaults stay usable. A second close throws.
    void close() { detail::check(raw_.close(), "close"); }

private:
    [[nodiscard]] asr_runtime* raw() const noexcept { return raw_.get(); }

    detail::owned<asr_runtime, asr_close> raw_;
};

struct unstored_vault {
    asr::vault vault;
    bytes keyring;
};

template <secret_reader F>
unstored_vault runtime::create_unstored_vault(std::string_view name, view passphrase, F&& f) {
    detail::lender<std::remove_reference_t<F>> lend{f, nullptr};
    asr_vault* out = nullptr;
    bytes keyring;
    lend.check(asr_vault_create_unstored(raw(), detail::str(name), detail::buf(passphrase), lend.call, &lend,
                                         &keyring.raw_, &out),
               "create_unstored_vault");
    return {vault{out, raw_.events()}, std::move(keyring)};
}

}  // namespace asr

#endif  // ASR_HPP
