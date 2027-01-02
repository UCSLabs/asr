// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// The test program of asr.hpp. tests/c/run.sh builds and runs it, under AddressSanitizer and
// UndefinedBehaviorSanitizer with leak checking.
//
// Usage: sdk_test POLICY SIGNATURE ANCHOR WORKDIR   (as asr_test.c)
#include "asr.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <thread>
#include <type_traits>

namespace {

int failures = 0;

void check(bool good, const char* what, int line) {
    if (!good) {
        std::fprintf(stderr, "sdk_test.cpp:%d: CHECK failed: %s\n", line, what);
        failures++;
    }
}
#define CHECK(cond) check((cond), #cond, __LINE__)

template <typename F>
std::int32_t code_of(F&& f) {
    try {
        f();
    } catch (const asr::error& e) {
        return e.code();
    }
    return ASR_OK;
}

// Each in a heap block of exactly its length, so that a read past its end is reported.
using block = std::vector<std::uint8_t>;
block b(std::string_view text) { return {text.begin(), text.end()}; }
block copy(asr::view bytes) { return {bytes.begin(), bytes.end()}; }
bool same(asr::view a, std::string_view text) { return copy(a) == b(text); }

block read(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        std::perror(path);
        std::exit(2);
    }
    return {std::istreambuf_iterator<char>(file), {}};
}

const block passphrase = b("correct horse battery staple");
const block context = b("sdk-test/v1");
constexpr std::uint16_t password = ASR_CLASS_RECOVERABLE_PASSWORD;

struct mine {};

static_assert(!std::is_copy_constructible_v<asr::vault> && std::is_nothrow_move_constructible_v<asr::vault>);
static_assert(!std::is_copy_constructible_v<asr::runtime> && std::is_nothrow_move_constructible_v<asr::runtime>);
static_assert(!std::is_copy_constructible_v<asr::secret> && !std::is_copy_constructible_v<asr::bytes>);

void stored(asr::runtime& rt, const std::string& work) {
    const std::string dir = work + "/stored";
    // What the function throws comes out as it was, and no vault with it.
    bool thrown = false;
    try {
        static_cast<void>(rt.create_vault(work + "/refused", "personal", passphrase, [](asr::view) { throw mine{}; }));
    } catch (const mine&) {
        thrown = true;
    }
    CHECK(thrown);

    block recovery;
    asr::vault vault = rt.create_vault(dir, "personal", passphrase, [&](asr::view s) { recovery = copy(s); });
    CHECK(!recovery.empty());
    CHECK(vault.state() == ASR_STATE_SEALED);
    CHECK(code_of([&] { vault.unlock(b("wrong")); }) == ASR_E_AUTHENTICATION_FAILED);
    vault.unlock(passphrase);

    const asr::object_id id = vault.store(password, b("hunter2"));
    std::optional<asr::secret> secret = vault.open_stored(id, password);
    secret->with_plaintext([](asr::view s) { CHECK(same(s, "hunter2")); });
    // A call into ASR from inside is refused, and what refused it comes out.
    CHECK(code_of([&] { secret->with_plaintext([&](asr::view) { static_cast<void>(vault.state()); }); }) ==
          ASR_E_INVALID_STATE);
    secret->with_plaintext([&](asr::view s) {
        CHECK(s.size() == 7);
        try {
            vault.lock();
        } catch (const asr::error& e) {
            CHECK(std::string(e.what()) == "lock: invalid state");
        }
    });
    // A moved one works, and the one it was moved from is empty.
    asr::secret moved = std::move(*secret);
    moved.with_plaintext([](asr::view s) { CHECK(same(s, "hunter2")); });
    CHECK(code_of([&] { secret->with_plaintext([](asr::view) {}); }) == ASR_E_HANDLE_INVALID);
    secret.reset();
    moved.with_plaintext([](asr::view s) { CHECK(s.size() == 7); });

    const asr::stored_key key = vault.new_signing_key();
    CHECK(key.public_key.get().size() == 2592);
    const asr::secret signer = vault.open_stored(key.id, ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY);
    CHECK(signer.sign(b("message"), 0).size() == 4627);
    CHECK(code_of([&] { static_cast<void>(signer.sign(b("message"), 1)); }) != ASR_OK);
    CHECK(code_of([&] { signer.with_plaintext([](asr::view) { CHECK(false); }); }) == ASR_E_POLICY_VIOLATION);

    // Locked: what was open is gone.
    vault.lock();
    CHECK(code_of([&] { moved.with_plaintext([](asr::view) {}); }) != ASR_OK);

    const block second = b("another long passphrase");
    block changed;
    vault.reset_passphrase(recovery, second);
    vault.change_recovery_secret(second, [&](asr::view s) { changed = copy(s); });
    CHECK(code_of([&] { vault.reset_passphrase(recovery, passphrase); }) == ASR_E_AUTHENTICATION_FAILED);
    vault.reset_passphrase_and_recovery_secret(changed, passphrase, [&](asr::view s) { recovery = copy(s); });
    CHECK(recovery != changed);
    vault.unlock(passphrase);

    // One that outlives its vault is refused, and its end does no harm.
    asr::secret orphan = vault.open_stored(id, password);
    CHECK(code_of([&] { static_cast<void>(rt.open_vault(dir, "personal")); }) != ASR_OK);
    vault.close();
    CHECK(code_of([&] { vault.close(); }) == ASR_E_HANDLE_INVALID);
    CHECK(code_of([&] { orphan.with_plaintext([](asr::view) {}); }) == ASR_E_HANDLE_INVALID);
    asr::vault again = rt.open_vault(dir, "personal");
    vault = std::move(again);
    CHECK(vault.state() == ASR_STATE_SEALED);
    CHECK(code_of([&] { static_cast<void>(again.state()); }) != ASR_OK);
}

void unstored(asr::runtime& rt) {
    block recovery;
    block keyring;
    asr::object_id id{};
    block object;
    {
        asr::unstored_vault made =
            rt.create_unstored_vault("travel", passphrase, [&](asr::view s) { recovery = copy(s); });
        made.vault.unlock(passphrase);
        asr::sealed_object sealed = made.vault.seal_object(password, b("hunter2"));
        asr::bytes moved = std::move(sealed.object);
        CHECK(sealed.object.get().empty());
        id = sealed.id;
        object = copy(moved.get());
        moved = made.vault.keyring();
        keyring = copy(moved.get());
        const asr::sealed_key key = made.vault.new_signing_key_object();
        const asr::secret signer =
            made.vault.open_object(key.object.get(), ASR_CLASS_NON_EXPORTABLE_SIGNING_KEY, key.id);
        CHECK(!signer.sign(b("message"), 0).empty());
    }
    asr::vault vault = rt.open_keyring("travel", keyring);
    vault.unlock(passphrase);
    vault.open_object(object, password, id).with_plaintext([](asr::view s) { CHECK(same(s, "hunter2")); });
    // Another object than the one that is meant. The policy may quarantine for it, and recover ends that.
    asr::object_id other = id;
    other[0] ^= 1;
    CHECK(code_of([&] { static_cast<void>(vault.open_object(object, password, other)); }) ==
          ASR_E_INTEGRITY_FAILURE);
    if (vault.state() == ASR_STATE_QUARANTINED) {
        vault.recover(recovery);
    }
    CHECK(vault.state() != ASR_STATE_QUARANTINED);
    CHECK(code_of([&] { static_cast<void>(rt.open_keyring("travel", b("no keyring"))); }) != ASR_OK);
}

void threads(asr::runtime& rt, const std::string& work) {
    asr::vault vault = rt.create_vault(work + "/threads", "personal", passphrase, [](asr::view) {});
    vault.unlock(passphrase);
    const asr::object_id id = vault.store(password, b("hunter2"));
    std::atomic<int> read = 0;
    std::vector<std::thread> all;
    for (int i = 0; i < 4; i++) {
        all.emplace_back([&] {
            for (int n = 0; n < 20; n++) {
                vault.open_stored(id, password).with_plaintext([&](asr::view s) { read += same(s, "hunter2"); });
            }
        });
    }
    for (std::thread& t : all) {
        t.join();
    }
    CHECK(read == 80);
}

// What a product holds in a static or thread_local object is destroyed after what the kit made since, the kit's
// own state for the thread included. It is still usable there, and a close inside a function still waits.
struct held {
    std::optional<asr::runtime> rt;
    std::optional<asr::vault> vault;
    std::optional<asr::secret> outer;
    std::vector<asr::secret> inner;
    std::string dir;

    void fill(const asr::options& options, const std::string& in) {
        dir = in;
        rt.emplace(options);
        vault = rt->create_vault(dir, "personal", passphrase, [](asr::view) {});
        vault->unlock(passphrase);
        const asr::object_id id = vault->store(password, b("hunter2"));
        outer = vault->open_stored(id, password);
        for (int i = 0; i < 8; i++) {
            inner.push_back(vault->open_stored(id, password));
        }
        // So that the thread's list of what waits was used before.
        outer->with_plaintext([&](asr::view) { inner.pop_back(); });
    }
    void end() {
        outer->with_plaintext([&](asr::view s) {
            inner.clear();
            CHECK(same(s, "hunter2"));
        });
        // The names of the codes are there too.
        try {
            static_cast<void>(rt->capability("no-such-thing"));
            CHECK(false);
        } catch (const asr::error& e) {
            CHECK(std::string(e.what()) == "capability: invalid argument");
        }
        CHECK(code_of([&] { static_cast<void>(rt->open_vault(dir, "personal")); }) != ASR_OK);
        outer->with_plaintext([&](asr::view) { vault.reset(); });
        CHECK(code_of([&] { static_cast<void>(rt->open_vault(dir, "personal")); }) == ASR_OK);
        outer.reset();
        rt.reset();
    }
};

struct held_by_a_thread : held {
    ~held_by_a_thread() { end(); }
};

struct held_after_main : held {
    ~held_after_main() {
        if (!rt) {
            return;  // main did not get so far.
        }
        end();
        if (failures != 0) {
            std::_Exit(1);
        }
        std::puts("sdk_test: and those after main");
    }
};
held_after_main after_main;

}  // namespace

int main(int argc, char** argv) {
    if (argc != 5) {
        std::fprintf(stderr, "usage: sdk_test POLICY SIGNATURE ANCHOR WORKDIR\n");
        return 2;
    }
    const block policy = read(argv[1]);
    const block signature = read(argv[2]);
    const block anchor = read(argv[3]);
    const std::string work = argv[4];
    const std::string floor = work + "/floor";
    std::atomic<int> events = 0;

    CHECK(asr::error::name(ASR_E_HANDLE_INVALID) == "handle invalid");
    CHECK(asr::error::name(99) == "unknown code");
    CHECK(std::string(asr::error(ASR_E_HANDLE_INVALID, "close").what()) == "close: handle invalid");

    asr::runtime::create_floor(floor, "example-client", "example-client");
    asr::options options;
    options.product = "example-client";
    options.trust_domain = ASR_DOMAIN_PERSONAL_SECRETS;
    options.policy_id = "example-client";
    options.policy = policy;
    options.signature = signature;
    options.anchors = {anchor};
    options.floor_dir = floor;
    options.contexts = {context};
    options.on_event = [&](const asr::event& e) { events += !e.kind.empty() && !e.context.empty(); };

    asr::options unsigned_policy = options;
    unsigned_policy.signature = {};
    CHECK(code_of([&] { asr::runtime refused(unsigned_policy); }) == ASR_E_SIGNATURE_INVALID);

    std::optional<asr::runtime> rt(std::in_place, options);
    options.on_event = nullptr;  // The runtime has its own.
    CHECK(rt->capability("zeroize-on-drop").status == ASR_CAPABILITY_AVAILABLE);
    CHECK(!rt->capability("pkcs11").reason.empty());
    CHECK(code_of([&] { static_cast<void>(rt->capability("no-such-thing")); }) == ASR_E_INVALID_ARGUMENT);
    stored(*rt, work);
    unstored(*rt);
    threads(*rt, work);

    // What is destroyed inside a function that ASR called is closed when the call returns, not left open.
    {
        std::optional<asr::vault> vault(rt->create_vault(work + "/inside", "personal", passphrase, [](asr::view) {}));
        vault->unlock(passphrase);
        const asr::object_id id = vault->store(ASR_CLASS_RECOVERABLE_PASSWORD, b("hunter2"));
        const asr::secret outer = vault->open_stored(id, ASR_CLASS_RECOVERABLE_PASSWORD);
        // More than a vault holds at once, so handles left open would run it out.
        for (int i = 0; i < 5000; i++) {
            std::optional<asr::secret> inner(vault->open_stored(id, ASR_CLASS_RECOVERABLE_PASSWORD));
            outer.with_plaintext([&](asr::view) { inner.reset(); });
        }
        CHECK(code_of([&] { static_cast<void>(rt->open_vault(work + "/inside", "personal")); }) != ASR_OK);
        try {
            outer.with_plaintext([&](asr::view) {
                vault.reset();
                throw std::runtime_error("mine");
            });
            CHECK(false);
        } catch (const std::runtime_error&) {
        }
        CHECK(code_of([&] { static_cast<void>(rt->open_vault(work + "/inside", "personal")); }) == ASR_OK);
    }

    // A call on a secret may still be running, and tell of something, when another thread destroys its vault and
    // its runtime. So the handler lives as long as the secret.
    {
        const auto token = std::make_shared<int>(0);
        std::optional<asr::secret> last;
        {
            asr::options own = options;
            own.floor_dir = floor;
            own.on_event = [token](const asr::event&) {};
            asr::runtime its(own);
            asr::vault vault = its.create_vault(work + "/outlived", "personal", passphrase, [](asr::view) {});
            vault.unlock(passphrase);
            last = vault.open_stored(vault.store(password, b("hunter2")), password);
        }
        CHECK(token.use_count() > 1);
        CHECK(code_of([&] { last->with_plaintext([](asr::view) {}); }) == ASR_E_HANDLE_INVALID);
        last.reset();
        CHECK(token.use_count() == 1);
    }

    // One vault put in the place of another closes that one, whose runtime and handler are gone but for it.
    {
        const auto vault_of = [&](const char* name) {
            asr::options own = options;
            own.on_event = [&events](const asr::event&) { ++events; };
            asr::runtime its(own);
            return its.create_vault(work + "/" + name, "personal", passphrase, [](asr::view) {});
        };
        asr::vault vault = vault_of("first");
        vault.unlock(passphrase);
        CHECK(code_of([&] { static_cast<void>(rt->open_vault(work + "/first", "personal")); }) != ASR_OK);
        vault = vault_of("second");
        CHECK(vault.state() == ASR_STATE_SEALED);
        CHECK(code_of([&] { static_cast<void>(rt->open_vault(work + "/first", "personal")); }) == ASR_OK);
    }

    // A vault outlives its runtime, and still tells of what happens.
    asr::vault last = rt->create_vault(work + "/last", "personal", passphrase, [](asr::view) {});
    rt->close();
    CHECK(code_of([&] { rt->close(); }) == ASR_E_HANDLE_INVALID);
    rt.reset();
    const int before = events;
    last.unlock(passphrase);
    CHECK(events > before);

    std::thread([&] {
        thread_local held_by_a_thread its;
        its.fill(options, work + "/thread-local");
    }).join();
    after_main.fill(options, work + "/static");

    if (failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    std::puts("sdk_test: all checks passed");
    return 0;
}
