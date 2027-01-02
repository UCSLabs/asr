// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// What a function that ASR called destroys is closed, whoever made the call: this program's copy of asr.hpp, that
// of a library of its own, both built with hidden visibility, or asr.h itself. crates/asr-ffi/tests/c/run.sh
// builds and runs it as sdk_test, and once more as modules_test_dlopen, whose library is a plug-in.
//
// Usage: modules_test POLICY SIGNATURE ANCHOR WORKDIR   (as sdk_test)
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <optional>
#include <thread>

#include "modules_test.hpp"

namespace {

int failures = 0;

void check(bool good, const char* what, int line) {
    if (!good) {
        std::fprintf(stderr, "modules_test.cpp:%d: CHECK failed: %s\n", line, what);
        failures++;
    }
}
#define CHECK(cond) check((cond), #cond, __LINE__)

using block = std::vector<std::uint8_t>;

block read(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        std::perror(path);
        std::exit(2);
    }
    return {std::istreambuf_iterator<char>(file), {}};
}

constexpr std::uint16_t password = ASR_CLASS_RECOVERABLE_PASSWORD;
const block passphrase{'l', 'o', 'n', 'g', ' ', 'e', 'n', 'o', 'u', 'g', 'h', ' ', 'f', 'o', 'r', ' ', 'i', 't'};

/// More secrets than a vault holds at once (1,024), so that those left open would run it out.
constexpr int many = 1100;

/// Whether every one of `many` secrets opens, when `lend` destroys each inside a function that ASR called.
template <typename Lend>
bool all_open(asr::vault& vault, const asr::object_id& id, Lend&& lend) {
    for (int i = 0; i < many; i++) {
        try {
            std::optional<asr::secret> one(vault.open_stored(id, password));
            lend([&] { one.reset(); });
        } catch (const asr::error& e) {
            std::fprintf(stderr, "secret %d: %s\n", i + 1, e.what());
            return false;
        }
    }
    return true;
}

/// A vault made through asr.h itself, with one open secret to lend.
struct raw {
    asr_runtime* runtime = nullptr;
    asr_vault* vault = nullptr;
    asr_handle secret = 0;

    raw(const asr_open_args& args, const std::string& dir) {
        const auto ok = [](std::int32_t code) {
            if (code != ASR_OK) {
                std::fprintf(stderr, "asr.h: %s\n", asr::error::name(code).c_str());
                std::exit(1);
            }
        };
        const asr_buf pass{passphrase.data(), passphrase.size()};
        const auto nothing = [](void*, const std::uint8_t*, std::size_t) -> std::int32_t { return 0; };
        ok(asr_open(ASR_ABI_MAJOR, ASR_ABI_MINOR, &args, &runtime));
        ok(asr_vault_create(runtime, {dir.data(), dir.size()}, {"personal", 8}, pass, nothing, nullptr, &vault));
        ok(asr_vault_unlock(vault, pass));
        asr_object_id id{};
        ok(asr_vault_store(vault, password, pass, &id));
        ok(asr_vault_open_stored(vault, &id, password, &secret));
    }
    ~raw() {
        asr_vault_close(vault);
        asr_close(runtime);
    }
    raw(const raw&) = delete;
    raw& operator=(const raw&) = delete;

    void lend(std::function<void()> f) const {
        const auto call = [](void* context, const std::uint8_t*, std::size_t) -> std::int32_t {
            (*static_cast<std::function<void()>*>(context))();
            return 0;
        };
        CHECK(asr_vault_with_plaintext(vault, secret, call, &f) == ASR_OK);
    }
};

}  // namespace

int main(int argc, char** argv) {
    if (argc != 5) {
        std::fprintf(stderr, "usage: modules_test POLICY SIGNATURE ANCHOR WORKDIR\n");
        return 2;
    }
    const block policy = read(argv[1]);
    const block signature = read(argv[2]);
    const block anchor = read(argv[3]);
    const std::string work = argv[4];
    const std::string floor = work + "/floor";

    asr::runtime::create_floor(floor, "example-client", "example-client");
    asr::options options;
    options.product = "example-client";
    options.trust_domain = ASR_DOMAIN_PERSONAL_SECRETS;
    options.policy_id = "example-client";
    options.policy = policy;
    options.signature = signature;
    options.anchors = {anchor};
    options.floor_dir = floor;
    asr::runtime rt(options);

    const auto fresh = [&](const char* name) {
        asr::vault vault = rt.create_vault(work + "/" + name, "personal", passphrase, [](asr::view) {});
        vault.unlock(passphrase);
        return vault;
    };
    const auto is_free = [&](const char* name) {
        try {
            static_cast<void>(rt.open_vault(work + "/" + name, "personal"));
            return true;
        } catch (const asr::error&) {
            return false;
        }
    };

    // The library opens no runtime, and meets its first error where ASR refuses to name it. It names the next.
    {
        asr::vault vault = fresh("names");
        const asr::secret outer = vault.open_stored(vault.store(password, passphrase), password);
        std::string within;
        outer.with_plaintext([&](asr::view) { within = error_there(vault); });
        CHECK(within.ends_with(": unknown code"));
        static_cast<void>(vault.close());
        CHECK(error_there(vault).ends_with(": handle invalid"));
    }

    // The library makes the call, and this program destroys: closed when the call returns, not at the next one.
    {
        std::optional<asr::vault> vault(fresh("library"));
        const asr::object_id id = vault->store(password, passphrase);
        const asr::secret outer = vault->open_stored(id, password);
        CHECK(all_open(*vault, id, [&](auto f) { lend_there(outer, f); }));
        // Closed by the library's copy, as its call returns: is_free would close it only after it was refused.
        lend_there(outer, [&] { vault.reset(); });
        CHECK(is_free("library"));
    }

    // The call is made through asr.h: closed at the thread's next call through the kit, or when it ends.
    {
        const asr_buf anchors{anchor.data(), anchor.size()};
        asr_open_args args{};
        args.product = args.policy_id = {"example-client", 14};
        args.trust_domain = ASR_DOMAIN_PERSONAL_SECRETS;
        args.policy = {policy.data(), policy.size()};
        args.signature = {signature.data(), signature.size()};
        args.anchors = &anchors;
        args.anchor_count = 1;
        args.floor_dir = {floor.data(), floor.size()};
        const raw other(args, work + "/raw");

        std::optional<asr::vault> vault(fresh("beside"));
        const asr::object_id id = vault->store(password, passphrase);
        CHECK(all_open(*vault, id, [&](auto f) { other.lend(f); }));
        std::thread([&] { other.lend([&] { vault.reset(); }); }).join();
        CHECK(is_free("beside"));
    }

    if (failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    std::puts("modules_test: all checks passed");
    return 0;
}
