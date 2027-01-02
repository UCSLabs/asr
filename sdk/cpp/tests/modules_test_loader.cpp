// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// Makes modules_test's library a plug-in: loaded with dlopen, so not named when the program is linked. Both use
// one libasr_ffi.so. See modules_test.cpp.
#include <dlfcn.h>

#include <cstdio>
#include <cstdlib>

#include "modules_test.hpp"

namespace {

template <typename F>
F* find(const char* name) {
    static void* const plugin = dlopen(MODULES_TEST_PLUGIN, RTLD_NOW | RTLD_LOCAL);
    void* const found = plugin == nullptr ? nullptr : dlsym(plugin, name);
    if (found == nullptr) {
        std::fprintf(stderr, "%s\n", dlerror());
        std::exit(2);
    }
    return reinterpret_cast<F*>(found);
}

}  // namespace

void lend_there(const asr::secret& secret, const std::function<void()>& f) {
    find<decltype(modules_test_lend)>("modules_test_lend")(&secret, &f);
}

std::string error_there(const asr::vault& vault) {
    std::string what;
    find<decltype(modules_test_error)>("modules_test_error")(&vault, &what);
    return what;
}
