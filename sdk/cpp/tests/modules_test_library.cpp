// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// See modules_test.cpp.
#include "modules_test.hpp"

void lend_there(const asr::secret& secret, const std::function<void()>& f) {
    secret.with_plaintext([&](asr::view) { f(); });
}

std::string error_there(const asr::vault& vault) {
    try {
        static_cast<void>(vault.state());
        return {};
    } catch (const asr::error& e) {
        return e.what();
    }
}

void modules_test_lend(const asr::secret* secret, const std::function<void()>* f) { lend_there(*secret, *f); }

void modules_test_error(const asr::vault* vault, std::string* what) { *what = error_there(*vault); }
