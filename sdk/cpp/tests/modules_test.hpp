// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// The library of modules_test.cpp: a module with its own copy of asr.hpp. See there.
#ifndef ASR_MODULES_TEST_HPP
#define ASR_MODULES_TEST_HPP

#include <functional>
#include <string>

#include "asr.hpp"

// Lend the secret to `f` through the library's copy of the header.
[[gnu::visibility("default")]] void lend_there(const asr::secret& secret, const std::function<void()>& f);

// What the library's asr::error says when ASR refuses the state of `vault`; empty if ASR gives it.
[[gnu::visibility("default")]] std::string error_there(const asr::vault& vault);

// Both again, by names that modules_test_loader.cpp can look up: there the library is a plug-in.
extern "C" {
[[gnu::visibility("default")]] void modules_test_lend(const asr::secret* secret, const std::function<void()>* f);
[[gnu::visibility("default")]] void modules_test_error(const asr::vault* vault, std::string* what);
}

#endif  // ASR_MODULES_TEST_HPP
