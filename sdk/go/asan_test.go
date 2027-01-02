// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

//go:build asan

package asr

// AddressSanitizer makes mlock do nothing and say that it did.
const underASan = true
