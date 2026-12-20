// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"

#include <string>
#include <string_view>

namespace passwords::kdbx::test {

// The password of every interoperability fixture, which an independent
// implementation produced.
inline constexpr std::string_view FixturePassword = "pw-Interop-4711";

// The bytes of a file under tests/kdbx/fixtures; read only.
std::string fixture(std::string_view name);

CompositeKey passwordKey(std::string_view password = FixturePassword);

// Parameters cheap enough for a test to derive many times.
KdfParameters fastKdf(KdfType type);
TransformedKey fastKey(KdfType type, std::string_view password = FixturePassword);

model::Uuid uuid(uint8_t seed);

// Searches the whole tree; null when absent.
const model::Entry* findEntry(const model::Group& group, std::string_view title);
const model::Group* findGroup(const model::Group& group, std::string_view name);

// A database that sets every field the model has, with unknown elements,
// protected values in history and shared attachments.
model::Database sampleDatabase();

} // namespace passwords::kdbx::test
