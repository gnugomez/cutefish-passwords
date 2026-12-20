// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <cstdint>
#include <string>
#include <vector>

namespace passwords::ui::testing {

// A uuid whose bytes say the number, for readable expectations.
model::Uuid uuidOf(uint32_t number);

model::Entry makeEntry(uint32_t number, std::string title, std::string userName = {}, std::string url = {});

// A household's database: a few dozen entries of every kind in nested groups,
// tags, a recycle bin with something in it, and one entry with every field.
model::Database sampleDatabase();
// The uuid of sampleDatabase()'s entry with every field kind.
model::Uuid fullEntryUuid();
// One with a very long title and long notes.
model::Uuid longEntryUuid();
// The recycle bin's uuid in sampleDatabase().
model::Uuid recycleBinUuid();

// Every entry of the group and the groups under it, the recycle bin left out.
std::vector<const model::Entry*> allEntries(const model::Database& database);
// The entry outside the recycle bin with the uuid; null when there is none.
const model::Entry* findEntry(const model::Database& database, const model::Uuid& uuid);

} // namespace passwords::ui::testing
