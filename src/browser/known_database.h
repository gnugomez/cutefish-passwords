// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// What the browser integration knows of a database while it is locked: the
// protocol's database hash and the browsers paired with it, each by name
// and a SHA-256 of its identity key. Enough to answer the extension's hash
// and pairing tests, so that it keeps the database as open and asks for
// what it needs, which unlocks it; nothing derived from an entry.
namespace passwords::browser {

struct KnownPairing
{
    bool operator==(const KnownPairing&) const = default;

    std::string name;
    // Lower case hex of the SHA-256 of the identity key, as stored.
    std::string keyDigest;
};

struct KnownDatabase
{
    bool operator==(const KnownDatabase&) const = default;

    // The file it was read from.
    std::string path;
    std::string hash;
    // Sorted by name.
    std::vector<KnownPairing> pairings;

    // Whether `key` is the identity key of the pairing named `name`.
    bool proves(std::string_view name, std::string_view key) const;
};

// What is known of the unlocked `database` at `path`; nullopt when no
// browser is paired with it.
std::optional<KnownDatabase> knownDatabase(const model::Database& database, std::string path);

std::string serializeKnownDatabase(const KnownDatabase& known);
// Nullopt for anything serializeKnownDatabase() would not write.
std::optional<KnownDatabase> parseKnownDatabase(std::string_view text);

} // namespace passwords::browser
