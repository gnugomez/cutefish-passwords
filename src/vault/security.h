// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <cstddef>
#include <map>

// The weaknesses a database shows on its own: no list of leaked passwords,
// no network, nothing outside the unlocked database is consulted.
namespace passwords::vault {

struct PasswordIssues
{
    bool operator==(const PasswordIssues&) const = default;

    bool any() const { return weak || reusedBy > 0; }

    // estimateStrength() calls the password Weak.
    bool weak = false;
    // How many other entries hold exactly the same password.
    size_t reusedBy = 0;
};

struct SecurityReport
{
    bool operator==(const SecurityReport&) const = default;

    // Null for an entry without an issue.
    const PasswordIssues* find(const model::Uuid& uuid) const;

    // Only the entries with an issue.
    std::map<model::Uuid, PasswordIssues> issues;
};

// Every entry outside the recycle bin whose password is weak, or is the same,
// byte for byte, as another such entry's. Entries without a password, those
// the user excluded from the check (Entry::qualityCheck false) and the
// entries' history are not looked at.
SecurityReport analyzeSecurity(const model::Database& database);

} // namespace passwords::vault
