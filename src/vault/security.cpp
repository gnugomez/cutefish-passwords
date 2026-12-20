// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/security.h"

#include "vault/generator.h"
#include "vault/search.h"

#include <algorithm>
#include <span>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace passwords::vault {

const PasswordIssues* SecurityReport::find(const model::Uuid& uuid) const
{
    const auto found = issues.find(uuid);
    return found == issues.end() ? nullptr : &found->second;
}

SecurityReport analyzeSecurity(const model::Database& database)
{
    const model::Uuid& bin = database.meta.recycleBinUuid;
    // The passwords are looked at where they are, never copied.
    std::unordered_map<std::string_view, std::vector<model::Uuid>> holders;
    SecurityReport report;
    forEachEntry(database, [&](const model::Entry& entry, std::span<const model::Group* const> path) {
        if (!bin.isNull()
            && std::any_of(path.begin(), path.end(), [&bin](const model::Group* group) { return group->uuid == bin; }))
            return;
        const std::string_view password = entry.value(model::fields::Password);
        if (password.empty() || !entry.qualityCheck)
            return;
        holders[password].push_back(entry.uuid);
        if (estimateStrength(password) == Strength::Weak)
            report.issues[entry.uuid].weak = true;
    });
    for (const auto& [password, uuids] : holders) {
        if (uuids.size() < 2)
            continue;
        for (const model::Uuid& uuid : uuids)
            report.issues[uuid].reusedBy = uuids.size() - 1;
    }
    return report;
}

} // namespace passwords::vault
