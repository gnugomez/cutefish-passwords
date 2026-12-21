// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/access.h"

#include "secrets/protocol.h"

#include <algorithm>
#include <set>
#include <sstream>

namespace passwords::secrets {

namespace {

constexpr std::string_view kVersion = "1";

const model::CustomDataItem* accessItem(const model::Entry& entry)
{
    for (const model::CustomDataItem& item : entry.customData) {
        if (item.key == AccessKey)
            return &item;
    }
    return nullptr;
}

} // namespace

AccessList accessListOf(const model::Entry& entry)
{
    AccessList list;
    const model::CustomDataItem* item = accessItem(entry);
    if (!item)
        return list;
    std::istringstream lines(item->value);
    std::string line;
    if (!std::getline(lines, line) || line != kVersion) {
        list.readable = false;
        return list;
    }
    while (std::getline(lines, line)) {
        const Program program = programFromKey(line);
        if (program.kind != Program::Kind::Unknown
            && std::find(list.programs.begin(), list.programs.end(), program) == list.programs.end())
            list.programs.push_back(program);
    }
    return list;
}

std::optional<std::string> encodeAccessList(const std::vector<Program>& programs)
{
    std::set<std::string> keys;
    for (const Program& program : programs) {
        if (std::string key = programKey(program); !key.empty())
            keys.insert(std::move(key));
    }
    if (keys.empty())
        return std::nullopt;
    std::string value(kVersion);
    for (const std::string& key : keys)
        value += "\n" + key;
    return value;
}

bool isAllowed(const model::Entry& entry, const Program& program)
{
    if (program.kind == Program::Kind::Unknown)
        return false;
    if (program.kind == Program::Kind::App) {
        const model::StringField* appId = entry.field(protocol::PortalAppIdAttribute);
        if (appId && !appId->value.empty() && appId->value == program.path)
            return true;
    }
    const AccessList list = accessListOf(entry);
    return std::find(list.programs.begin(), list.programs.end(), program) != list.programs.end();
}

std::optional<std::optional<std::string>> accessWith(const model::Entry& entry, const Program& program)
{
    if (programKey(program).empty())
        return std::nullopt;
    AccessList list = accessListOf(entry);
    if (!list.readable || std::find(list.programs.begin(), list.programs.end(), program) != list.programs.end())
        return std::nullopt;
    list.programs.push_back(program);
    return encodeAccessList(list.programs);
}

std::optional<std::optional<std::string>> accessWithout(const model::Entry& entry, const std::string& key)
{
    AccessList list = accessListOf(entry);
    if (!list.readable)
        return std::nullopt;
    const auto removed = std::remove_if(list.programs.begin(), list.programs.end(),
                                        [&key](const Program& program) { return programKey(program) == key; });
    if (removed == list.programs.end())
        return std::nullopt;
    list.programs.erase(removed, list.programs.end());
    return encodeAccessList(list.programs);
}

} // namespace passwords::secrets
