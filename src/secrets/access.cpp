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
constexpr std::string_view kReadOnly = "read";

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
    std::vector<Program> full;
    while (std::getline(lines, line)) {
        bool readOnly = false;
        // A read-only line: the key's three fields, then the kind.
        const size_t last = line.rfind('\t');
        if (last != std::string::npos && std::count(line.begin(), line.end(), '\t') == 3
            && std::string_view(line).substr(last + 1) == kReadOnly) {
            line.resize(last);
            readOnly = true;
        }
        const Program program = programFromKey(line);
        if (program.kind == Program::Kind::Unknown)
            continue;
        if (std::find(list.programs.begin(), list.programs.end(), program) == list.programs.end())
            list.programs.push_back(program);
        std::vector<Program>& kind = readOnly ? list.readOnly : full;
        if (std::find(kind.begin(), kind.end(), program) == kind.end())
            kind.push_back(program);
    }
    // Listed both ways (two devices' lists merged by hand): the wider.
    std::erase_if(list.readOnly, [&full](const Program& program) {
        return std::find(full.begin(), full.end(), program) != full.end();
    });
    return list;
}

std::optional<std::string> encodeAccessList(const std::vector<Program>& programs, const std::vector<Program>& readOnly)
{
    std::set<std::string> lines;
    for (const Program& program : programs) {
        std::string key = programKey(program);
        if (key.empty())
            continue;
        if (std::find(readOnly.begin(), readOnly.end(), program) != readOnly.end()) {
            // Always three fields before the kind, the helper's maybe empty.
            if (program.helper.empty())
                key += '\t';
            key += '\t' + std::string(kReadOnly);
        }
        lines.insert(std::move(key));
    }
    if (lines.empty())
        return std::nullopt;
    std::string value(kVersion);
    for (const std::string& line : lines)
        value += "\n" + line;
    return value;
}

bool isAllowed(const model::Entry& entry, const Program& program, AccessKind kind)
{
    if (programKey(program).empty())
        return false;
    if (program.kind == Program::Kind::App) {
        const model::StringField* appId = entry.field(protocol::PortalAppIdAttribute);
        if (appId && !appId->value.empty() && appId->value == program.path)
            return true;
    }
    const AccessList list = accessListOf(entry);
    if (std::find(list.programs.begin(), list.programs.end(), program) == list.programs.end())
        return false;
    return kind == AccessKind::Read
        || std::find(list.readOnly.begin(), list.readOnly.end(), program) == list.readOnly.end();
}

std::optional<std::optional<std::string>> accessWith(const model::Entry& entry, const Program& program,
                                                     AccessKind kind)
{
    if (programKey(program).empty())
        return std::nullopt;
    AccessList list = accessListOf(entry);
    if (!list.readable)
        return std::nullopt;
    const bool listed = std::find(list.programs.begin(), list.programs.end(), program) != list.programs.end();
    const auto readOnly = std::find(list.readOnly.begin(), list.readOnly.end(), program);
    if (listed && (kind == AccessKind::Read || readOnly == list.readOnly.end()))
        return std::nullopt;
    if (!listed) {
        list.programs.push_back(program);
        if (kind == AccessKind::Read)
            list.readOnly.push_back(program);
    } else {
        list.readOnly.erase(readOnly);
    }
    return encodeAccessList(list.programs, list.readOnly);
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
    return encodeAccessList(list.programs, list.readOnly);
}

} // namespace passwords::secrets
