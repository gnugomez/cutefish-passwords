// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entryeditdata.h"

#include "ui/entrydetaildata.h"

#include <algorithm>
#include <array>
#include <functional>

namespace passwords::ui {

// The older form of a one-time password, a seed and its settings.
static constexpr std::string_view kLegacySeed = "TOTP Seed";
static constexpr std::string_view kLegacySettings = "TOTP Settings";

static char lowerAscii(char c)
{
    return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c;
}

static bool equalIgnoringCase(std::string_view a, std::string_view b)
{
    return a.size() == b.size()
           && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) { return lowerAscii(x) == lowerAscii(y); });
}

static std::string otpText(const model::Entry& entry)
{
    const std::string_view otp = entry.value(model::fields::Otp);
    return std::string(otp.empty() ? entry.value(kLegacySeed) : otp);
}

EntryEditData entryEditData(const model::Entry& entry, const model::Uuid& group, std::vector<EditGroup> groups)
{
    EntryEditData data;
    data.uuid = entry.uuid;
    data.title = std::string(entry.value(model::fields::Title));
    data.userName = std::string(entry.value(model::fields::UserName));
    data.password = std::string(entry.value(model::fields::Password));
    data.url = std::string(entry.value(model::fields::Url));
    data.notes = std::string(entry.value(model::fields::Notes));
    data.otp = otpText(entry);
    data.tags = entry.tags;
    data.group = group;
    data.groups = std::move(groups);
    for (const model::StringField& field : entry.strings) {
        if (!isStandardField(field.key))
            data.customFields.push_back({field.key, field.value, field.isProtected});
    }
    return data;
}

static void eraseField(model::Entry& entry, std::string_view key)
{
    std::erase_if(entry.strings, [key](const model::StringField& field) { return field.key == key; });
}

static void applyStandard(model::Entry& entry, std::string_view key, const std::string& value, bool isProtected)
{
    if (entry.value(key) == value)
        return;
    if (entry.field(key) || !value.empty())
        entry.setValue(key, value, isProtected);
}

// Each of the entry's custom fields takes the edited one at its place among
// them, so the file keeps its order; those left over go, new ones follow.
static void applyCustomFields(model::Entry& entry, const std::vector<EntryEditData::CustomField>& fields)
{
    std::vector<model::StringField> strings;
    size_t next = 0;
    for (model::StringField& field : entry.strings) {
        if (isStandardField(field.key)) {
            strings.push_back(std::move(field));
            continue;
        }
        if (next < fields.size()) {
            const EntryEditData::CustomField& edited = fields[next++];
            strings.push_back({edited.key, edited.value, edited.isProtected});
        }
    }
    for (; next < fields.size(); ++next)
        strings.push_back({fields[next].key, fields[next].value, fields[next].isProtected});
    entry.strings = std::move(strings);
}

model::Entry applyEntryEdit(const EntryEditData& data, model::Entry entry)
{
    const EntryEditData before = entryEditData(entry);
    applyStandard(entry, model::fields::Title, data.title, false);
    applyStandard(entry, model::fields::UserName, data.userName, false);
    applyStandard(entry, model::fields::Password, data.password, true);
    applyStandard(entry, model::fields::Url, data.url, false);
    applyStandard(entry, model::fields::Notes, data.notes, false);
    if (data.otp != before.otp) {
        eraseField(entry, kLegacySeed);
        eraseField(entry, kLegacySettings);
        if (data.otp.empty())
            eraseField(entry, model::fields::Otp);
        else
            entry.setValue(model::fields::Otp, data.otp, true);
    }
    if (data.tags != entry.tags)
        entry.tags = data.tags;
    if (data.customFields != before.customFields)
        applyCustomFields(entry, data.customFields);
    return entry;
}

std::vector<EditGroup> editGroups(const model::Database& database)
{
    std::vector<EditGroup> groups;
    const std::function<void(const model::Group&, int)> visit = [&](const model::Group& group, int depth) {
        if (!database.meta.recycleBinUuid.isNull() && group.uuid == database.meta.recycleBinUuid)
            return;
        groups.push_back({group.uuid, group.name, depth});
        for (const model::Group& child : group.groups)
            visit(child, depth + 1);
    };
    visit(database.root, 0);
    return groups;
}

bool isReservedFieldName(std::string_view key)
{
    static constexpr std::array<std::string_view, 8> reserved = {
        model::fields::Title, model::fields::UserName, model::fields::Password, model::fields::Url,
        model::fields::Notes, model::fields::Otp,      kLegacySeed,             kLegacySettings,
    };
    return std::any_of(reserved.begin(), reserved.end(),
                       [key](std::string_view name) { return equalIgnoringCase(name, key); });
}

std::vector<EditProblem> editProblems(const EntryEditData& data)
{
    std::vector<EditProblem> problems;
    if (data.title.find_first_not_of(" \t") == std::string::npos)
        problems.push_back({EditProblem::Kind::TitleMissing, -1});
    for (size_t i = 0; i < data.customFields.size(); ++i) {
        const std::string& key = data.customFields[i].key;
        const int index = int(i);
        if (key.find_first_not_of(" \t") == std::string::npos) {
            problems.push_back({EditProblem::Kind::KeyEmpty, index});
            continue;
        }
        if (isReservedFieldName(key)) {
            problems.push_back({EditProblem::Kind::KeyReserved, index});
            continue;
        }
        const auto earlier = data.customFields.begin() + std::ptrdiff_t(i);
        if (std::any_of(data.customFields.begin(), earlier,
                        [&key](const EntryEditData::CustomField& field) { return field.key == key; }))
            problems.push_back({EditProblem::Kind::KeyDuplicate, index});
    }
    return problems;
}

std::string joinTags(const std::vector<std::string>& tags)
{
    std::string text;
    for (const std::string& tag : tags) {
        if (!text.empty())
            text += ", ";
        text += tag;
    }
    return text;
}

std::vector<std::string> splitTags(std::string_view text)
{
    std::vector<std::string> tags;
    size_t start = 0;
    while (start <= text.size()) {
        const size_t end = std::min(text.find_first_of(",;", start), text.size());
        std::string_view tag = text.substr(start, end - start);
        const size_t first = tag.find_first_not_of(" \t");
        if (first != std::string_view::npos) {
            const size_t last = tag.find_last_not_of(" \t");
            std::string trimmed(tag.substr(first, last - first + 1));
            if (std::find(tags.begin(), tags.end(), trimmed) == tags.end())
                tags.push_back(std::move(trimmed));
        }
        start = end + 1;
    }
    return tags;
}

} // namespace passwords::ui
