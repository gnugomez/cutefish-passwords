// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entryeditdata.h"

#include "ui/entrydetaildata.h"

#include "browser/entry_fields.h"
#include "vault/totp.h"

#include <algorithm>
#include <array>
#include <functional>

namespace passwords::ui {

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
    if (!otp.empty())
        return std::string(otp);
    const std::optional<vault::TotpConfig> config = vault::totpConfig(entry);
    return config ? vault::toOtpAuthUri(*config) : std::string();
}

EntryEditData entryEditData(const model::Entry& entry, const model::Uuid& group, std::vector<EditGroup> groups)
{
    EntryEditData data;
    data.uuid = entry.uuid;
    data.title = std::string(entry.value(model::fields::Title));
    data.userName = std::string(entry.value(model::fields::UserName));
    data.email = std::string(entry.value(kEmailField));
    data.password = std::string(entry.value(model::fields::Password));
    data.url = std::string(entry.value(model::fields::Url));
    for (const model::StringField& field : entry.strings) {
        if (browser::isAdditionalUrlField(field.key))
            data.websites.push_back({field.key, field.value});
    }
    data.notes = std::string(entry.value(model::fields::Notes));
    data.otp = otpText(entry);
    data.tags = displayTags(entry.tags);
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

static void applyOptional(model::Entry& entry, std::string_view key, const std::string& value)
{
    if (entry.value(key) == value)
        return;
    if (value.empty()) {
        eraseField(entry, key);
        return;
    }
    const model::StringField* field = entry.field(key);
    entry.setValue(key, value, field && field->isProtected);
}

static void applyWebsites(model::Entry& entry, const std::vector<EntryEditData::Website>& websites)
{
    std::erase_if(entry.strings, [&websites](const model::StringField& field) {
        if (!browser::isAdditionalUrlField(field.key))
            return false;
        const auto kept = std::find_if(websites.begin(), websites.end(), [&field](const EntryEditData::Website& website) {
            return website.key == field.key && !website.value.empty();
        });
        return kept == websites.end();
    });
    for (const EntryEditData::Website& website : websites) {
        if (website.value.empty())
            continue;
        if (website.key.empty()) {
            entry.strings.push_back({browser::nextAdditionalUrlKey(entry), website.value, false});
            continue;
        }
        for (model::StringField& field : entry.strings) {
            if (field.key == website.key)
                field.value = website.value;
        }
    }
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
    applyOptional(entry, kEmailField, data.email);
    applyStandard(entry, model::fields::Password, data.password, true);
    applyStandard(entry, model::fields::Url, data.url, false);
    if (data.websites != before.websites)
        applyWebsites(entry, data.websites);
    applyStandard(entry, model::fields::Notes, data.notes, false);
    if (data.otp != before.otp) {
        const std::optional<vault::TotpConfig> config = vault::parseOtpAuthUri(data.otp);
        vault::clearTotp(entry);
        if (config)
            vault::setTotp(entry, *config);
        else if (!data.otp.empty())
            entry.setValue(model::fields::Otp, data.otp, true);
    }
    if (data.tags != before.tags) {
        const bool favourite = isFavourite(entry);
        entry.tags = data.tags;
        if (favourite)
            entry.tags.emplace_back(kFavouriteTag);
    }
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
    static constexpr std::array<std::string_view, 7> reserved = {
        model::fields::Title, model::fields::UserName, model::fields::Password, model::fields::Url,
        model::fields::Notes, model::fields::Otp,      kEmailField,
    };
    return std::any_of(reserved.begin(), reserved.end(), [key](std::string_view name) { return equalIgnoringCase(name, key); })
           || vault::isTotpField(key) || browser::isAdditionalUrlField(key) || browser::isPasskeyField(key);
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
    for (size_t i = 0; i < data.tags.size(); ++i) {
        if (!isValidTag(data.tags[i]))
            problems.push_back({EditProblem::Kind::TagInvalid, int(i)});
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
