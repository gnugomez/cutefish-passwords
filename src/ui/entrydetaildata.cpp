// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entrydetaildata.h"

#include <algorithm>
#include <array>

namespace passwords::ui {

// The older form of a one-time password, a seed and its settings.
static constexpr std::string_view kLegacySeed = "TOTP Seed";
static constexpr std::string_view kLegacySettings = "TOTP Settings";

bool isStandardField(std::string_view key)
{
    static constexpr std::array<std::string_view, 8> standard = {
        model::fields::Title, model::fields::UserName, model::fields::Password, model::fields::Url,
        model::fields::Notes, model::fields::Otp,      kLegacySeed,             kLegacySettings,
    };
    return std::find(standard.begin(), standard.end(), key) != standard.end();
}

EntryDetailData entryDetailData(const model::Entry& entry)
{
    using Kind = EntryDetailData::Field::Kind;
    EntryDetailData data;
    data.uuid = entry.uuid;
    data.title = std::string(entry.value(model::fields::Title));
    data.iconId = entry.iconId;

    const auto addStandard = [&](Kind kind, std::string_view key) {
        const model::StringField* field = entry.field(key);
        if (field && !field->value.empty())
            data.fields.push_back({kind, field->key, field->value, field->isProtected || kind == Kind::Password});
    };
    addStandard(Kind::UserName, model::fields::UserName);
    addStandard(Kind::Password, model::fields::Password);
    addStandard(Kind::Url, model::fields::Url);
    for (const model::StringField& field : entry.strings) {
        if (!isStandardField(field.key) && !field.value.empty())
            data.fields.push_back({Kind::Custom, field.key, field.value, field.isProtected});
    }

    data.hasVerificationCode = !entry.value(model::fields::Otp).empty() || !entry.value(kLegacySeed).empty();
    data.notes = std::string(entry.value(model::fields::Notes));
    for (const model::Attachment& attachment : entry.attachments)
        data.attachments.push_back({attachment.name, attachment.data ? uint64_t(attachment.data->size()) : 0});
    data.tags = entry.tags;
    data.created = entry.times.creation;
    data.modified = entry.times.lastModification;
    return data;
}

std::string groupedCode(std::string_view code)
{
    if (code.size() < 4 || !std::all_of(code.begin(), code.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return std::string(code);
    if (code.size() % 3 != 0 && code.size() % 4 != 0) {
        const size_t half = (code.size() + 1) / 2;
        return std::string(code.substr(0, half)) + " " + std::string(code.substr(half));
    }
    const size_t group = code.size() % 3 == 0 ? 3 : 4;
    std::string grouped;
    for (size_t i = 0; i < code.size(); ++i) {
        if (i > 0 && i % group == 0)
            grouped.push_back(' ');
        grouped.push_back(code[i]);
    }
    return grouped;
}

} // namespace passwords::ui
