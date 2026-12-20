// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entrydetaildata.h"

#include "browser/entry_fields.h"
#include "vault/totp.h"

#include <algorithm>
#include <array>

namespace passwords::ui {

bool isStandardField(std::string_view key)
{
    static constexpr std::array<std::string_view, 6> standard = {
        model::fields::Title, model::fields::UserName, model::fields::Password,
        model::fields::Url,   model::fields::Notes,    kEmailField,
    };
    return std::find(standard.begin(), standard.end(), key) != standard.end() || vault::isTotpField(key)
           || browser::isAdditionalUrlField(key) || browser::isPasskeyField(key);
}

bool isFavourite(const model::Entry& entry)
{
    return std::find(entry.tags.begin(), entry.tags.end(), kFavouriteTag) != entry.tags.end();
}

static std::string_view trimmed(std::string_view text)
{
    const size_t start = text.find_first_not_of(" \t\r\n");
    if (start == std::string_view::npos)
        return {};
    const size_t end = text.find_last_not_of(" \t\r\n");
    return text.substr(start, end - start + 1);
}

// Each tag of the entry as another program splits them.
template<typename Visit>
static void forEachTag(const model::Entry& entry, Visit visit)
{
    for (const std::string& tag : entry.tags) {
        std::string_view rest = tag;
        while (true) {
            const size_t separator = rest.find_first_of(":;,");
            const std::string_view piece = trimmed(rest.substr(0, separator));
            if (!piece.empty())
                visit(piece);
            if (separator == std::string_view::npos)
                break;
            rest.remove_prefix(separator + 1);
        }
    }
}

static bool isHiddenTag(const model::Entry& entry, std::string_view tag)
{
    return tag == kFavouriteTag || (tag == browser::kPasskeyTag && browser::hasPasskey(entry));
}

std::vector<std::string> displayTags(const model::Entry& entry)
{
    std::vector<std::string> shown;
    forEachTag(entry, [&](std::string_view tag) {
        if (!isHiddenTag(entry, tag) && std::find(shown.begin(), shown.end(), tag) == shown.end())
            shown.emplace_back(tag);
    });
    return shown;
}

std::vector<std::string> hiddenTags(const model::Entry& entry)
{
    std::vector<std::string> hidden;
    forEachTag(entry, [&](std::string_view tag) {
        if (isHiddenTag(entry, tag) && std::find(hidden.begin(), hidden.end(), tag) == hidden.end())
            hidden.emplace_back(tag);
    });
    return hidden;
}

bool isValidTag(std::string_view tag)
{
    return tag.find_first_of(":;,") == std::string_view::npos;
}

// The first version holding the passkey since the last one without it.
static model::Time passkeyCreated(const model::Entry& entry)
{
    model::Time created = entry.times.creation;
    for (size_t i = 0; i < entry.history.size(); ++i) {
        if (!browser::hasPasskey(entry.history[i]))
            created = i + 1 < entry.history.size() ? entry.history[i + 1].times.lastModification
                                                   : entry.times.lastModification;
    }
    return created;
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
    addStandard(Kind::Email, kEmailField);
    addStandard(Kind::Password, model::fields::Password);
    addStandard(Kind::Url, model::fields::Url);
    for (const model::StringField& field : entry.strings) {
        if (browser::isAdditionalUrlField(field.key) && !field.value.empty())
            data.fields.push_back({Kind::ExtraUrl, field.key, field.value, field.isProtected});
    }
    for (const model::StringField& field : entry.strings) {
        if (!isStandardField(field.key) && !field.value.empty())
            data.fields.push_back({Kind::Custom, field.key, field.value, field.isProtected});
    }
    data.hasVerificationCode = vault::totpConfig(entry).has_value();
    if (const std::optional<browser::PasskeySummary> passkey = browser::passkeySummary(entry))
        data.passkey = EntryDetailData::Passkey{passkey->relyingParty, passkey->userName, passkeyCreated(entry)};
    data.favourite = isFavourite(entry);
    data.qualityCheck = entry.qualityCheck;
    data.notes = std::string(entry.value(model::fields::Notes));
    for (const model::Attachment& attachment : entry.attachments)
        data.attachments.push_back({attachment.name, attachment.data ? uint64_t(attachment.data->size()) : 0});
    data.tags = displayTags(entry);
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
