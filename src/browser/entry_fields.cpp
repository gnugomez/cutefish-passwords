// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/entry_fields.h"

#include <algorithm>
#include <charconv>

namespace passwords::browser {

bool isAdditionalUrlField(std::string_view key)
{
    if (key.starts_with(kAdditionalUrlPrefix))
        return true;
    if (!key.starts_with(kNumberedUrlPrefix) || key.size() == kNumberedUrlPrefix.size())
        return false;
    const std::string_view number = key.substr(kNumberedUrlPrefix.size());
    return std::all_of(number.begin(), number.end(), [](char c) { return c >= '0' && c <= '9'; });
}

std::string nextAdditionalUrlKey(const model::Entry& entry)
{
    unsigned highest = 1;
    for (const model::StringField& field : entry.strings) {
        if (!field.key.starts_with(kNumberedUrlPrefix) || !isAdditionalUrlField(field.key))
            continue;
        const std::string_view digits = std::string_view(field.key).substr(kNumberedUrlPrefix.size());
        unsigned number = 0;
        const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), number);
        if (error == std::errc() && end == digits.data() + digits.size())
            highest = std::max(highest, number);
    }
    return std::string(kNumberedUrlPrefix) + std::to_string(highest + 1);
}

bool hasPasskey(const model::Entry& entry)
{
    return std::any_of(entry.strings.begin(), entry.strings.end(), [](const model::StringField& field) {
        return field.key.starts_with(passkey_fields::Prefix);
    });
}

bool isPasskeyField(std::string_view key)
{
    return key.starts_with(passkey_fields::Prefix) || key == passkey_fields::AlternativeUserName;
}

std::optional<PasskeySummary> passkeySummary(const model::Entry& entry)
{
    const std::string_view relyingParty = entry.value(passkey_fields::RelyingParty);
    if (relyingParty.empty())
        return std::nullopt;
    PasskeySummary summary;
    summary.relyingParty = std::string(relyingParty);
    if (const model::StringField* field = entry.field(passkey_fields::AlternativeUserName))
        summary.userName = field->value;
    else
        summary.userName = std::string(entry.value(passkey_fields::UserName));
    return summary;
}

bool removePasskey(model::Entry& entry)
{
    const size_t fields = std::erase_if(entry.strings, [](const model::StringField& field) {
        return isPasskeyField(field.key);
    });
    const size_t tags = std::erase(entry.tags, std::string(kPasskeyTag));
    return fields + tags > 0;
}

} // namespace passwords::browser
