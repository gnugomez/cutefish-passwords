// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entryrows.h"

#include <algorithm>

namespace passwords::ui {

static std::string_view trimmed(std::string_view text)
{
    const size_t start = text.find_first_not_of(" \t\r\n");
    if (start == std::string_view::npos)
        return {};
    const size_t end = text.find_last_not_of(" \t\r\n");
    return text.substr(start, end - start + 1);
}

std::string urlHost(std::string_view url)
{
    std::string_view text = trimmed(url);
    const size_t scheme = text.find("://");
    if (scheme == std::string_view::npos && text.find_first_of(" /") == std::string_view::npos
        && text.find('.') == std::string_view::npos)
        return std::string(text);
    std::string_view rest = scheme == std::string_view::npos ? text : text.substr(scheme + 3);
    rest = rest.substr(0, rest.find_first_of("/?#"));
    if (const size_t at = rest.rfind('@'); at != std::string_view::npos)
        rest = rest.substr(at + 1);
    if (rest.starts_with('[')) {
        const size_t close = rest.find(']');
        rest = close == std::string_view::npos ? rest : rest.substr(0, close + 1);
    } else if (const size_t colon = rest.find(':'); colon != std::string_view::npos) {
        rest = rest.substr(0, colon);
    }
    if (rest.starts_with("www.") && rest.size() > 4)
        rest.remove_prefix(4);
    if (rest.empty())
        return std::string(text);
    return std::string(rest);
}

EntryRow entryRowFor(const model::Entry& entry)
{
    EntryRow row;
    row.uuid = entry.uuid;
    row.title = std::string(trimmed(entry.value(model::fields::Title)));
    row.iconId = entry.iconId;
    row.hasUserName = !entry.value(model::fields::UserName).empty();
    row.hasVerificationCode = !entry.value(model::fields::Otp).empty() || !entry.value("TOTP Seed").empty();
    const std::string_view userName = trimmed(entry.value(model::fields::UserName));
    if (!userName.empty())
        row.subtitle = std::string(userName);
    else if (const std::string_view url = trimmed(entry.value(model::fields::Url)); !url.empty())
        row.subtitle = urlHost(url);
    return row;
}

// The length of the UTF-8 sequence a lead byte starts; 1 for a stray byte.
static size_t sequenceLength(unsigned char lead)
{
    if (lead >= 0xf0)
        return 4;
    if (lead >= 0xe0)
        return 3;
    if (lead >= 0xc0)
        return 2;
    return 1;
}

std::string monogram(std::string_view text)
{
    for (size_t i = 0; i < text.size();) {
        const auto lead = static_cast<unsigned char>(text[i]);
        const size_t length = std::min(sequenceLength(lead), text.size() - i);
        if (lead < 0x80) {
            const char c = char(lead);
            if (c >= 'a' && c <= 'z')
                return std::string(1, char(c - 'a' + 'A'));
            if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
                return std::string(1, c);
        } else if (length > 1) {
            // Letters outside ASCII are taken as they are; symbols there are rare in titles.
            return std::string(text.substr(i, length));
        }
        i += length;
    }
    return {};
}

} // namespace passwords::ui
