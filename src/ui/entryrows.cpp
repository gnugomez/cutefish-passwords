// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entryrows.h"

#include "browser/entry_fields.h"
#include "ui/entrydetaildata.h"
#include "vault/totp.h"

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
    row.created = entry.times.creation;
    row.modified = entry.times.lastModification;
    if (const std::string_view url = trimmed(entry.value(model::fields::Url)); !url.empty())
        row.website = urlHost(url);
    row.hasUserName = !entry.value(model::fields::UserName).empty();
    row.hasVerificationCode = vault::totpConfig(entry).has_value();
    row.favourite = isFavourite(entry);
    const std::optional<browser::PasskeySummary> passkey = browser::passkeySummary(entry);
    row.hasPasskey = browser::hasPasskey(entry);
    row.onlyPasskey = row.hasPasskey && entry.value(model::fields::Password).empty();
    if (row.website.empty() && passkey)
        row.website = urlHost(passkey->relyingParty);
    std::string_view userName = trimmed(entry.value(model::fields::UserName));
    if (userName.empty() && passkey)
        userName = trimmed(passkey->userName);
    if (!userName.empty())
        row.subtitle = std::string(userName);
    else
        row.subtitle = row.website;
    return row;
}

static char asciiLower(char c)
{
    return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c;
}

static bool lessIgnoringCase(const std::string& a, const std::string& b)
{
    return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end(),
                                        [](char x, char y) { return asciiLower(x) < asciiLower(y); });
}

static constexpr std::pair<SortOrder::Key, std::string_view> kSortKeys[] = {
    {SortOrder::Key::Title, "title"},
    {SortOrder::Key::Website, "website"},
    {SortOrder::Key::DateCreated, "created"},
    {SortOrder::Key::DateEdited, "edited"},
};

std::string sortOrderPreference(SortOrder order)
{
    std::string text;
    for (const auto& [key, name] : kSortKeys) {
        if (key == order.key)
            text = std::string(name);
    }
    return text + (order.ascending ? "-ascending" : "-descending");
}

SortOrder sortOrderFromPreference(std::string_view text)
{
    const size_t dash = text.rfind('-');
    if (dash == std::string_view::npos)
        return {};
    const std::string_view direction = text.substr(dash + 1);
    if (direction != "ascending" && direction != "descending")
        return {};
    for (const auto& [key, name] : kSortKeys) {
        if (text.substr(0, dash) == name)
            return {key, direction == "ascending"};
    }
    return {};
}

void sortRows(std::vector<EntryRow>& rows, SortOrder order)
{
    using Key = SortOrder::Key;
    const bool ascending = order.ascending;
    switch (order.key) {
    case Key::Title:
        if (!ascending)
            std::reverse(rows.begin(), rows.end());
        return;
    case Key::Website:
        std::stable_sort(rows.begin(), rows.end(), [ascending](const EntryRow& a, const EntryRow& b) {
            if (a.website.empty() || b.website.empty())
                return !a.website.empty() && b.website.empty();
            return ascending ? lessIgnoringCase(a.website, b.website) : lessIgnoringCase(b.website, a.website);
        });
        return;
    case Key::DateCreated:
        std::stable_sort(rows.begin(), rows.end(), [ascending](const EntryRow& a, const EntryRow& b) {
            return ascending ? a.created < b.created : b.created < a.created;
        });
        return;
    case Key::DateEdited:
        std::stable_sort(rows.begin(), rows.end(), [ascending](const EntryRow& a, const EntryRow& b) {
            return ascending ? a.modified < b.modified : b.modified < a.modified;
        });
        return;
    }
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
