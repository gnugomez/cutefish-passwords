// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/entry_access.h"

#include "browser/passkey_entry.h"
#include "browser/protocol.h"
#include "vault/search.h"

#include "base/json.h"

#include <algorithm>

using cutefish::base::json::Value;

namespace passwords::browser {

static constexpr size_t kMaxRememberedHosts = 1024;

static const model::CustomDataItem* customData(const std::vector<model::CustomDataItem>& items, std::string_view key)
{
    for (const model::CustomDataItem& item : items) {
        if (item.key == key)
            return &item;
    }
    return nullptr;
}

static std::vector<std::string> hostList(const Value& value)
{
    std::vector<std::string> hosts;
    if (!value.isArray())
        return hosts;
    for (const Value& host : value.toArray()) {
        if (host.isString() && !host.toString().empty() && hosts.size() < kMaxRememberedHosts)
            hosts.push_back(host.toString());
    }
    return hosts;
}

std::optional<SitePermissions> sitePermissions(const model::Entry& entry)
{
    const model::CustomDataItem* item = customData(entry.customData, kSitePermissionsKey);
    if (!item || item->value.empty())
        return std::nullopt;
    const std::optional<Value> json = protocol::parseObject(item->value, 4);
    if (!json)
        return std::nullopt;
    SitePermissions permissions;
    permissions.allowed = hostList((*json)["Allow"]);
    permissions.denied = hostList((*json)["Deny"]);
    permissions.realm = (*json)["Realm"].toString();
    return permissions;
}

std::string serializeSitePermissions(const SitePermissions& permissions)
{
    Value::Array allowed(permissions.allowed.begin(), permissions.allowed.end());
    Value::Array denied(permissions.denied.begin(), permissions.denied.end());
    Value json = Value::object();
    json.insert("Allow", Value(std::move(allowed)));
    json.insert("Deny", Value(std::move(denied)));
    json.insert("Realm", permissions.realm);
    return json.serialize();
}

static bool contains(const std::vector<std::string>& list, std::string_view value)
{
    return std::find(list.begin(), list.end(), value) != list.end();
}

void allowSite(SitePermissions& permissions, const std::string& host)
{
    std::erase(permissions.denied, host);
    if (!contains(permissions.allowed, host))
        permissions.allowed.push_back(host);
}

void denySite(SitePermissions& permissions, const std::string& host)
{
    std::erase(permissions.allowed, host);
    if (!contains(permissions.denied, host))
        permissions.denied.push_back(host);
}

Access siteAccess(const model::Entry& entry, std::string_view pageHost, std::string_view formHost)
{
    const std::optional<SitePermissions> permissions = sitePermissions(entry);
    if (!permissions)
        return Access::Unknown;
    if (contains(permissions->allowed, pageHost) && (formHost.empty() || contains(permissions->allowed, formHost)))
        return Access::Allowed;
    if (contains(permissions->denied, pageHost) || (!formHost.empty() && contains(permissions->denied, formHost)))
        return Access::Denied;
    return Access::Unknown;
}

std::optional<bool> groupOption(std::span<const model::Group* const> path, std::string_view key)
{
    for (auto group = path.rbegin(); group != path.rend(); ++group) {
        if (const model::CustomDataItem* item = customData((*group)->customData, key))
            return item->value == "true";
    }
    return std::nullopt;
}

static bool entryOption(const model::Entry& entry, std::string_view key)
{
    const model::CustomDataItem* item = customData(entry.customData, key);
    return item && item->value == "true";
}

static bool isTrue(std::string_view value)
{
    static constexpr std::string_view word = "true";
    if (value.size() != word.size())
        return false;
    for (size_t i = 0; i < word.size(); ++i) {
        const char c = value[i] >= 'A' && value[i] <= 'Z' ? char(value[i] + 0x20) : value[i];
        if (c != word[i])
            return false;
    }
    return true;
}

static std::string groupString(std::span<const model::Group* const> path, std::string_view key)
{
    for (auto group = path.rbegin(); group != path.rend(); ++group) {
        if (const model::CustomDataItem* item = customData((*group)->customData, key))
            return item->value;
    }
    return {};
}

bool isExcluded(const model::Database& database, const model::Uuid& uuid, const model::Uuid& excludedGroup)
{
    if (excludedGroup.isNull())
        return false;
    const vault::ConstGroupLocation group = vault::findGroup(database, excludedGroup);
    return group && vault::contains(*group.item, uuid);
}

bool isVisible(const model::Database& database, const model::Entry& entry, std::span<const model::Group* const> path,
               const Visibility& visibility)
{
    if (path.empty())
        return false;
    const model::Uuid& excluded = visibility.excludedGroup;
    if (!excluded.isNull()
        && std::any_of(path.begin(), path.end(), [&](const model::Group* group) { return group->uuid == excluded; }))
        return false;
    const model::Uuid& bin = database.meta.recycleBinUuid;
    if (!bin.isNull() && std::any_of(path.begin(), path.end(), [&](const model::Group* group) { return group->uuid == bin; }))
        return false;
    const std::optional<bool> groupHidden = groupOption(path, options::HideEntry);
    if (groupHidden.value_or(false))
        return false;
    if (!groupHidden && entryOption(entry, options::HideEntry))
        return false;
    if (const model::CustomDataItem* item = customData(entry.customData, options::DoNotSuggest); item && isTrue(item->value))
        return false;
    const std::string restriction = groupString(path, options::RestrictKey);
    if (!restriction.empty() && !contains(visibility.associations, restriction))
        return false;
    if (!visibility.includeExpired && entry.times.expires && entry.times.expiry <= visibility.now)
        return false;
    return true;
}

static void sortCandidates(std::vector<Candidate>& candidates)
{
    std::sort(candidates.begin(), candidates.end(), [](const Candidate& a, const Candidate& b) {
        if (a.match != b.match)
            return a.match > b.match;
        const std::string_view titleA = a.entry->value(model::fields::Title);
        const std::string_view titleB = b.entry->value(model::fields::Title);
        if (titleA != titleB)
            return titleA < titleB;
        return a.entry->uuid < b.entry->uuid;
    });
}

std::vector<Candidate> loginCandidates(const model::Database& database, std::string_view pageUrl, bool httpAuth,
                                       const PublicSuffixList* suffixes, const Visibility& visibility)
{
    std::vector<Candidate> candidates;
    vault::forEachEntry(database, [&](const model::Entry& entry, std::span<const model::Group* const> path) {
        if (!isVisible(database, entry, path, visibility))
            return;
        const bool onlyHttpAuth = entryOption(entry, options::OnlyHttpAuth)
                || groupOption(path, options::OnlyHttpAuth).value_or(false);
        const bool notHttpAuth = entryOption(entry, options::NotHttpAuth)
                || groupOption(path, options::NotHttpAuth).value_or(false);
        if ((!httpAuth && onlyHttpAuth) || (httpAuth && notHttpAuth))
            return;
        const Match match = matchEntry(entry, pageUrl, suffixes);
        if (match != Match::None)
            candidates.push_back({&entry, path.back(), match});
    });
    sortCandidates(candidates);
    return candidates;
}

std::vector<Candidate> passkeyCandidates(const model::Database& database, std::string_view rpId,
                                         const Visibility& visibility)
{
    std::vector<Candidate> candidates;
    vault::forEachEntry(database, [&](const model::Entry& entry, std::span<const model::Group* const> path) {
        if (!hasPasskey(entry) || entry.value(passkey_fields::RelyingParty) != rpId)
            return;
        if (!isVisible(database, entry, path, visibility) || !readPasskey(entry))
            return;
        candidates.push_back({&entry, path.back(), Match::Host});
    });
    sortCandidates(candidates);
    return candidates;
}

} // namespace passwords::browser
