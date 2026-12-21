// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/client.h"

#include "browser/client_pending.h"
#include "browser/codec.h"
#include "browser/url_match.h"
#include "vault/search.h"
#include "vault/totp.h"

#include <algorithm>

using cutefish::base::json::Value;

namespace passwords::browser {

using protocol::Error;

static constexpr std::string_view kLoginGroupName = "KeePassXC-Browser Passwords";
static constexpr int kLoginIcon = 1;
static constexpr std::string_view kStringFieldPrefix = "KPH: ";
static constexpr size_t kMaxGroupPathParts = 16;
static constexpr size_t kMaxGroupNameBytes = 256;

static std::string pageHost(std::string_view url)
{
    const std::optional<Url> parsed = parseUrl(url);
    return parsed ? parsed->host : std::string();
}

static const model::Group* findPath(const model::Group& group, const model::Uuid& target,
                                    std::vector<const model::Group*>& path)
{
    path.push_back(&group);
    if (group.uuid == target)
        return &group;
    for (const model::Entry& entry : group.entries) {
        if (entry.uuid == target)
            return &group;
    }
    for (const model::Group& child : group.groups) {
        if (const model::Group* found = findPath(child, target, path))
            return found;
    }
    path.pop_back();
    return nullptr;
}

static EntrySummary summary(const model::Entry& entry, const model::Group* group)
{
    EntrySummary out;
    out.uuid = entry.uuid;
    out.title = entry.value(model::fields::Title);
    out.userName = entry.value(model::fields::UserName);
    out.group = group ? group->name : std::string();
    out.hasPasskey = false;
    return out;
}

static Value entryJson(const model::Entry& entry, const model::Group& group, std::span<const model::Group* const> path,
                       model::Time now)
{
    Value json = Value::object();
    json.insert("login", std::string(entry.value(model::fields::UserName)));
    json.insert("name", std::string(entry.value(model::fields::Title)));
    json.insert("password", std::string(entry.value(model::fields::Password)));
    json.insert("uuid", uuidToHex(entry.uuid));
    json.insert("group", group.name);
    if (const std::optional<vault::TotpConfig> totp = vault::totpConfig(entry)) {
        const std::string code = vault::totpCode(*totp, now);
        if (!code.empty())
            json.insert("totp", code);
    }
    if (entry.times.expires && entry.times.expiry <= now)
        json.insert("expired", "true");
    if (const std::optional<bool> skip = groupOption(path, options::SkipAutoSubmit)) {
        json.insert("skipAutoSubmit", *skip ? "true" : "false");
    } else {
        for (const model::CustomDataItem& item : entry.customData) {
            if (item.key == options::SkipAutoSubmit)
                json.insert("skipAutoSubmit", item.value);
        }
    }
    Value::Array fields;
    for (const model::StringField& field : entry.strings) {
        if (!field.key.starts_with(kStringFieldPrefix))
            continue;
        Value item = Value::object();
        item.insert(field.key, field.value);
        fields.push_back(std::move(item));
    }
    json.insert("stringFields", Value(std::move(fields)));
    return json;
}

void ClientSession::getLogins(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const std::string url = protocol::stringMember(request.body, "url");
    const std::string host = pageHost(url);
    if (url.empty() || host.empty()) {
        replyError(request, Error::NoUrlProvided);
        return;
    }
    const std::string formUrl = protocol::stringMember(request.body, "submitUrl");
    const std::string formHost = pageHost(formUrl);
    const bool httpAuth = protocol::stringMember(request.body, "httpAuth") == "true";
    const std::vector<std::string> associations = provenAssociations(request.body["keys"]);
    if (associations.empty()) {
        replyError(request, Error::NoLoginsFound);
        return;
    }

    const model::Database& database = *m_context.store.database();
    const std::vector<Candidate> candidates =
            loginCandidates(database, url, httpAuth, m_context.policy.suffixes, visibility(associations));
    std::vector<model::Uuid> allowed;
    AccessRequest question;
    question.client = clientName();
    question.pageUrl = url;
    question.pageHost = host;
    question.formHost = formHost == host ? std::string() : formHost;
    question.httpAuth = httpAuth;
    for (const Candidate& candidate : candidates) {
        // HTTP authentication always asks.
        const Access access = httpAuth ? Access::Unknown : siteAccess(*candidate.entry, host, question.formHost);
        if (access == Access::Allowed)
            allowed.push_back(candidate.entry->uuid);
        else if (access == Access::Unknown)
            question.entries.push_back(summary(*candidate.entry, candidate.group));
    }
    if (question.entries.empty()) {
        finishGetLogins(request, allowed);
        return;
    }

    const bool asked = ask<AccessDecision>(
            request, m_context.policy.promptTimeout,
            [this, question](std::function<void(AccessDecision)> done) {
                return m_context.prompter.allowAccess(question, std::move(done));
            },
            [this, request, question, allowed](AccessDecision decision) mutable {
                if (!isAssociated()) {
                    replyError(request, Error::AssociationFailed);
                    return;
                }
                for (const EntrySummary& asked : question.entries) {
                    const bool granted = std::find(decision.allowed.begin(), decision.allowed.end(), asked.uuid)
                            != decision.allowed.end();
                    if (granted)
                        allowed.push_back(asked.uuid);
                    if (!decision.remember || question.httpAuth)
                        continue;
                    const model::Database* database = m_context.store.database();
                    const vault::ConstEntryLocation location = database ? vault::findEntry(*database, asked.uuid)
                                                                        : vault::ConstEntryLocation();
                    if (!location)
                        continue;
                    SitePermissions permissions = sitePermissions(*location.item).value_or(SitePermissions());
                    for (const std::string& site : {question.pageHost, question.formHost}) {
                        if (site.empty())
                            continue;
                        if (granted)
                            allowSite(permissions, site);
                        else
                            denySite(permissions, site);
                    }
                    m_context.store.setEntryCustomData(asked.uuid, std::string(kSitePermissionsKey),
                                                       serializeSitePermissions(permissions));
                }
                finishGetLogins(request, allowed);
            },
            [this, request, allowed] { finishGetLogins(request, allowed); });
    // Another question is open: the page gets what it is already allowed.
    if (!asked)
        finishGetLogins(request, allowed);
}

void ClientSession::finishGetLogins(const Request& request, const std::vector<model::Uuid>& allowed)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    // Whatever was decided, only entries that are still offered for the
    // page now go out.
    const std::string url = protocol::stringMember(request.body, "url");
    const bool httpAuth = protocol::stringMember(request.body, "httpAuth") == "true";
    const model::Database& database = *m_context.store.database();
    const Visibility seen = visibility(provenAssociations(request.body["keys"]));
    const std::vector<Candidate> candidates = loginCandidates(database, url, httpAuth, m_context.policy.suffixes, seen);

    Value::Array entries;
    for (const Candidate& candidate : candidates) {
        if (std::find(allowed.begin(), allowed.end(), candidate.entry->uuid) == allowed.end())
            continue;
        std::vector<const model::Group*> path;
        findPath(database.root, candidate.entry->uuid, path);
        entries.push_back(entryJson(*candidate.entry, *candidate.group, path, seen.now));
        m_released.insert(candidate.entry->uuid);
    }
    if (entries.empty()) {
        replyError(request, Error::NoLoginsFound);
        return;
    }
    Value params = Value::object();
    params.insert("count", int64_t(entries.size()));
    params.insert("entries", Value(std::move(entries)));
    params.insert("hash", databaseHash(m_context.store));
    params.insert("id", protocol::stringMember(request.body, "id"));
    respond(request, std::move(params));
}

// Field references and placeholders another program would expand: saving
// one would turn page input into a pointer at another entry's secret.
static bool containsPlaceholder(std::string_view value)
{
    std::string lowered(value);
    for (char& c : lowered) {
        if (c >= 'A' && c <= 'Z')
            c = char(c + 0x20);
    }
    if (lowered.find("{ref:") != std::string::npos || lowered.find("{s:") != std::string::npos)
        return true;
    for (std::string_view name : {"{title}", "{username}", "{password}", "{url}", "{notes}", "{totp}"}) {
        if (lowered.find(name) != std::string::npos)
            return true;
    }
    return false;
}

static Value saveResult(const std::string& hash, bool success)
{
    Value params = Value::object();
    params.insert("count", nullptr);
    params.insert("entries", nullptr);
    params.insert("error", success ? "success" : "error");
    params.insert("hash", hash);
    return params;
}

void ClientSession::setLogin(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const std::string url = protocol::stringMember(request.body, "url");
    const std::string host = pageHost(url);
    if (url.empty() || host.empty()) {
        replyError(request, Error::NoUrlProvided);
        return;
    }
    const std::string login = protocol::stringMember(request.body, "login");
    const std::string password = protocol::stringMember(request.body, "password");
    if (containsPlaceholder(login) || containsPlaceholder(password)) {
        replyError(request, Error::CannotUseReferences);
        return;
    }
    const std::string uuidText = protocol::stringMember(request.body, "uuid");
    if (uuidText.empty()) {
        saveNewLogin(request);
        return;
    }
    const std::optional<model::Uuid> uuid = uuidFromHex(uuidText);
    if (!uuid) {
        replyError(request, Error::NoValidUuidProvided);
        return;
    }

    const model::Database& database = *m_context.store.database();
    std::vector<const model::Group*> path;
    const model::Group* group = findPath(database.root, *uuid, path);
    const vault::ConstEntryLocation location = vault::findEntry(database, *uuid);
    if (!location || !group || vault::isInRecycleBin(database, *uuid) || isExcluded(database, *uuid, excludedGroup())) {
        saveNewLogin(request);
        return;
    }
    const model::Entry& entry = *location.item;
    if (entry.value(model::fields::UserName).empty() || containsPlaceholder(entry.value(model::fields::Password))) {
        respond(request, saveResult(databaseHash(m_context.store), false));
        return;
    }
    if (entry.value(model::fields::UserName) == login && entry.value(model::fields::Password) == password) {
        respond(request, saveResult(databaseHash(m_context.store), true));
        return;
    }

    SaveRequest question;
    question.client = clientName();
    question.pageUrl = url;
    question.pageHost = host;
    question.userName = login;
    question.existing = summary(entry, group);
    const model::Uuid target = *uuid;
    const bool asked = ask<bool>(
            request, m_context.policy.promptTimeout,
            [this, question](std::function<void(bool)> done) {
                return m_context.prompter.saveLogin(question, std::move(done));
            },
            [this, request, target, login, password](bool accepted) {
                if (!accepted) {
                    replyError(request, Error::ActionCancelledOrDenied);
                    return;
                }
                const model::Database* current = m_context.store.database();
                const vault::ConstEntryLocation now = current ? vault::findEntry(*current, target)
                                                              : vault::ConstEntryLocation();
                if (!isAssociated() || !now) {
                    respond(request, saveResult(databaseHash(m_context.store), false));
                    return;
                }
                model::Entry edited = *now.item;
                if (!containsPlaceholder(edited.value(model::fields::UserName)))
                    edited.setValue(model::fields::UserName, login);
                edited.setValue(model::fields::Password, password, true);
                const bool saved = m_context.store.updateEntry(target, edited);
                respond(request, saveResult(databaseHash(m_context.store), saved));
            },
            [this, request] { replyError(request, Error::ActionCancelledOrDenied); });
    if (!asked)
        replyError(request, Error::ActionCancelledOrDenied);
}

// The group new logins go to by default, wherever it is outside the bin and
// the excluded group.
static const model::Group* defaultLoginGroup(const model::Database& database, const model::Uuid& excluded)
{
    const model::Group* found = nullptr;
    std::vector<const model::Group*> stack{&database.root};
    while (!stack.empty() && !found) {
        const model::Group* group = stack.back();
        stack.pop_back();
        if (group->uuid == database.meta.recycleBinUuid && !group->uuid.isNull())
            continue;
        if (group->uuid == excluded && !excluded.isNull())
            continue;
        if (group->name == kLoginGroupName && group != &database.root)
            found = group;
        for (auto child = group->groups.rbegin(); child != group->groups.rend(); ++child)
            stack.push_back(&*child);
    }
    return found;
}

void ClientSession::saveNewLogin(const Request& request)
{
    const model::Database& database = *m_context.store.database();
    const std::string url = protocol::stringMember(request.body, "url");
    std::optional<model::Uuid> groupUuid = uuidFromHex(protocol::stringMember(request.body, "groupUuid"));
    if (groupUuid && (!vault::findGroup(database, *groupUuid) || vault::isInRecycleBin(database, *groupUuid)
                      || isExcluded(database, *groupUuid, excludedGroup())))
        groupUuid.reset();

    SaveRequest question;
    question.client = clientName();
    question.pageUrl = url;
    question.pageHost = pageHost(url);
    question.userName = protocol::stringMember(request.body, "login");
    if (groupUuid)
        question.groupName = vault::findGroup(database, *groupUuid).item->name;
    else
        question.groupName = kLoginGroupName;

    const bool asked = ask<bool>(
            request, m_context.policy.promptTimeout,
            [this, question](std::function<void(bool)> done) {
                return m_context.prompter.saveLogin(question, std::move(done));
            },
            [this, request, groupUuid, question](bool accepted) {
                if (!accepted) {
                    replyError(request, Error::ActionCancelledOrDenied);
                    return;
                }
                if (!isAssociated()) {
                    replyError(request, Error::AssociationFailed);
                    return;
                }
                const model::Database& current = *m_context.store.database();
                const model::Uuid excluded = excludedGroup();
                std::optional<model::Uuid> group = groupUuid;
                if (group && (!vault::findGroup(current, *group) || vault::isInRecycleBin(current, *group)
                              || isExcluded(current, *group, excluded)))
                    group.reset();
                if (!group) {
                    if (const model::Group* existing = defaultLoginGroup(current, excluded)) {
                        group = existing->uuid;
                    } else {
                        model::Group draft;
                        draft.name = kLoginGroupName;
                        draft.iconId = kLoginIcon;
                        group = m_context.store.addGroup(current.root.uuid, std::move(draft));
                    }
                }
                model::Entry entry;
                entry.setValue(model::fields::Title, question.pageHost);
                entry.setValue(model::fields::UserName, protocol::stringMember(request.body, "login"));
                entry.setValue(model::fields::Password, protocol::stringMember(request.body, "password"), true);
                entry.setValue(model::fields::Url, question.pageUrl);
                entry.setValue(model::fields::Notes, std::string());
                entry.iconId = kLoginIcon;
                const bool saved = group && m_context.store.addEntry(*group, std::move(entry));
                respond(request, saveResult(databaseHash(m_context.store), saved));
            },
            [this, request] { replyError(request, Error::ActionCancelledOrDenied); });
    if (!asked)
        replyError(request, Error::ActionCancelledOrDenied);
}

static Value groupJson(const model::Group& group, const model::Uuid& bin, const model::Uuid& excluded)
{
    Value::Array children;
    for (const model::Group& child : group.groups) {
        if ((!bin.isNull() && child.uuid == bin) || (!excluded.isNull() && child.uuid == excluded))
            continue;
        children.push_back(groupJson(child, bin, excluded));
    }
    Value json = Value::object();
    json.insert("name", group.name);
    json.insert("uuid", uuidToHex(group.uuid));
    json.insert("children", Value(std::move(children)));
    return json;
}

void ClientSession::getDatabaseGroups(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const model::Database& database = *m_context.store.database();
    Value::Array groups;
    groups.push_back(groupJson(database.root, database.meta.recycleBinUuid, excludedGroup()));
    Value params = Value::object();
    params.insert("groups", Value(std::move(groups)));
    respond(request, std::move(params));
}

static std::optional<std::vector<std::string>> groupPath(std::string_view text)
{
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= text.size()) {
        size_t slash = text.find('/', start);
        if (slash == std::string_view::npos)
            slash = text.size();
        const std::string_view part = text.substr(start, slash - start);
        if (part.empty() || part.size() > kMaxGroupNameBytes || parts.size() >= kMaxGroupPathParts)
            return std::nullopt;
        for (char c : part) {
            if (uint8_t(c) < 0x20 || uint8_t(c) == 0x7f)
                return std::nullopt;
        }
        parts.emplace_back(part);
        start = slash + 1;
    }
    return parts;
}

// The deepest existing group along the path from the root, and how many
// of the path's parts it covers; null when the path goes into the excluded
// group.
static std::pair<const model::Group*, size_t> existingPath(const model::Database& database,
                                                          const std::vector<std::string>& parts,
                                                          const model::Uuid& excluded)
{
    const model::Group* group = &database.root;
    size_t depth = 0;
    for (const std::string& part : parts) {
        const model::Group* next = nullptr;
        for (const model::Group& child : group->groups) {
            const bool isBin = !database.meta.recycleBinUuid.isNull() && child.uuid == database.meta.recycleBinUuid;
            if (child.name == part && !isBin) {
                next = &child;
                break;
            }
        }
        if (next && !excluded.isNull() && next->uuid == excluded)
            return {nullptr, depth};
        if (!next)
            break;
        group = next;
        ++depth;
    }
    return {group, depth};
}

void ClientSession::createNewGroup(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const std::string name = protocol::stringMember(request.body, "groupName");
    const std::optional<std::vector<std::string>> parts = groupPath(name);
    if (!parts) {
        replyError(request, Error::CannotCreateNewGroup);
        return;
    }
    const auto [existing, depth] = existingPath(*m_context.store.database(), *parts, excludedGroup());
    if (!existing) {
        replyError(request, Error::CannotCreateNewGroup);
        return;
    }
    if (depth == parts->size()) {
        Value params = Value::object();
        params.insert("name", existing->name);
        params.insert("uuid", uuidToHex(existing->uuid));
        respond(request, std::move(params));
        return;
    }

    GroupRequest question;
    question.client = clientName();
    question.path = name;
    const std::vector<std::string> path = *parts;
    const bool asked = ask<bool>(
            request, m_context.policy.promptTimeout,
            [this, question](std::function<void(bool)> done) {
                return m_context.prompter.createGroup(question, std::move(done));
            },
            [this, request, path](bool accepted) {
                if (!accepted) {
                    replyError(request, Error::ActionCancelledOrDenied);
                    return;
                }
                if (!isAssociated()) {
                    replyError(request, Error::AssociationFailed);
                    return;
                }
                const auto [from, covered] = existingPath(*m_context.store.database(), path, excludedGroup());
                if (!from) {
                    replyError(request, Error::CannotCreateNewGroup);
                    return;
                }
                model::Uuid parent = from->uuid;
                std::string lastName = from->name;
                for (size_t i = covered; i < path.size(); ++i) {
                    model::Group draft;
                    draft.name = path[i];
                    draft.customData.push_back({std::string(options::HideEntry), "false", m_context.store.now()});
                    const std::optional<model::Uuid> made = m_context.store.addGroup(parent, std::move(draft));
                    if (!made) {
                        replyError(request, Error::CannotCreateNewGroup);
                        return;
                    }
                    parent = *made;
                    lastName = path[i];
                }
                Value params = Value::object();
                params.insert("name", lastName);
                params.insert("uuid", uuidToHex(parent));
                respond(request, std::move(params));
            },
            [this, request] { replyError(request, Error::ActionCancelledOrDenied); });
    if (!asked)
        replyError(request, Error::ActionCancelledOrDenied);
}

void ClientSession::getTotp(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const std::optional<model::Uuid> uuid = uuidFromHex(protocol::stringMember(request.body, "uuid"));
    if (!uuid) {
        replyError(request, Error::NoValidUuidProvided);
        return;
    }
    // Only for an entry this client was given for a page: the code is as
    // much a secret as the password.
    const vault::ConstEntryLocation location = vault::findEntry(*m_context.store.database(), *uuid);
    if (!m_released.contains(*uuid) || !location) {
        replyError(request, Error::ActionCancelledOrDenied);
        return;
    }
    std::string code;
    if (const std::optional<vault::TotpConfig> totp = vault::totpConfig(*location.item))
        code = vault::totpCode(*totp, m_context.store.now());
    Value params = Value::object();
    params.insert("totp", code);
    respond(request, std::move(params));
}

} // namespace passwords::browser
