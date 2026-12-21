// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/import.h"

#include "vault/casefold.h"
#include "vault/editing.h"
#include "vault/totp.h"

#include <algorithm>
#include <map>
#include <set>
#include <unordered_map>

namespace passwords::vault {

static std::string_view trimmed(std::string_view text)
{
    const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!text.empty() && space(text.front()))
        text.remove_prefix(1);
    while (!text.empty() && space(text.back()))
        text.remove_suffix(1);
    return text;
}

static std::string asciiLower(std::string_view text)
{
    std::string lower(text);
    for (char& c : lower) {
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    }
    return lower;
}

std::vector<ImportColumn> detectImportColumns(const std::vector<std::string>& header)
{
    static const std::map<std::string, ImportColumn, std::less<>> names = {
        {"title", ImportColumn::Title},
        {"name", ImportColumn::Title},
        {"account", ImportColumn::Title},
        {"url", ImportColumn::Url},
        {"website", ImportColumn::Url},
        {"web site", ImportColumn::Url},
        {"login_uri", ImportColumn::Url},
        {"address", ImportColumn::Url},
        {"username", ImportColumn::UserName},
        {"user name", ImportColumn::UserName},
        {"user", ImportColumn::UserName},
        {"login", ImportColumn::UserName},
        {"login_username", ImportColumn::UserName},
        {"email", ImportColumn::UserName},
        {"password", ImportColumn::Password},
        {"login_password", ImportColumn::Password},
        {"notes", ImportColumn::Notes},
        {"note", ImportColumn::Notes},
        {"comments", ImportColumn::Notes},
        {"otpauth", ImportColumn::Otp},
        {"otpauth url", ImportColumn::Otp},
        {"otp", ImportColumn::Otp},
        {"totp", ImportColumn::Otp},
        {"login_totp", ImportColumn::Otp},
        {"one-time password", ImportColumn::Otp},
    };
    std::vector<ImportColumn> columns;
    std::set<ImportColumn> taken;
    for (const std::string& name : header) {
        const auto found = names.find(asciiLower(trimmed(name)));
        ImportColumn column = found == names.end() ? ImportColumn::Ignore : found->second;
        if (column != ImportColumn::Ignore && !taken.insert(column).second)
            column = ImportColumn::Ignore;
        columns.push_back(column);
    }
    return columns;
}

bool isKnownImportHeader(const std::vector<ImportColumn>& columns)
{
    const auto has = [&columns](ImportColumn column) { return std::ranges::find(columns, column) != columns.end(); };
    return has(ImportColumn::Password) &&
           (has(ImportColumn::Title) || has(ImportColumn::Url) || has(ImportColumn::UserName));
}

ImportSource itemsFromCsv(const CsvTable& table, const std::vector<ImportColumn>& columns, bool hasHeader)
{
    ImportSource source;
    for (size_t r = hasHeader ? 1 : 0; r < table.rows.size(); ++r) {
        const std::vector<std::string>& row = table.rows[r];
        const size_t line = r < table.lines.size() ? table.lines[r] : 0;
        bool extra = false;
        for (size_t c = columns.size(); c < row.size(); ++c)
            extra = extra || !trimmed(row[c]).empty();
        if (extra) {
            source.problems.push_back({ImportProblem::Kind::ExtraFields, line, {}});
            continue;
        }
        ImportItem item;
        item.line = line;
        bool empty = true;
        for (size_t c = 0; c < columns.size() && c < row.size(); ++c) {
            std::string* target = nullptr;
            switch (columns[c]) {
            case ImportColumn::Ignore:
                break;
            case ImportColumn::Title:
                target = &item.title;
                break;
            case ImportColumn::Url:
                target = &item.url;
                break;
            case ImportColumn::UserName:
                target = &item.userName;
                break;
            case ImportColumn::Password:
                target = &item.password;
                break;
            case ImportColumn::Notes:
                target = &item.notes;
                break;
            case ImportColumn::Otp:
                target = &item.otp;
                break;
            }
            if (!target)
                continue;
            // Passwords and notes are kept as they are: spaces may be part of
            // them.
            const bool exact = columns[c] == ImportColumn::Password || columns[c] == ImportColumn::Notes;
            *target = exact ? row[c] : std::string(trimmed(row[c]));
            empty = empty && trimmed(row[c]).empty();
        }
        if (empty) {
            source.problems.push_back({ImportProblem::Kind::Empty, line, {}});
            continue;
        }
        source.items.push_back(std::move(item));
    }
    return source;
}

static void collectEntries(const model::Group& group, const model::Uuid& recycleBin, std::vector<std::string>& path,
                           ImportSource& source, std::set<model::Uuid>& icons)
{
    for (const model::Entry& entry : group.entries) {
        ImportItem item;
        item.title = std::string(entry.value(model::fields::Title));
        item.url = std::string(entry.value(model::fields::Url));
        item.userName = std::string(entry.value(model::fields::UserName));
        item.password = std::string(entry.value(model::fields::Password));
        item.notes = std::string(entry.value(model::fields::Notes));
        item.entry = entry;
        item.path = path;
        if (!entry.customIconUuid.isNull())
            icons.insert(entry.customIconUuid);
        source.items.push_back(std::move(item));
    }
    for (const model::Group& child : group.groups) {
        if (!recycleBin.isNull() && child.uuid == recycleBin)
            continue;
        path.push_back(child.name);
        collectEntries(child, recycleBin, path, source, icons);
        path.pop_back();
    }
}

ImportSource itemsFromDatabase(const model::Database& source)
{
    ImportSource result;
    std::vector<std::string> path;
    std::set<model::Uuid> icons;
    collectEntries(source.root, source.meta.recycleBinEnabled ? source.meta.recycleBinUuid : model::Uuid(), path,
                   result, icons);
    for (const model::CustomIcon& icon : source.meta.customIcons) {
        if (icons.contains(icon.uuid))
            result.icons.push_back(icon);
    }
    return result;
}

static std::string hostOf(std::string_view url)
{
    std::string_view rest = trimmed(url);
    if (const size_t scheme = rest.find("://"); scheme != std::string_view::npos)
        rest.remove_prefix(scheme + 3);
    rest = rest.substr(0, rest.find_first_of("/?#"));
    if (const size_t at = rest.rfind('@'); at != std::string_view::npos)
        rest.remove_prefix(at + 1);
    if (!rest.starts_with('[')) {
        if (const size_t colon = rest.rfind(':'); colon != std::string_view::npos)
            rest = rest.substr(0, colon);
    }
    std::string host = asciiLower(rest);
    while (host.ends_with('.'))
        host.pop_back();
    if (host.starts_with("www."))
        host.erase(0, 4);
    return host;
}

std::string importMatchKey(std::string_view url, std::string_view title, std::string_view userName)
{
    std::string site = hostOf(url);
    if (site.empty())
        site = "title:" + foldCase(trimmed(title));
    return site + '\n' + foldCase(trimmed(userName));
}

static void collectExisting(const model::Group& group, const model::Uuid& recycleBin,
                            std::unordered_map<std::string, const model::Entry*>& keys)
{
    if (!recycleBin.isNull() && group.uuid == recycleBin)
        return;
    for (const model::Entry& entry : group.entries) {
        keys.emplace(importMatchKey(entry.value(model::fields::Url), entry.value(model::fields::Title),
                                    entry.value(model::fields::UserName)),
                     &entry);
    }
    for (const model::Group& child : group.groups)
        collectExisting(child, recycleBin, keys);
}

// The key the value gives: an otpauth URI, or a bare base 32 key with the
// usual settings.
static std::optional<TotpConfig> otpConfig(std::string_view value, const ImportItem& item)
{
    value = trimmed(value);
    if (value.empty())
        return std::nullopt;
    if (std::optional<TotpConfig> config = parseOtpAuthUri(value))
        return config;
    std::optional<std::string> secret = base32Decode(value);
    if (!secret || secret->empty())
        return std::nullopt;
    TotpConfig config;
    config.secret = std::move(*secret);
    config.issuer = item.title;
    config.account = item.userName;
    return config;
}

ImportPlan planImport(ImportSource source, const model::Database& target)
{
    ImportPlan plan;
    plan.items = std::move(source.items);
    plan.problems = std::move(source.problems);
    plan.icons = std::move(source.icons);
    std::unordered_map<std::string, const model::Entry*> existing;
    collectExisting(target.root, target.meta.recycleBinEnabled ? target.meta.recycleBinUuid : model::Uuid(),
                    existing);
    for (size_t i = 0; i < plan.items.size(); ++i) {
        const ImportItem& item = plan.items[i];
        if (!item.otp.empty() && !otpConfig(item.otp, item))
            plan.problems.push_back({ImportProblem::Kind::InvalidOtp, item.line, item.title});
        const auto found = existing.find(importMatchKey(item.url, item.title, item.userName));
        if (found == existing.end()) {
            plan.additions.push_back(i);
            continue;
        }
        const model::Entry& entry = *found->second;
        plan.duplicates.push_back({i, entry.uuid, entry.value(model::fields::Password) == item.password});
    }
    std::ranges::stable_sort(plan.problems, {}, &ImportProblem::line);
    return plan;
}

static model::Group* findGroup(model::Group& group, const model::Uuid& uuid)
{
    if (group.uuid == uuid)
        return &group;
    for (model::Group& child : group.groups) {
        if (model::Group* found = findGroup(child, uuid))
            return found;
    }
    return nullptr;
}

static void collectUuids(const model::Group& group, std::set<model::Uuid>& uuids)
{
    uuids.insert(group.uuid);
    for (const model::Entry& entry : group.entries)
        uuids.insert(entry.uuid);
    for (const model::Group& child : group.groups)
        collectUuids(child, uuids);
}

static model::Entry entryFromItem(const ImportItem& item, std::string_view otpField)
{
    model::Entry entry;
    std::string title = item.title;
    if (title.empty())
        title = hostOf(item.url);
    if (title.empty())
        title = item.userName;
    entry.setValue(model::fields::Title, std::move(title));
    entry.setValue(model::fields::UserName, item.userName);
    entry.setValue(model::fields::Password, item.password, true);
    entry.setValue(model::fields::Url, item.url);
    entry.setValue(model::fields::Notes, item.notes);
    if (!item.otp.empty()) {
        if (std::optional<TotpConfig> config = otpConfig(item.otp, item))
            setTotp(entry, *config);
        else
            entry.setValue(otpField, std::string(trimmed(item.otp)), true);
    }
    return entry;
}

ImportOutcome applyImport(model::Database& database, const ImportPlan& plan, const ImportTarget& target,
                          DuplicatePolicy policy, model::Time now, std::string_view otpField)
{
    ImportOutcome outcome;
    std::optional<model::Uuid> base = target.group;
    if (!base) {
        model::Group draft;
        draft.name = target.newGroupName;
        base = addGroup(database, database.root.uuid, std::move(draft), now);
    } else if (!findGroup(database.root, *base)) {
        base.reset();
    }
    if (!base)
        return outcome;
    outcome.group = base;

    for (const model::CustomIcon& icon : plan.icons) {
        const bool present = std::ranges::any_of(database.meta.customIcons,
                                                 [&icon](const model::CustomIcon& own) { return own.uuid == icon.uuid; });
        if (!present)
            database.meta.customIcons.push_back(icon);
    }

    std::set<model::Uuid> taken;
    collectUuids(database.root, taken);
    // The groups made for the items' paths, by their path.
    std::map<std::vector<std::string>, model::Uuid> made;
    const auto groupFor = [&](const std::vector<std::string>& path) -> std::optional<model::Uuid> {
        model::Uuid parent = *base;
        std::vector<std::string> prefix;
        for (const std::string& name : path) {
            prefix.push_back(name);
            if (const auto found = made.find(prefix); found != made.end()) {
                parent = found->second;
                continue;
            }
            model::Group* group = findGroup(database.root, parent);
            if (!group)
                return std::nullopt;
            std::optional<model::Uuid> uuid;
            for (const model::Group& child : group->groups) {
                if (child.name == name)
                    uuid = child.uuid;
            }
            if (!uuid) {
                model::Group draft;
                draft.name = name;
                uuid = addGroup(database, parent, std::move(draft), now);
            }
            if (!uuid)
                return std::nullopt;
            made.emplace(prefix, *uuid);
            taken.insert(*uuid);
            parent = *uuid;
        }
        return parent;
    };

    const auto add = [&](const ImportItem& item) {
        const std::optional<model::Uuid> parent = groupFor(item.path);
        if (!parent)
            return;
        if (!item.entry) {
            if (std::optional<model::Uuid> uuid = addEntry(database, *parent, entryFromItem(item, otpField), now)) {
                taken.insert(*uuid);
                ++outcome.added;
            }
            return;
        }
        model::Entry entry = *item.entry;
        if (taken.contains(entry.uuid)) {
            entry.uuid = newUuid();
            for (model::Entry& old : entry.history)
                old.uuid = entry.uuid;
        }
        entry.previousParentGroup = model::Uuid();
        entry.times.locationChanged = now;
        taken.insert(entry.uuid);
        model::Group* group = findGroup(database.root, *parent);
        group->entries.push_back(std::move(entry));
        ++outcome.added;
    };

    for (const size_t index : plan.additions)
        add(plan.items[index]);
    for (const ImportDuplicate& duplicate : plan.duplicates) {
        const ImportItem& item = plan.items[duplicate.item];
        switch (policy) {
        case DuplicatePolicy::Skip:
            ++outcome.skipped;
            break;
        case DuplicatePolicy::KeepBoth:
            add(item);
            break;
        case DuplicatePolicy::ReplacePassword: {
            std::optional<model::Entry> existing;
            const auto find = [&](auto& self, const model::Group& group) -> void {
                for (const model::Entry& entry : group.entries) {
                    if (entry.uuid == duplicate.existing)
                        existing = entry;
                }
                for (const model::Group& child : group.groups)
                    self(self, child);
            };
            find(find, database.root);
            if (!existing || existing->value(model::fields::Password) == item.password) {
                ++outcome.skipped;
                break;
            }
            existing->setValue(model::fields::Password, item.password, true);
            if (updateEntry(database, duplicate.existing, *existing, now))
                ++outcome.replaced;
            else
                ++outcome.skipped;
            break;
        }
        }
    }
    return outcome;
}

} // namespace passwords::vault
