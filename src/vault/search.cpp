// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/search.h"

#include "vault/casefold.h"
#include "vault/totp.h"

#include <algorithm>

namespace passwords::vault {

static ConstEntryLocation findEntryIn(const model::Group& group, const model::Uuid& uuid)
{
    for (const model::Entry& entry : group.entries) {
        if (entry.uuid == uuid)
            return {&entry, &group};
    }
    for (const model::Group& child : group.groups) {
        if (const ConstEntryLocation found = findEntryIn(child, uuid))
            return found;
    }
    return {};
}

static ConstGroupLocation findGroupIn(const model::Group& group, const model::Uuid& uuid)
{
    for (const model::Group& child : group.groups) {
        if (child.uuid == uuid)
            return {&child, &group};
        if (const ConstGroupLocation found = findGroupIn(child, uuid))
            return found;
    }
    return {};
}

ConstEntryLocation findEntry(const model::Database& database, const model::Uuid& uuid)
{
    return findEntryIn(database.root, uuid);
}

EntryLocation findEntry(model::Database& database, const model::Uuid& uuid)
{
    const ConstEntryLocation found = findEntry(std::as_const(database), uuid);
    return {const_cast<model::Entry*>(found.item), const_cast<model::Group*>(found.parent)};
}

ConstGroupLocation findGroup(const model::Database& database, const model::Uuid& uuid)
{
    if (database.root.uuid == uuid)
        return {&database.root, nullptr};
    return findGroupIn(database.root, uuid);
}

GroupLocation findGroup(model::Database& database, const model::Uuid& uuid)
{
    const ConstGroupLocation found = findGroup(std::as_const(database), uuid);
    return {const_cast<model::Group*>(found.item), const_cast<model::Group*>(found.parent)};
}

bool contains(const model::Group& group, const model::Uuid& uuid)
{
    if (group.uuid == uuid)
        return true;
    for (const model::Entry& entry : group.entries) {
        if (entry.uuid == uuid)
            return true;
    }
    for (const model::Group& child : group.groups) {
        if (contains(child, uuid))
            return true;
    }
    return false;
}

const model::Group* recycleBin(const model::Database& database)
{
    if (database.meta.recycleBinUuid.isNull())
        return nullptr;
    return findGroup(database, database.meta.recycleBinUuid).item;
}

model::Group* recycleBin(model::Database& database)
{
    return const_cast<model::Group*>(recycleBin(std::as_const(database)));
}

bool isInRecycleBin(const model::Database& database, const model::Uuid& uuid)
{
    const model::Group* bin = recycleBin(database);
    return bin && contains(*bin, uuid);
}

namespace {

// Lower is better.
enum Rank {
    TitlePrefix,
    TitleContains,
    InUserName,
    InUrl,
    Elsewhere,
    NoMatch,
};

struct Hit
{
    int rank;
    // The folded title, in Walk::titles.
    size_t titleOffset;
    size_t titleSize;
    const model::Entry* entry;
};

class Matcher
{
public:
    explicit Matcher(std::string_view query)
    {
        const std::string folded = foldCase(query);
        size_t i = 0;
        while (i < folded.size()) {
            while (i < folded.size() && isSpace(folded[i]))
                ++i;
            const size_t start = i;
            while (i < folded.size() && !isSpace(folded[i]))
                ++i;
            if (i > start)
                m_terms.push_back(folded.substr(start, i - start));
        }
        for (const std::string& term : m_terms) {
            if (!m_whole.empty())
                m_whole.push_back(' ');
            m_whole += term;
        }
        m_termRanks.resize(m_terms.size());
    }

    bool isEmpty() const { return m_terms.empty(); }

    int rank(const model::Entry& entry)
    {
        if (m_terms.empty())
            return Elsewhere;
        std::fill(m_termRanks.begin(), m_termRanks.end(), NoMatch);
        m_remaining = m_terms.size();

        bool prefix = false;
        const std::string_view title = entry.value(model::fields::Title);
        if (!title.empty()) {
            foldCase(title, m_folded);
            prefix = m_folded.starts_with(m_whole);
            matchFolded(TitleContains);
        }
        if (m_remaining > 0)
            check(entry.value(model::fields::UserName), InUserName);
        if (m_remaining > 0)
            check(entry.value(model::fields::Url), InUrl);
        if (m_remaining > 0) {
            for (const model::StringField& field : entry.strings) {
                if (field.key == model::fields::Title || field.key == model::fields::UserName || field.key == model::fields::Url
                    || field.key == model::fields::Password)
                    continue;
                if (field.isProtected && field.key != model::fields::Notes)
                    continue;
                check(field.value, Elsewhere);
                if (m_remaining == 0)
                    break;
            }
        }
        if (m_remaining > 0) {
            for (const std::string& tag : entry.tags) {
                check(tag, Elsewhere);
                if (m_remaining == 0)
                    break;
            }
        }
        if (m_remaining > 0)
            return NoMatch;
        if (prefix)
            return TitlePrefix;
        return *std::max_element(m_termRanks.begin(), m_termRanks.end());
    }

private:
    static bool isSpace(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }

    void check(std::string_view text, int fieldRank)
    {
        if (text.empty())
            return;
        foldCase(text, m_folded);
        matchFolded(fieldRank);
    }

    void matchFolded(int fieldRank)
    {
        for (size_t i = 0; i < m_terms.size(); ++i) {
            if (m_termRanks[i] == NoMatch && m_folded.find(m_terms[i]) != std::string::npos) {
                m_termRanks[i] = fieldRank;
                --m_remaining;
            }
        }
    }

    std::vector<std::string> m_terms;
    std::string m_whole;
    std::vector<int> m_termRanks;
    size_t m_remaining = 0;
    // Reused for every field, so that matching allocates only while it grows.
    std::string m_folded;
};

struct Walk
{
    const SearchOptions& options;
    Matcher& matcher;
    model::Uuid bin;
    bool includeBin;
    std::vector<Hit>& hits;
    // Every hit's folded title, one after the other, so that sorting
    // compares bytes (UTF-8 sorts by code point) without an allocation
    // per entry.
    std::string& titles;
    std::string scratch;
};

} // namespace

static void collect(const model::Group& group, bool parentSearchable, Walk& walk)
{
    if (!walk.includeBin && !walk.bin.isNull() && group.uuid == walk.bin)
        return;
    const bool searchable = group.enableSearching == model::TriState::Inherit ? parentSearchable
                                                                             : group.enableSearching == model::TriState::Enabled;
    if (searchable || walk.matcher.isEmpty()) {
        for (const model::Entry& entry : group.entries) {
            if (!walk.options.tag.empty() && std::find(entry.tags.begin(), entry.tags.end(), walk.options.tag) == entry.tags.end())
                continue;
            const int rank = walk.matcher.rank(entry);
            if (rank == NoMatch)
                continue;
            if (walk.options.onlyWithOtp && !totpConfig(entry))
                continue;
            foldCase(entry.value(model::fields::Title), walk.scratch);
            walk.hits.push_back({rank, walk.titles.size(), walk.scratch.size(), &entry});
            walk.titles += walk.scratch;
        }
    }
    for (const model::Group& child : group.groups)
        collect(child, searchable, walk);
}

static bool pathTo(const model::Group& group, const model::Uuid& uuid, std::vector<const model::Group*>& path)
{
    path.push_back(&group);
    if (group.uuid == uuid)
        return true;
    for (const model::Group& child : group.groups) {
        if (pathTo(child, uuid, path))
            return true;
    }
    path.pop_back();
    return false;
}

std::vector<const model::Entry*> search(const model::Database& database, std::string_view query, const SearchOptions& options)
{
    Matcher matcher(query);
    std::vector<Hit> hits;
    const model::Group* bin = recycleBin(database);
    const model::Uuid binUuid = bin ? bin->uuid : model::Uuid();

    const model::Group* start = &database.root;
    bool parentSearchable = true;
    bool includeBin = options.includeRecycleBin;
    if (!options.group.isNull()) {
        std::vector<const model::Group*> path;
        if (!pathTo(database.root, options.group, path))
            return {};
        start = path.back();
        for (size_t i = 0; i + 1 < path.size(); ++i) {
            if (path[i]->enableSearching != model::TriState::Inherit)
                parentSearchable = path[i]->enableSearching == model::TriState::Enabled;
            if (path[i]->uuid == binUuid)
                includeBin = true;
        }
    }

    std::string titles;
    Walk walk{options, matcher, binUuid, includeBin || start->uuid == binUuid, hits, titles, {}};
    collect(*start, parentSearchable, walk);

    std::sort(hits.begin(), hits.end(), [&titles](const Hit& a, const Hit& b) {
        if (a.rank != b.rank)
            return a.rank < b.rank;
        const std::string_view titleA(titles.data() + a.titleOffset, a.titleSize);
        const std::string_view titleB(titles.data() + b.titleOffset, b.titleSize);
        if (const int order = titleA.compare(titleB); order != 0)
            return order < 0;
        return a.entry->uuid < b.entry->uuid;
    });

    std::vector<const model::Entry*> entries;
    entries.reserve(hits.size());
    for (const Hit& hit : hits)
        entries.push_back(hit.entry);
    return entries;
}

static void collectTags(const model::Group& group, const model::Uuid& bin, std::vector<std::string>& tags)
{
    if (!bin.isNull() && group.uuid == bin)
        return;
    for (const model::Entry& entry : group.entries)
        tags.insert(tags.end(), entry.tags.begin(), entry.tags.end());
    for (const model::Group& child : group.groups)
        collectTags(child, bin, tags);
}

std::vector<std::string> allTags(const model::Database& database)
{
    const model::Group* bin = recycleBin(database);
    std::vector<std::string> tags;
    collectTags(database.root, bin ? bin->uuid : model::Uuid(), tags);
    std::sort(tags.begin(), tags.end());
    tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
    tags.erase(std::remove(tags.begin(), tags.end(), std::string()), tags.end());
    return tags;
}

} // namespace passwords::vault
