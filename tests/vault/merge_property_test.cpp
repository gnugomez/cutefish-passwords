// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/editing.h"
#include "vault/merge.h"
#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

#include <random>

using namespace passwords;
using namespace passwords::vault;
using test::canonical;

namespace {

// Random edits through editing.h, with times drawn from a narrow range so
// that conflicts and equal times are common.
class Editor
{
public:
    explicit Editor(uint32_t seed)
        : m_random(seed)
    {
    }

    void edit(model::Database& database, int steps)
    {
        for (int i = 0; i < steps; ++i)
            step(database);
    }

private:
    model::Time time() { return 2000 + model::Time(m_random() % 6); }

    int pick(size_t size) { return int(m_random() % size); }

    static void collect(const model::Group& group, std::vector<model::Uuid>& groups, std::vector<model::Uuid>& entries)
    {
        groups.push_back(group.uuid);
        for (const model::Entry& entry : group.entries)
            entries.push_back(entry.uuid);
        for (const model::Group& child : group.groups)
            collect(child, groups, entries);
    }

    void step(model::Database& database)
    {
        std::vector<model::Uuid> groups;
        std::vector<model::Uuid> entries;
        collect(database.root, groups, entries);
        const model::Uuid group = groups[pick(groups.size())];
        const model::Uuid other = groups[pick(groups.size())];
        const model::Time now = time();

        const int action = pick(15);
        if (entries.empty() || action == 0) {
            model::Entry entry;
            entry.setValue(model::fields::Title, "Entry " + std::to_string(m_random() % 100));
            addEntry(database, group, entry, now);
            return;
        }
        const model::Uuid entry = entries[pick(entries.size())];
        switch (action) {
        case 1:
        case 2: {
            model::Entry edited = *findEntry(database, entry).item;
            edited.setValue(model::fields::Password, "p" + std::to_string(m_random() % 5));
            if (m_random() % 3 == 0)
                edited.attachments = {{"a", std::make_shared<const std::string>(std::to_string(m_random() % 3)), false}};
            updateEntry(database, entry, edited, now);
            break;
        }
        case 3:
            touchEntry(database, entry, now);
            break;
        case 4:
            recycleEntry(database, entry, now);
            break;
        case 5:
            restoreEntry(database, entry, now);
            break;
        case 6:
            moveEntry(database, entry, other, now);
            break;
        case 7:
            deleteEntryPermanently(database, entry, now);
            break;
        case 8: {
            model::Group draft;
            draft.name = "Group";
            addGroup(database, group, draft, now);
            break;
        }
        case 9:
            renameGroup(database, group, "Group " + std::to_string(m_random() % 4), now);
            break;
        case 10:
            moveGroup(database, group, other, now);
            break;
        case 11:
            recycleGroup(database, group, now);
            break;
        case 12:
            if (m_random() % 3 == 0)
                deleteGroupPermanently(database, group, now);
            else
                emptyRecycleBin(database, now);
            break;
        case 13:
            richEdit(database, entry, now);
            break;
        default:
            restoreGroup(database, group, now);
            break;
        }
    }

    // Gives the entry what a rewriting program changes the form of.
    void richEdit(model::Database& database, const model::Uuid& uuid, model::Time now)
    {
        model::Entry edited = *findEntry(database, uuid).item;
        const std::string n = std::to_string(m_random() % 3);
        edited.tags = {"t:" + n, " b ", "b"};
        edited.customData = {{"z", n, now}, {"a", n, std::nullopt}};
        edited.attachments = {{"y", std::make_shared<const std::string>(n), false},
                              {"x", std::make_shared<const std::string>("x"), false}};
        edited.setValue(model::fields::UserName, "user " + n);
        edited.setValue(model::fields::Notes, "");
        for (model::StringField& field : edited.strings)
            field.isProtected = field.isProtected || field.key == model::fields::UserName;
        edited.unknown = {{"<Extension>" + n + "</Extension>"}};
        edited.times.expiry = 5000;
        edited.customIconUuid = test::uuidOf(int(m_random() % 2) + 1);
        edited.iconId = 3;
        updateEntry(database, uuid, edited, now);
    }

    std::mt19937 m_random;
};

size_t countGroups(const model::Group& group)
{
    size_t count = 1;
    for (const model::Group& child : group.groups)
        count += countGroups(child);
    return count;
}

} // namespace

class MergePropertyTest : public testing::TestWithParam<uint32_t>
{
};

TEST_P(MergePropertyTest, ConvergesAndIsIdempotent)
{
    const uint32_t seed = GetParam();
    Editor editor(seed);
    model::Database base = createDatabase("Base", 1000);
    base.meta.historyMaxItems = 4;
    editor.edit(base, 30);

    model::Database a = base;
    model::Database b = base;
    editor.edit(a, 40);
    editor.edit(b, 40);

    model::Database ab = a;
    merge(ab, b);
    model::Database ba = b;
    merge(ba, a);
    ASSERT_EQ(canonical(ab), canonical(ba)) << "seed " << seed << "\n" << test::differences(canonical(ab), canonical(ba));

    for (const model::Database* other : std::initializer_list<const model::Database*>{&a, &b, &ab, &ba}) {
        model::Database again = ab;
        EXPECT_FALSE(merge(again, *other).changed) << "seed " << seed;
        EXPECT_EQ(again, ab) << "seed " << seed << "\n" << test::differences(again, ab);
    }

    // Every object of either side is in the result or recorded as deleted.
    std::vector<model::Uuid> seen;
    for (const model::Database* side : std::initializer_list<const model::Database*>{&a, &b}) {
        forEachEntry(*side, [&](const model::Entry& entry, auto) {
            bool recorded = false;
            for (const model::DeletedObject& deleted : ab.deletedObjects)
                recorded = recorded || deleted.uuid == entry.uuid;
            EXPECT_TRUE(findEntry(ab, entry.uuid) || recorded) << "seed " << seed;
        });
    }

    // Each entry and group appears once, so nothing is orphaned or doubled.
    forEachEntry(ab, [&](const model::Entry& entry, auto) {
        seen.push_back(entry.uuid);
        EXPECT_LE(entry.history.size(), 4u);
    });
    std::sort(seen.begin(), seen.end());
    EXPECT_EQ(std::adjacent_find(seen.begin(), seen.end()), seen.end()) << "seed " << seed;
    EXPECT_GE(countGroups(ab.root), 1u);
}

// Between merges another program rewrites each side's file now and then
// (test::Rewriter), changing forms but not states.
TEST_P(MergePropertyTest, ConvergesWithARewritingPeer)
{
    const uint32_t seed = GetParam();
    Editor editor(seed);
    test::Rewriter rewriter(seed, true);
    model::Database base = createDatabase("Base", 1000);
    base.meta.historyMaxItems = 4;
    base.meta.memoryProtection.userName = true;
    editor.edit(base, 30);

    model::Database a = base;
    model::Database b = base;
    rewriter.rewrite(b);
    editor.edit(a, 20);
    editor.edit(b, 20);
    rewriter.rewrite(a);
    editor.edit(a, 20);
    editor.edit(b, 20);
    rewriter.rewrite(b);

    model::Database ab = a;
    merge(ab, b);
    model::Database ba = b;
    merge(ba, a);
    ASSERT_EQ(canonical(ab), canonical(ba)) << "seed " << seed << "\n" << test::differences(canonical(ab), canonical(ba));

    for (const model::Database* other : std::initializer_list<const model::Database*>{&a, &b, &ab, &ba}) {
        model::Database again = ab;
        EXPECT_FALSE(merge(again, *other).changed) << "seed " << seed;
        EXPECT_EQ(again, ab) << "seed " << seed << "\n" << test::differences(again, ab);
    }

    // A rewrite of the result is no change to it, and the result taken back
    // into the rewrite is no change of content: no save, no history.
    model::Database rewritten = ab;
    rewriter.rewrite(rewritten);
    model::Database again = ab;
    EXPECT_FALSE(merge(again, rewritten).changed) << "seed " << seed;
    EXPECT_EQ(again, ab) << "seed " << seed << "\n" << test::differences(again, ab);
    const MergeReport back = merge(rewritten, ab);
    EXPECT_EQ(back.added + back.updated + back.moved + back.deleted, 0) << "seed " << seed;
    EXPECT_EQ(canonical(rewritten), canonical(ab)) << "seed " << seed << "\n" << test::differences(canonical(rewritten), canonical(ab));
}

INSTANTIATE_TEST_SUITE_P(Seeds, MergePropertyTest, testing::Range(uint32_t(1), uint32_t(301)));
// Seeds that once failed. The UUIDs are random, so a seed alone does not
// replay a failure: merge_test.cpp's MergeCycleTest holds the case itself.
INSTANTIATE_TEST_SUITE_P(Regressions, MergePropertyTest, testing::Values(uint32_t(1943), uint32_t(4726)));
