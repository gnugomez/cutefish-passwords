// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/editing.h"
#include "vault/merge.h"
#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::vault;
using test::canonical;
using test::makeEntry;
using test::Rewriter;

namespace {

int historyItems(const model::Database& database)
{
    int count = 0;
    forEachEntry(database, [&](const model::Entry& entry, auto) { count += int(entry.history.size()); });
    return count;
}

// A database holding everything a rewrite by another program changes the
// form of, with a history.
model::Database richDatabase()
{
    model::Database database = createDatabase("Rich", 1000);
    database.meta.memoryProtection.userName = true;
    database.meta.memoryProtection.notes = true;

    model::Group draft;
    draft.name = "Work";
    draft.tags = {"team: core", "office"};
    draft.customData = {{"zeta", "1", 1000}, {"alpha", "2", 1000}};
    draft.customIconUuid = test::uuidOf(77);
    draft.iconId = 5;
    draft.times.expiry = 9000;
    draft.unknown = {{"<Extension>group</Extension>"}};
    const model::Uuid group = addGroup(database, database.root.uuid, draft, 1000).value();

    for (int i = 0; i < 3; ++i) {
        model::Entry entry = makeEntry("Site " + std::to_string(i), "alice", "https://example.com");
        entry.tags = {"work:project", " spaced ", "dup", "dup", "a;b"};
        entry.customData = {{"zeta", "z", 1000}, {"alpha", "a", std::nullopt}};
        entry.attachments = {{"b.txt", std::make_shared<const std::string>("bee"), false},
                             {"a.txt", std::make_shared<const std::string>("ay"), true}};
        entry.times.expiry = 8000;
        entry.customIconUuid = test::uuidOf(78);
        entry.iconId = 7;
        entry.unknown = {{"<Extension>entry</Extension>"}};
        entry.strings[1].isProtected = true;
        entry.setValue("Recovery", "words", true);
        const model::Uuid uuid = addEntry(database, group, entry, 1000).value();

        model::Entry edited = *findEntry(database, uuid).item;
        edited.setValue(model::fields::Password, "changed " + std::to_string(i));
        updateEntry(database, uuid, edited, 2000);
    }
    return database;
}

} // namespace

TEST(MergeRewriteTest, TheRewriteChangesTheFormOfEverything)
{
    const model::Database rich = richDatabase();
    model::Database rewritten = rich;
    Rewriter(1).rewrite(rewritten);
    forEachEntry(rewritten, [&](const model::Entry& entry, auto) {
        const model::Entry& original = *findEntry(rich, entry.uuid).item;
        EXPECT_FALSE(entry == original);
        EXPECT_TRUE(entry.unknown.empty());
        EXPECT_EQ(entry.iconId, 0);
        EXPECT_EQ(entry.times.expiry, 0);
        EXPECT_FALSE(entry.field(model::fields::Notes));
        EXPECT_EQ(entry.tags.size(), 6u);
    });
    EXPECT_EQ(rewritten.meta.memoryProtection, model::MemoryProtection());
}

TEST(MergeRewriteTest, ARewriteOfWhatIsHeldIsNoChange)
{
    const model::Database rich = richDatabase();
    for (uint32_t seed = 1; seed <= 20; ++seed) {
        model::Database rewritten = rich;
        Rewriter(seed).rewrite(rewritten);

        model::Database local = rich;
        const MergeReport report = merge(local, rewritten);
        EXPECT_FALSE(report.changed) << "seed " << seed;
        EXPECT_EQ(report.added + report.updated + report.moved + report.deleted, 0) << "seed " << seed;
        EXPECT_EQ(local, rich) << "seed " << seed << "\n" << test::differences(local, rich);
    }
}

TEST(MergeRewriteTest, TheRicherFormComesBackWithoutHistory)
{
    const model::Database rich = richDatabase();
    model::Database rewritten = rich;
    Rewriter(7).rewrite(rewritten);

    // The rewritten file is local: the rich one is taken, as a change of
    // form only, so a caller that saves on content changes does not save.
    model::Database local = rewritten;
    const MergeReport report = merge(local, rich);
    EXPECT_TRUE(report.changed);
    EXPECT_EQ(report.added + report.updated + report.moved + report.deleted, 0);
    EXPECT_EQ(historyItems(local), historyItems(rich));
    EXPECT_EQ(local.root, rich.root) << test::differences(local, rich);
    EXPECT_EQ(local.meta.memoryProtection, rich.meta.memoryProtection);

    // Converged, and idempotent both ways.
    for (const model::Database* other : std::initializer_list<const model::Database*>{&rich, &rewritten, &local}) {
        model::Database again = local;
        EXPECT_FALSE(merge(again, *other).changed);
        EXPECT_EQ(again, local);
    }
    model::Database backward = rich;
    EXPECT_FALSE(merge(backward, local).changed);
    EXPECT_EQ(canonical(backward), canonical(local));
}

TEST(MergeRewriteTest, TwoRewritesConverge)
{
    const model::Database rich = richDatabase();
    model::Database first = rich;
    model::Database second = rich;
    Rewriter(3).rewrite(first);
    Rewriter(4).rewrite(second);

    model::Database forward = first;
    const MergeReport report = merge(forward, second);
    EXPECT_FALSE(report.changed);
    EXPECT_EQ(forward, first);
    model::Database backward = second;
    EXPECT_FALSE(merge(backward, first).changed);
    EXPECT_EQ(canonical(forward), canonical(backward));
    EXPECT_EQ(historyItems(forward), historyItems(rich));
}

TEST(MergeRewriteTest, AChangeAfterTheRewriteStillWinsAndKeepsHistory)
{
    const model::Database rich = richDatabase();
    model::Database rewritten = rich;
    Rewriter(5).rewrite(rewritten);
    model::Uuid uuid;
    forEachEntry(rewritten, [&](const model::Entry& entry, auto) { uuid = entry.uuid; });
    model::Entry edited = *findEntry(rewritten, uuid).item;
    edited.setValue(model::fields::Password, "elsewhere");
    ASSERT_TRUE(updateEntry(rewritten, uuid, edited, 3000));

    model::Database local = rich;
    const MergeReport report = merge(local, rewritten);
    EXPECT_TRUE(report.changed);
    EXPECT_EQ(report.updated, 1);
    const model::Entry& merged = *findEntry(local, uuid).item;
    EXPECT_EQ(merged.value(model::fields::Password), "elsewhere");
    // The rich and the rewritten copy of the state before are one item.
    EXPECT_EQ(merged.history.size(), findEntry(rich, uuid).item->history.size() + 1);
}

TEST(MergeRewriteTest, ATrueTieStillKeepsBothStates)
{
    const model::Database rich = richDatabase();
    model::Database rewritten = rich;
    Rewriter(6).rewrite(rewritten);
    model::Uuid uuid;
    forEachEntry(rewritten, [&](const model::Entry& entry, auto) { uuid = entry.uuid; });
    model::Entry& changed = *findEntry(rewritten, uuid).item;
    changed.setValue(model::fields::Password, "same second");

    model::Database local = rich;
    merge(local, rewritten);
    model::Database backward = rewritten;
    merge(backward, rich);
    EXPECT_EQ(canonical(local), canonical(backward));
    const model::Entry& merged = *findEntry(local, uuid).item;
    EXPECT_EQ(merged.history.size(), findEntry(rich, uuid).item->history.size() + 1);
}

TEST(MergeRewriteTest, MemoryProtectionFollowsOnlyALaterSettingsChange)
{
    model::Database local = richDatabase();
    model::Database remote = local;
    remote.meta.memoryProtection = {};
    EXPECT_FALSE(merge(local, remote).changed);
    EXPECT_TRUE(local.meta.memoryProtection.userName);

    remote.meta.settingsChanged = *local.meta.settingsChanged + 1;
    merge(local, remote);
    EXPECT_FALSE(local.meta.memoryProtection.userName);
}

TEST(MergeRewriteTest, OlderStateDifferingOnlyInCustomDataMakesNoHistory)
{
    model::Database base = createDatabase("Base", 1000);
    const model::Uuid uuid = addEntry(base, base.root.uuid, makeEntry("Site"), 1000).value();
    model::Database local = base;
    ASSERT_TRUE(setEntryCustomData(local, uuid, "remembered", std::string("yes"), 2000));
    EXPECT_TRUE(findEntry(local, uuid).item->history.empty());

    model::Database merged = local;
    const MergeReport report = merge(merged, base);
    EXPECT_FALSE(report.changed);
    EXPECT_TRUE(findEntry(merged, uuid).item->history.empty());
    model::Database backward = base;
    merge(backward, local);
    EXPECT_EQ(backward, merged);
}

TEST(MergeRewriteTest, DatabaseCustomDataAloneIsNoChangeButConverges)
{
    model::Database local = richDatabase();
    model::Database remote = local;
    // What another program writes anew on each save: the time and padding.
    remote.meta.customData.push_back({"_LAST_MODIFIED", "Sun Dec 20 17:04:22 2026 GMT", 3000});
    remote.meta.customData.push_back({"PADDING", "0123456789abcdef", 3000});
    // New items are a change, saved once.
    model::Database merged = local;
    EXPECT_TRUE(merge(merged, remote).changed);
    EXPECT_EQ(merged.meta.customData.size(), local.meta.customData.size() + 2);

    // Its next save writes new values: the later ones are taken, quietly.
    model::Database next = remote;
    next.meta.customData[next.meta.customData.size() - 1].value = "fedcba9876543210";
    next.meta.customData[next.meta.customData.size() - 1].lastModification = 3100;
    EXPECT_FALSE(merge(merged, next).changed);
    model::Database backward = next;
    EXPECT_FALSE(merge(backward, merged).changed);
    EXPECT_EQ(backward.meta.customData.back().value, "fedcba9876543210");
    EXPECT_EQ(test::canonical(backward), test::canonical(merged));

    // A content change beside it still counts.
    model::Database edited = next;
    edited.meta.databaseName = "Renamed";
    edited.meta.databaseNameChanged = 4000;
    EXPECT_TRUE(merge(merged, edited).changed);
}
