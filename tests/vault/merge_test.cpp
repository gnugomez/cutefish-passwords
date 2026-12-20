// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/merge.h"

#include "vault/editing.h"
#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <functional>
#include <string>

using namespace passwords;
using namespace passwords::vault;
using test::canonical;
using test::makeEntry;

namespace {

class MergeTest : public testing::Test
{
protected:
    void SetUp() override
    {
        m_base = createDatabase("Shared", 1000);
        m_work = addGroupTo(m_base, m_base.root.uuid, "Work");
        m_home = addGroupTo(m_base, m_base.root.uuid, "Home");
        m_site = addEntry(m_base, m_work, makeEntry("Site", "alice", "https://example.com"), 1000).value();
    }

    static model::Uuid addGroupTo(model::Database& database, const model::Uuid& parent, const std::string& name, model::Time now = 1000)
    {
        model::Group draft;
        draft.name = name;
        return addGroup(database, parent, draft, now).value();
    }

    static void setPassword(model::Database& database, const model::Uuid& uuid, const std::string& password, model::Time now)
    {
        model::Entry edited = *findEntry(database, uuid).item;
        edited.setValue(model::fields::Password, password);
        ASSERT_TRUE(updateEntry(database, uuid, edited, now));
    }

    static std::string passwordOf(const model::Database& database, const model::Uuid& uuid)
    {
        return std::string(findEntry(database, uuid).item->value(model::fields::Password));
    }

    static bool hasRecord(const model::Database& database, const model::Uuid& uuid)
    {
        for (const model::DeletedObject& deleted : database.deletedObjects) {
            if (deleted.uuid == uuid)
                return true;
        }
        return false;
    }

    // Merges both ways and checks that the results agree and that merging
    // either side into them again changes nothing. Returns local ← remote.
    static model::Database mergeBothWays(const model::Database& local, const model::Database& remote, MergeReport* report = nullptr)
    {
        model::Database forward = local;
        const MergeReport forwardReport = merge(forward, remote);
        model::Database backward = remote;
        merge(backward, local);
        EXPECT_EQ(canonical(forward), canonical(backward)) << test::differences(canonical(forward), canonical(backward));

        for (const model::Database* other : {&local, &remote, static_cast<const model::Database*>(&forward)}) {
            model::Database again = forward;
            const MergeReport againReport = merge(again, *other);
            EXPECT_FALSE(againReport.changed);
            EXPECT_EQ(again, forward);
        }
        if (report)
            *report = forwardReport;
        return forward;
    }

    model::Database m_base;
    model::Uuid m_work;
    model::Uuid m_home;
    model::Uuid m_site;
};

} // namespace

TEST_F(MergeTest, IdenticalChangesNothing)
{
    model::Database local = m_base;
    const MergeReport report = merge(local, m_base);
    EXPECT_FALSE(report.changed);
    EXPECT_EQ(report.added + report.updated + report.moved + report.deleted, 0);
    EXPECT_EQ(local, m_base);
}

TEST_F(MergeTest, AddsWhatTheOtherSideAdded)
{
    model::Database remote = m_base;
    const model::Uuid group = addGroupTo(remote, m_work, "Projects", 2000);
    const model::Uuid entry = addEntry(remote, group, makeEntry("New"), 2000).value();
    MergeReport report;
    const model::Database merged = mergeBothWays(m_base, remote, &report);
    EXPECT_TRUE(report.changed);
    EXPECT_EQ(report.added, 2);
    EXPECT_EQ(report.updated + report.moved + report.deleted, 0);
    EXPECT_EQ(findEntry(merged, entry).parent->uuid, group);
    EXPECT_EQ(findGroup(merged, group).parent->uuid, m_work);
}

TEST_F(MergeTest, LaterEditWinsAndTheOtherGoesToHistory)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    setPassword(local, m_site, "local", 2000);
    setPassword(remote, m_site, "remote", 3000);

    MergeReport report;
    const model::Database merged = mergeBothWays(local, remote, &report);
    EXPECT_EQ(report.updated, 1);
    EXPECT_EQ(report.added + report.moved + report.deleted, 0);
    const model::Entry& entry = *findEntry(merged, m_site).item;
    EXPECT_EQ(entry.value(model::fields::Password), "remote");
    EXPECT_EQ(entry.times.lastModification, 3000);
    ASSERT_EQ(entry.history.size(), 2u);
    EXPECT_EQ(entry.history[0].value(model::fields::Password), "secret");
    EXPECT_EQ(entry.history[0].times.lastModification, 1000);
    EXPECT_EQ(entry.history[1].value(model::fields::Password), "local");
    EXPECT_TRUE(entry.history[1].history.empty());
}

TEST_F(MergeTest, EqualTimesKeepBothStates)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    setPassword(local, m_site, "local", 2000);
    setPassword(remote, m_site, "remote", 2000);

    const model::Database merged = mergeBothWays(local, remote);
    const model::Entry& entry = *findEntry(merged, m_site).item;
    const std::string current(entry.value(model::fields::Password));
    ASSERT_EQ(entry.history.size(), 2u);
    const std::string other(entry.history[1].value(model::fields::Password));
    EXPECT_TRUE((current == "local" && other == "remote") || (current == "remote" && other == "local"));
}

// What another program does when it rewrites an entry without changing it:
// its fields in another order, and the empty standard fields written out.
static void rewriteFields(model::Entry& entry)
{
    std::reverse(entry.strings.begin(), entry.strings.end());
    for (std::string_view key : {model::fields::Notes, model::fields::Url, model::fields::UserName}) {
        if (!entry.field(key))
            entry.strings.push_back({std::string(key), {}, false});
    }
}

TEST_F(MergeTest, RewrittenFieldsAreTheSameState)
{
    model::Database local = m_base;
    setPassword(local, m_site, "changed", 2000);
    model::Database remote = local;
    model::Entry& rewritten = *findEntry(remote, m_site).item;
    rewriteFields(rewritten);
    for (model::Entry& item : rewritten.history)
        rewriteFields(item);
    ASSERT_NE(remote, local);

    const model::Database merged = mergeBothWays(local, remote);
    const model::Entry& entry = *findEntry(merged, m_site).item;
    EXPECT_EQ(entry.value(model::fields::Password), "changed");
    ASSERT_EQ(entry.history.size(), 1u);
    EXPECT_EQ(entry.history[0].value(model::fields::Password), "secret");
}

TEST_F(MergeTest, RewrittenFieldsAddNoHistoryToAnyEntry)
{
    model::Database local = m_base;
    for (int i = 0; i < 5; ++i)
        addEntry(local, m_home, makeEntry("Entry " + std::to_string(i)), 1500).value();
    model::Database remote = local;
    std::function<void(model::Group&)> rewriteAll = [&](model::Group& group) {
        for (model::Entry& entry : group.entries)
            rewriteFields(entry);
        for (model::Group& child : group.groups)
            rewriteAll(child);
    };
    rewriteAll(remote.root);

    model::Database merged = local;
    merge(merged, remote);
    vault::forEachEntry(merged, [](const model::Entry& entry, auto) { EXPECT_TRUE(entry.history.empty()); });

    // A real change after the rewrite still makes history.
    setPassword(remote, m_site, "later", 3000);
    merge(merged, remote);
    const model::Entry& site = *findEntry(merged, m_site).item;
    EXPECT_EQ(site.value(model::fields::Password), "later");
    EXPECT_EQ(site.history.size(), 1u);
}

TEST_F(MergeTest, EmptyAndMissingFieldsStillDifferFromAValue)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    model::Entry edited = *findEntry(remote, m_site).item;
    edited.setValue(model::fields::Notes, "a note");
    model::Entry& entry = *findEntry(remote, m_site).item;
    entry.strings = edited.strings;
    model::Entry& mine = *findEntry(local, m_site).item;
    mine.setValue(model::fields::Notes, "");

    const model::Database merged = mergeBothWays(local, remote);
    const model::Entry& result = *findEntry(merged, m_site).item;
    ASSERT_EQ(result.history.size(), 1u);
}

TEST_F(MergeTest, UsageTakesTheLargerValue)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    touchEntry(local, m_site, 5000);
    touchEntry(remote, m_site, 4000);
    touchEntry(remote, m_site, 4500);
    const model::Database merged = mergeBothWays(local, remote);
    const model::Entry& entry = *findEntry(merged, m_site).item;
    EXPECT_EQ(entry.times.lastAccess, 5000);
    EXPECT_EQ(entry.times.usageCount, 2u);
    EXPECT_TRUE(entry.history.empty());
}

TEST_F(MergeTest, DeletionAfterEditRemoves)
{
    model::Database edited = m_base;
    model::Database deleted = m_base;
    setPassword(edited, m_site, "changed", 2000);
    ASSERT_TRUE(deleteEntryPermanently(deleted, m_site, 3000));

    MergeReport report;
    const model::Database merged = mergeBothWays(edited, deleted, &report);
    EXPECT_EQ(report.deleted, 1);
    EXPECT_FALSE(findEntry(merged, m_site));
    EXPECT_TRUE(hasRecord(merged, m_site));
    mergeBothWays(deleted, edited);
}

TEST_F(MergeTest, EditAfterDeletionSurvives)
{
    model::Database edited = m_base;
    model::Database deleted = m_base;
    ASSERT_TRUE(deleteEntryPermanently(deleted, m_site, 2000));
    setPassword(edited, m_site, "changed", 3000);

    MergeReport report;
    const model::Database merged = mergeBothWays(deleted, edited, &report);
    EXPECT_EQ(report.added, 1);
    EXPECT_EQ(passwordOf(merged, m_site), "changed");
    EXPECT_FALSE(hasRecord(merged, m_site));
    mergeBothWays(edited, deleted);
}

TEST_F(MergeTest, EditInTheSameSecondAsTheDeletionSurvives)
{
    model::Database edited = m_base;
    model::Database deleted = m_base;
    setPassword(edited, m_site, "changed", 2000);
    ASSERT_TRUE(deleteEntryPermanently(deleted, m_site, 2000));
    const model::Database merged = mergeBothWays(deleted, edited);
    EXPECT_EQ(passwordOf(merged, m_site), "changed");
    EXPECT_FALSE(hasRecord(merged, m_site));
}

TEST_F(MergeTest, UnchangedObjectGoesWithItsDeletion)
{
    model::Database deleted = m_base;
    ASSERT_TRUE(deleteEntryPermanently(deleted, m_site, 2000));
    MergeReport report;
    model::Database merged = mergeBothWays(m_base, deleted, &report);
    EXPECT_EQ(report.deleted, 1);
    EXPECT_FALSE(findEntry(merged, m_site));
}

TEST_F(MergeTest, LaterMoveDecidesTheGroup)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    const model::Uuid other = addGroupTo(local, m_base.root.uuid, "Other", 1500);
    ASSERT_TRUE(moveEntry(local, m_site, other, 2000));
    ASSERT_TRUE(moveEntry(remote, m_site, m_home, 3000));
    // The content changes on the side whose move loses.
    setPassword(local, m_site, "local", 4000);

    MergeReport report;
    const model::Database merged = mergeBothWays(local, remote, &report);
    EXPECT_EQ(report.moved, 1);
    const ConstEntryLocation found = findEntry(merged, m_site);
    EXPECT_EQ(found.parent->uuid, m_home);
    EXPECT_EQ(found.item->previousParentGroup, m_work);
    EXPECT_EQ(found.item->times.locationChanged, 3000);
    EXPECT_EQ(found.item->value(model::fields::Password), "local");
}

TEST_F(MergeTest, RecycledOnOneSideEditedOnTheOther)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    ASSERT_EQ(recycleEntry(local, m_site, 2000), Removal::Recycled);
    setPassword(remote, m_site, "remote", 3000);

    const model::Database merged = mergeBothWays(local, remote);
    EXPECT_TRUE(isInRecycleBin(merged, m_site));
    EXPECT_EQ(passwordOf(merged, m_site), "remote");
    EXPECT_EQ(merged.meta.recycleBinUuid, local.meta.recycleBinUuid);
}

TEST_F(MergeTest, GroupMovesNeverMakeACycle)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    ASSERT_TRUE(moveGroup(local, m_work, m_home, 2000));
    ASSERT_TRUE(moveGroup(remote, m_home, m_work, 3000));

    const model::Database merged = mergeBothWays(local, remote);
    // The newer move stands; the older one, closing the cycle, goes to the root.
    EXPECT_EQ(findGroup(merged, m_home).parent->uuid, m_work);
    EXPECT_EQ(findGroup(merged, m_work).parent, &merged.root);
    EXPECT_TRUE(findEntry(merged, m_site));
}

// Seen in the property test with random UUIDs (once in some 60000 runs): a
// group put at the root to break a cycle tied, at its old move's time, with
// the other side's placement, which then won the next merge.
TEST(MergeCycleTest, ABrokenCycleStaysBrokenWhenMergedAgain)
{
    using test::uuidOf;
    const model::Uuid x = uuidOf(2);
    const model::Uuid z = uuidOf(3);
    const model::Uuid y = uuidOf(4);
    const model::Uuid g = uuidOf(5);
    model::Database base = createDatabase("Base", 1000);
    base.root.uuid = uuidOf(1);
    const auto group = [](const model::Uuid& uuid, model::Time moved, const model::Uuid& previous) {
        model::Group made;
        made.uuid = uuid;
        made.name = "Group";
        made.times.creation = made.times.lastModification = 1000;
        made.times.locationChanged = moved;
        made.previousParentGroup = previous;
        return made;
    };
    const model::Uuid root = base.root.uuid;

    // One side: G in Y, Y at the root.
    model::Database a = base;
    model::Group ay = group(y, 2003, {});
    ay.groups.push_back(group(g, 2000, root));
    a.root.groups.push_back(ay);
    a.root.groups.push_back(group(x, 1000, {}));

    // The other: G in X, Z in G, Y in Z; with Y's tie won by this side and
    // G's by the first, Y, Z and G make a cycle.
    model::Database b = base;
    model::Group by = group(y, 2003, root);
    model::Group bz = group(z, 2003, x);
    bz.groups.push_back(by);
    model::Group bg = group(g, 2000, root);
    bg.groups.push_back(bz);
    model::Group bx = group(x, 1000, {});
    bx.groups.push_back(bg);
    b.root.groups.push_back(bx);

    model::Database ab = a;
    merge(ab, b);
    model::Database ba = b;
    merge(ba, a);
    ASSERT_EQ(test::canonical(ab), test::canonical(ba));
    for (const model::Database* other : std::initializer_list<const model::Database*>{&a, &b, &ab, &ba}) {
        model::Database again = ab;
        EXPECT_FALSE(merge(again, *other).changed);
        EXPECT_EQ(again, ab) << test::differences(again, ab);
    }
    // The oldest move of the cycle, G's, went to the root.
    EXPECT_EQ(findGroup(ab, g).parent, &ab.root);
    EXPECT_EQ(findGroup(ab, g).item->times.locationChanged, 2001);
}

TEST_F(MergeTest, DeletedGroupWithAnEntryAddedOnTheOtherSide)
{
    model::Database deleted = m_base;
    model::Database added = m_base;
    ASSERT_TRUE(deleteGroupPermanently(deleted, m_work, 2000));
    const model::Uuid fresh = addEntry(added, m_work, makeEntry("Fresh"), 3000).value();

    for (const bool deletedIsLocal : {true, false}) {
        const model::Database merged = deletedIsLocal ? mergeBothWays(deleted, added) : mergeBothWays(added, deleted);
        // The group stays to hold the new entry; what it held before goes.
        const ConstGroupLocation work = findGroup(merged, m_work);
        ASSERT_TRUE(work);
        EXPECT_EQ(work.parent, &merged.root);
        ASSERT_EQ(work.item->entries.size(), 1u);
        EXPECT_EQ(work.item->entries[0].uuid, fresh);
        EXPECT_FALSE(findEntry(merged, m_site));
        EXPECT_TRUE(hasRecord(merged, m_site));
        EXPECT_FALSE(hasRecord(merged, m_work));
    }
}

TEST_F(MergeTest, DeletionRecordedForTheGroupOnlyTakesItsContents)
{
    // Another program may record only the group.
    model::Database deleted = m_base;
    deleted.root.groups.erase(deleted.root.groups.begin());
    deleted.deletedObjects.push_back({m_work, 2000});

    MergeReport report;
    const model::Database merged = mergeBothWays(m_base, deleted, &report);
    EXPECT_EQ(report.deleted, 2);
    EXPECT_FALSE(findGroup(merged, m_work));
    EXPECT_FALSE(findEntry(merged, m_site));
    EXPECT_TRUE(hasRecord(merged, m_site));
}

TEST_F(MergeTest, MovedOutBeforeTheGroupWasDeleted)
{
    model::Database local = m_base;
    ASSERT_TRUE(moveEntry(local, m_site, m_home, 2000));
    ASSERT_TRUE(deleteGroupPermanently(local, m_work, 3000));
    const model::Database merged = mergeBothWays(local, m_base);
    EXPECT_FALSE(findGroup(merged, m_work));
    EXPECT_EQ(findEntry(merged, m_site).parent->uuid, m_home);
}

TEST_F(MergeTest, AttachmentsCompareByContent)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    findEntry(local, m_site).item->attachments.push_back({"key.txt", std::make_shared<const std::string>("bytes"), false});
    findEntry(remote, m_site).item->attachments.push_back({"key.txt", std::make_shared<const std::string>("bytes"), false});
    model::Database merged = local;
    EXPECT_FALSE(merge(merged, remote).changed);

    model::Entry edited = *findEntry(remote, m_site).item;
    edited.attachments[0].data = std::make_shared<const std::string>("other bytes");
    ASSERT_TRUE(updateEntry(remote, m_site, edited, 2000));
    merged = mergeBothWays(local, remote);
    const model::Entry& entry = *findEntry(merged, m_site).item;
    EXPECT_EQ(*entry.attachments[0].data, "other bytes");
    ASSERT_EQ(entry.history.size(), 1u);
    EXPECT_EQ(*entry.history[0].attachments[0].data, "bytes");
}

TEST_F(MergeTest, HistoriesAreUnionedWithoutDuplicates)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    setPassword(local, m_site, "first", 1500);
    remote = local;
    setPassword(local, m_site, "local", 2000);
    setPassword(remote, m_site, "remote", 3000);

    const model::Database merged = mergeBothWays(local, remote);
    const model::Entry& entry = *findEntry(merged, m_site).item;
    std::vector<std::string> passwords;
    for (const model::Entry& item : entry.history)
        passwords.emplace_back(item.value(model::fields::Password));
    EXPECT_EQ(passwords, (std::vector<std::string>{"secret", "first", "local"}));
    EXPECT_EQ(entry.value(model::fields::Password), "remote");
}

TEST_F(MergeTest, MergedHistoryIsTrimmed)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    for (int i = 0; i < 4; ++i) {
        setPassword(local, m_site, "local" + std::to_string(i), 2000 + i);
        setPassword(remote, m_site, "remote" + std::to_string(i), 3000 + i);
    }
    local.meta.historyMaxItems = 3;
    local.meta.settingsChanged = 5000;
    const model::Database merged = mergeBothWays(local, remote);
    EXPECT_EQ(merged.meta.historyMaxItems, 3);
    const model::Entry& entry = *findEntry(merged, m_site).item;
    ASSERT_EQ(entry.history.size(), 3u);
    EXPECT_EQ(entry.history[0].value(model::fields::Password), "remote0");
    EXPECT_EQ(entry.history[2].value(model::fields::Password), "remote2");
}

TEST_F(MergeTest, GroupProperties)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    ASSERT_TRUE(renameGroup(local, m_work, "Office", 2000));
    ASSERT_TRUE(renameGroup(remote, m_work, "Job", 3000));
    ASSERT_TRUE(renameGroup(local, m_home, "House", 4000));
    MergeReport report;
    const model::Database merged = mergeBothWays(local, remote, &report);
    EXPECT_EQ(report.updated, 1);
    EXPECT_EQ(findGroup(merged, m_work).item->name, "Job");
    EXPECT_EQ(findGroup(merged, m_home).item->name, "House");
}

TEST_F(MergeTest, MetaFollowsItsTimestamps)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    remote.meta.databaseName = "Renamed";
    remote.meta.databaseNameChanged = 2000;
    local.meta.databaseDescription = "Local description";
    local.meta.databaseDescriptionChanged = 3000;
    remote.meta.databaseDescription = "Remote description";
    remote.meta.databaseDescriptionChanged = 2500;
    remote.meta.defaultUserName = "bob";
    remote.meta.defaultUserNameChanged = 2000;
    remote.meta.masterKeyChanged = 4000;
    remote.meta.color = "#FF0000";
    remote.meta.settingsChanged = 2000;

    local.meta.customData = {{"shared", "local", 3000}, {"localOnly", "x", std::nullopt}};
    remote.meta.customData = {{"shared", "remote", 2000}, {"remoteOnly", "y", 1}};
    const model::CustomIcon localIcon{test::uuidOf(1), "png-a", "a", std::nullopt};
    const model::CustomIcon remoteIcon{test::uuidOf(2), "png-b", "b", 2000};
    local.meta.customIcons = {localIcon};
    remote.meta.customIcons = {remoteIcon};

    const model::Database merged = mergeBothWays(local, remote);
    EXPECT_EQ(merged.meta.databaseName, "Renamed");
    EXPECT_EQ(merged.meta.databaseNameChanged, 2000);
    EXPECT_EQ(merged.meta.databaseDescription, "Local description");
    EXPECT_EQ(merged.meta.defaultUserName, "bob");
    EXPECT_EQ(merged.meta.masterKeyChanged, 4000);
    EXPECT_EQ(merged.meta.color, "#FF0000");
    EXPECT_EQ(merged.meta.customData, (std::vector<model::CustomDataItem>{
                                          {"shared", "local", 3000}, {"localOnly", "x", std::nullopt}, {"remoteOnly", "y", 1}}));
    EXPECT_EQ(merged.meta.customIcons, (std::vector<model::CustomIcon>{localIcon, remoteIcon}));
}

TEST_F(MergeTest, LocalKeepsItsOwnOrderAndContainer)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    std::swap(local.root.groups[0], local.root.groups[1]);
    local.cipher = model::Cipher::Aes256;
    remote.cipher = model::Cipher::Twofish;
    local.meta.generator = "here";
    remote.meta.generator = "there";
    const MergeReport report = merge(local, remote);
    EXPECT_FALSE(report.changed);
    EXPECT_EQ(local.root.groups[0].uuid, m_home);
    EXPECT_EQ(local.cipher, model::Cipher::Aes256);
    EXPECT_EQ(local.meta.generator, "here");
}

TEST_F(MergeTest, NewObjectsFollowTheLocalOnes)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    const model::Uuid localEntry = addEntry(local, m_work, makeEntry("Local"), 2000).value();
    const model::Uuid remoteEntry = addEntry(remote, m_work, makeEntry("Remote"), 2000).value();
    merge(local, remote);
    const model::Group& work = *findGroup(local, m_work).item;
    ASSERT_EQ(work.entries.size(), 3u);
    EXPECT_EQ(work.entries[0].uuid, m_site);
    EXPECT_EQ(work.entries[1].uuid, localEntry);
    EXPECT_EQ(work.entries[2].uuid, remoteEntry);
}

TEST_F(MergeTest, DifferentRootsKeepEverything)
{
    const model::Database other = createDatabase("Other", 1000);
    model::Database withEntry = other;
    const model::Uuid entry = addEntry(withEntry, withEntry.root.uuid, makeEntry("Elsewhere"), 1000).value();
    const model::Database merged = mergeBothWays(m_base, withEntry);
    EXPECT_EQ(merged.root.uuid, std::min(m_base.root.uuid, other.root.uuid));
    EXPECT_TRUE(findEntry(merged, entry));
    EXPECT_TRUE(findEntry(merged, m_site));
    EXPECT_TRUE(findGroup(merged, std::max(m_base.root.uuid, other.root.uuid)));
}

TEST_F(MergeTest, ReportCounts)
{
    model::Database local = m_base;
    model::Database remote = m_base;
    const model::Uuid doomed = addEntry(m_base, m_home, makeEntry("Doomed"), 1000).value();
    local = m_base;
    remote = m_base;
    ASSERT_TRUE(deleteEntryPermanently(remote, doomed, 2000));
    ASSERT_TRUE(moveEntry(remote, m_site, m_home, 2000));
    setPassword(remote, m_site, "remote", 2100);
    addEntry(remote, m_home, makeEntry("New"), 2000);

    const MergeReport report = merge(local, remote);
    EXPECT_TRUE(report.changed);
    EXPECT_EQ(report.added, 1);
    EXPECT_EQ(report.deleted, 1);
    EXPECT_EQ(report.moved, 1);
    EXPECT_EQ(report.updated, 1);
}
