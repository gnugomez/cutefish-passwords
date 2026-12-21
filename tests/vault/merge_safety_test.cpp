// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/merge.h"

#include "vault/editing.h"
#include "vault/removals.h"
#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

#include <string>

using namespace passwords;
using namespace passwords::vault;
using test::canonical;
using test::makeEntry;
using test::uuidOf;

namespace {

const std::string kPairing = "pairing-one";

const model::CustomDataItem* item(const std::vector<model::CustomDataItem>& items, const std::string& key)
{
    for (const model::CustomDataItem& data : items) {
        if (data.key == key)
            return &data;
    }
    return nullptr;
}

// Merges both ways, checks that the results agree and that merging either
// side again changes nothing; returns local ← remote.
model::Database converge(const model::Database& local, const model::Database& remote, MergeReport* report = nullptr)
{
    model::Database forward = local;
    const MergeReport forwardReport = merge(forward, remote);
    model::Database backward = remote;
    merge(backward, local);
    EXPECT_EQ(canonical(forward), canonical(backward)) << test::differences(canonical(forward), canonical(backward));
    for (const model::Database* other : {&local, &remote}) {
        model::Database again = forward;
        EXPECT_FALSE(merge(again, *other).changed);
        EXPECT_EQ(again, forward);
    }
    if (report)
        *report = forwardReport;
    return forward;
}

class RemovalMergeTest : public testing::Test
{
protected:
    void SetUp() override
    {
        m_base = createDatabase("Shared", 1000);
        m_entry = addEntry(m_base, m_base.root.uuid, makeEntry("Site", "alice"), 1000).value();
        ASSERT_TRUE(setDatabaseCustomData(m_base, kPairing, std::string("identity"), 1000));
        ASSERT_TRUE(setEntryCustomData(m_base, m_entry, kPairing, std::string("allowed"), 1000));
    }

    const model::Entry& entryOf(const model::Database& database) { return *findEntry(database, m_entry).item; }

    model::Database m_base;
    model::Uuid m_entry;
};

TEST_F(RemovalMergeTest, DatabaseItemRemovedHereStaysRemoved)
{
    model::Database removed = m_base;
    ASSERT_TRUE(setDatabaseCustomData(removed, kPairing, std::nullopt, 2000));
    EXPECT_EQ(item(removed.meta.customData, kPairing), nullptr);

    MergeReport report;
    const model::Database merged = converge(removed, m_base, &report);
    EXPECT_EQ(item(merged.meta.customData, kPairing), nullptr);
    EXPECT_FALSE(report.changed);
}

TEST_F(RemovalMergeTest, DatabaseItemRemovedThereIsRemovedHereAndSaved)
{
    model::Database removed = m_base;
    ASSERT_TRUE(setDatabaseCustomData(removed, kPairing, std::nullopt, 2000));

    MergeReport report;
    const model::Database merged = converge(m_base, removed, &report);
    EXPECT_EQ(item(merged.meta.customData, kPairing), nullptr);
    EXPECT_TRUE(report.changed);
    EXPECT_TRUE(report.customData);

    // The other copy lacks the removal: merging into it is a change, so a
    // sync uploads it.
    model::Database copy = m_base;
    EXPECT_TRUE(merge(copy, removed).changed);
}

TEST_F(RemovalMergeTest, DatabaseItemAddedLaterWinsOverTheRemoval)
{
    model::Database removed = m_base;
    ASSERT_TRUE(setDatabaseCustomData(removed, kPairing, std::nullopt, 2000));
    model::Database readded = removed;
    ASSERT_TRUE(setDatabaseCustomData(readded, kPairing, std::string("new identity"), 3000));

    const model::Database merged = converge(removed, readded);
    const model::CustomDataItem* found = item(merged.meta.customData, kPairing);
    ASSERT_NE(found, nullptr);
    EXPECT_EQ(found->value, "new identity");
    EXPECT_TRUE(customDataRemovals(merged.meta.customData).empty());

    // And against the copy from before the removal too.
    const model::Database withOld = converge(m_base, readded);
    ASSERT_NE(item(withOld.meta.customData, kPairing), nullptr);
    EXPECT_EQ(item(withOld.meta.customData, kPairing)->value, "new identity");
}

TEST_F(RemovalMergeTest, ReaddingInTheSameSecondStillWins)
{
    model::Database database = m_base;
    ASSERT_TRUE(setDatabaseCustomData(database, kPairing, std::nullopt, 1000));
    ASSERT_TRUE(setDatabaseCustomData(database, kPairing, std::string("again"), 1000));
    const model::Database merged = converge(database, m_base);
    ASSERT_NE(item(merged.meta.customData, kPairing), nullptr);
    EXPECT_EQ(item(merged.meta.customData, kPairing)->value, "again");
}

TEST_F(RemovalMergeTest, EntryItemRemovedOnOneSideStaysRemovedBothWays)
{
    model::Database removed = m_base;
    ASSERT_TRUE(setEntryCustomData(removed, m_entry, kPairing, std::nullopt, 2000));
    EXPECT_EQ(item(entryOf(removed).customData, kPairing), nullptr);

    EXPECT_EQ(item(entryOf(converge(removed, m_base)).customData, kPairing), nullptr);
    MergeReport report;
    EXPECT_EQ(item(entryOf(converge(m_base, removed, &report)).customData, kPairing), nullptr);
    EXPECT_TRUE(report.changed);
}

TEST_F(RemovalMergeTest, EntryItemStaysRemovedWhenTheOtherSideEditedTheEntryLater)
{
    model::Database removed = m_base;
    ASSERT_TRUE(setEntryCustomData(removed, m_entry, kPairing, std::nullopt, 2000));
    model::Database edited = m_base;
    model::Entry changed = entryOf(edited);
    changed.setValue(model::fields::UserName, "bob");
    ASSERT_TRUE(updateEntry(edited, m_entry, changed, 3000));

    const model::Database merged = converge(removed, edited);
    EXPECT_EQ(entryOf(merged).value(model::fields::UserName), "bob");
    EXPECT_EQ(item(entryOf(merged).customData, kPairing), nullptr);
}

TEST_F(RemovalMergeTest, EntryItemAddedLaterWinsOverTheRemoval)
{
    model::Database removed = m_base;
    ASSERT_TRUE(setEntryCustomData(removed, m_entry, kPairing, std::nullopt, 2000));
    model::Database readded = removed;
    ASSERT_TRUE(setEntryCustomData(readded, m_entry, kPairing, std::string("allowed again"), 3000));

    for (const model::Database* other : {&removed, &m_base}) {
        const model::Database merged = converge(*other, readded);
        const model::CustomDataItem* found = item(entryOf(merged).customData, kPairing);
        ASSERT_NE(found, nullptr);
        EXPECT_EQ(found->value, "allowed again");
    }
}

TEST_F(RemovalMergeTest, NewValueAloneIsNoChange)
{
    model::Database newer = m_base;
    ASSERT_TRUE(setDatabaseCustomData(newer, kPairing, std::string("other"), 2000));
    MergeReport report;
    const model::Database merged = converge(m_base, newer, &report);
    EXPECT_EQ(item(merged.meta.customData, kPairing)->value, "other");
    EXPECT_FALSE(report.changed);
}

TEST_F(RemovalMergeTest, AddedItemIsAChange)
{
    model::Database added = m_base;
    ASSERT_TRUE(setDatabaseCustomData(added, "pairing-two", std::string("identity"), 2000));
    MergeReport report;
    converge(m_base, added, &report);
    EXPECT_TRUE(report.changed);
}

TEST_F(RemovalMergeTest, OldRemovalsAreForgottenAtTheNextWrite)
{
    model::Database database = m_base;
    ASSERT_TRUE(setDatabaseCustomData(database, kPairing, std::nullopt, 2000));
    ASSERT_TRUE(setDatabaseCustomData(database, "pairing-two", std::string("x"), 2000));
    ASSERT_TRUE(setDatabaseCustomData(database, "pairing-two", std::nullopt, 2000 + kRemovalLifetime + 10));
    const CustomDataRemovals removals = customDataRemovals(database.meta.customData);
    EXPECT_EQ(removals.count(kPairing), 0u);
    EXPECT_EQ(removals.count("pairing-two"), 1u);
}

TEST_F(RemovalMergeTest, RecordCannotBeSetDirectly)
{
    EXPECT_FALSE(setDatabaseCustomData(m_base, std::string(kRemovedCustomDataKey), std::string("1 x"), 2000));
}

TEST_F(RemovalMergeTest, DamagedRecordIsIgnored)
{
    model::Database damaged = m_base;
    damaged.meta.customData.push_back({std::string(kRemovedCustomDataKey), "x y\n\n12\n 5 z\n", std::nullopt});
    EXPECT_TRUE(customDataRemovals(damaged.meta.customData).empty());
    const model::Database merged = converge(damaged, m_base);
    EXPECT_NE(item(merged.meta.customData, kPairing), nullptr);
}

// Merging databases with broken identities ---------------------------------

model::Uuid sameFill(uint8_t first)
{
    model::Uuid uuid;
    uuid.bytes.fill(0x11);
    uuid.bytes[0] = first;
    return uuid;
}

TEST(MergeRefusalTest, RemoteRootSharingALocalEntrysUuidIsRefused)
{
    // The audit's crash: the smaller root UUID is a local entry's.
    model::Database local;
    local.root.uuid = sameFill(0x80);
    model::Entry entry;
    entry.uuid = sameFill(0x10);
    local.root.entries.push_back(entry);
    model::Database remote;
    remote.root.uuid = sameFill(0x10);

    const model::Database before = local;
    const MergeReport report = merge(local, remote);
    EXPECT_EQ(report.refused, MergeRefusal::RootKind);
    EXPECT_FALSE(report.changed);
    EXPECT_EQ(local, before);

    model::Database other = remote;
    EXPECT_EQ(merge(other, before).refused, MergeRefusal::RootKind);
}

TEST(MergeRefusalTest, RootThatIsAnEntryOnTheOtherSideIsRefused)
{
    model::Database local = createDatabase("Local", 1000);
    model::Database remote = local;
    model::Entry entry = makeEntry("Root twin");
    entry.uuid = local.root.uuid;
    remote.root.uuid = uuidOf(0xFFFFFF);
    remote.root.uuid.bytes[0] = 0xFF;
    remote.root.entries.push_back(entry);
    EXPECT_EQ(merge(local, remote).refused, MergeRefusal::RootKind);
}

TEST(MergeRefusalTest, KindMismatchBelowTheRootKeepsTheLocalKind)
{
    model::Database local = createDatabase("Shared", 1000);
    model::Database remote = local;
    model::Group group;
    group.name = "Group";
    const model::Uuid uuid = addGroup(local, local.root.uuid, group, 1000).value();
    model::Entry entry = makeEntry("Entry");
    entry.uuid = uuid;
    remote.root.entries.push_back(entry);
    const MergeReport report = merge(local, remote);
    EXPECT_EQ(report.refused, MergeRefusal::None);
    EXPECT_NE(findGroup(local, uuid).item, nullptr);
}

TEST(MergeRefusalTest, DuplicateUuidsInTheRemoteAreRefused)
{
    model::Database local = createDatabase("Shared", 1000);
    model::Database remote = local;
    const model::Uuid uuid = addEntry(remote, remote.root.uuid, makeEntry("One"), 1000).value();
    model::Entry twin = makeEntry("Two");
    twin.uuid = uuid;
    remote.root.entries.push_back(twin);
    const model::Database before = local;
    EXPECT_EQ(merge(local, remote).refused, MergeRefusal::RemoteUuids);
    EXPECT_EQ(local, before);
}

TEST(MergeRefusalTest, NullUuidInTheRemoteIsRefused)
{
    model::Database local = createDatabase("Shared", 1000);
    model::Database remote = local;
    remote.root.entries.push_back(makeEntry("No identity"));
    EXPECT_EQ(merge(local, remote).refused, MergeRefusal::RemoteUuids);
}

TEST(MergeRefusalTest, DuplicateUuidsInTheLocalDatabaseAreRefusedUntilRepaired)
{
    model::Database local = createDatabase("Shared", 1000);
    const model::Uuid uuid = addEntry(local, local.root.uuid, makeEntry("One"), 1000).value();
    model::Group group;
    group.name = "Group";
    const model::Uuid groupUuid = addGroup(local, local.root.uuid, group, 1000).value();
    model::Entry twin = makeEntry("Two");
    twin.uuid = uuid;
    twin.history.push_back(twin);
    findGroup(local, groupUuid).item->entries.push_back(twin);
    local.root.entries.push_back(makeEntry("No identity"));
    const model::Database remote = createDatabase("Other", 1000);

    model::Database copy = local;
    EXPECT_EQ(merge(copy, remote).refused, MergeRefusal::LocalUuids);

    EXPECT_EQ(repairUuids(local), 2u);
    EXPECT_EQ(repairUuids(local), 0u);
    // Both entries are kept: the first keeps its UUID, the second has a new
    // one, which its history follows.
    EXPECT_EQ(findEntry(local, uuid).item->value(model::fields::Title), "One");
    const model::Entry& moved = findGroup(local, groupUuid).item->entries.at(0);
    EXPECT_NE(moved.uuid, uuid);
    EXPECT_EQ(moved.value(model::fields::Title), "Two");
    EXPECT_EQ(moved.history.at(0).uuid, moved.uuid);
    EXPECT_EQ(merge(copy = local, remote).refused, MergeRefusal::None);
}

// Clocks that disagree -------------------------------------------------------

TEST(SkewedClockTest, EditAfterACopyFromTheFutureWins)
{
    model::Database base = createDatabase("Shared", 1000);
    const model::Uuid uuid = addEntry(base, base.root.uuid, makeEntry("Site", "alice"), 1000).value();
    // Another device whose clock runs a day ahead edits the entry.
    model::Database ahead = base;
    model::Entry edited = *findEntry(ahead, uuid).item;
    edited.setValue(model::fields::UserName, "from the future");
    ASSERT_TRUE(updateEntry(ahead, uuid, edited, 1000 + 86400));

    // This device takes that in, then the user edits it at its own time.
    model::Database here = base;
    merge(here, ahead);
    edited = *findEntry(here, uuid).item;
    edited.setValue(model::fields::UserName, "now");
    ASSERT_TRUE(updateEntry(here, uuid, edited, 2000));
    EXPECT_GT(findEntry(here, uuid).item->times.lastModification, 1000 + 86400);

    const model::Database merged = converge(here, ahead);
    EXPECT_EQ(findEntry(merged, uuid).item->value(model::fields::UserName), "now");
}

TEST(SkewedClockTest, DeletionAfterACopyFromTheFutureSticks)
{
    model::Database base = createDatabase("Shared", 1000);
    const model::Uuid uuid = addEntry(base, base.root.uuid, makeEntry("Site"), 1000).value();
    model::Database ahead = base;
    model::Entry edited = *findEntry(ahead, uuid).item;
    edited.setValue(model::fields::UserName, "from the future");
    ASSERT_TRUE(updateEntry(ahead, uuid, edited, 1000 + 86400));

    model::Database here = base;
    merge(here, ahead);
    ASSERT_TRUE(deleteEntryPermanently(here, uuid, 2000));
    EXPECT_EQ(findEntry(converge(here, ahead), uuid).item, nullptr);
}

TEST(SkewedClockTest, MoveAndRenameAfterACopyFromTheFutureWin)
{
    model::Database base = createDatabase("Shared", 1000);
    model::Group draft;
    draft.name = "Work";
    const model::Uuid work = addGroup(base, base.root.uuid, draft, 1000).value();
    draft.name = "Home";
    const model::Uuid home = addGroup(base, base.root.uuid, draft, 1000).value();
    const model::Uuid uuid = addEntry(base, work, makeEntry("Site"), 1000).value();

    model::Database ahead = base;
    ASSERT_TRUE(renameGroup(ahead, work, "Work (future)", 1000 + 86400));
    ASSERT_TRUE(moveEntry(ahead, uuid, base.root.uuid, 1000 + 86400));
    ASSERT_TRUE(renameDatabase(ahead, "Future", 1000 + 86400));

    model::Database here = base;
    merge(here, ahead);
    ASSERT_TRUE(renameGroup(here, work, "Work (now)", 2000));
    ASSERT_TRUE(moveEntry(here, uuid, home, 2000));
    ASSERT_TRUE(renameDatabase(here, "Now", 2000));

    const model::Database merged = converge(here, ahead);
    EXPECT_EQ(findGroup(merged, work).item->name, "Work (now)");
    EXPECT_EQ(findEntry(merged, uuid).parent->uuid, home);
    EXPECT_EQ(merged.meta.databaseName, "Now");
}

} // namespace
