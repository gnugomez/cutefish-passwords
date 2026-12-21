// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/editing.h"
#include "vault/removals.h"

#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

#include <algorithm>

using namespace passwords;
using namespace passwords::vault;
using test::makeEntry;

static const model::DeletedObject* deletionOf(const model::Database& database, const model::Uuid& uuid)
{
    for (const model::DeletedObject& deleted : database.deletedObjects) {
        if (deleted.uuid == uuid)
            return &deleted;
    }
    return nullptr;
}

static model::Uuid addTo(model::Database& database, const model::Uuid& group, const std::string& title, model::Time now)
{
    return addEntry(database, group, makeEntry(title), now).value();
}

static model::Uuid addGroupTo(model::Database& database, const model::Uuid& parent, const std::string& name, model::Time now)
{
    model::Group draft;
    draft.name = name;
    return addGroup(database, parent, draft, now).value();
}

TEST(EditingTest, NewUuidsAreRandomVersion4)
{
    const model::Uuid a = newUuid();
    const model::Uuid b = newUuid();
    EXPECT_NE(a, b);
    EXPECT_FALSE(a.isNull());
    EXPECT_EQ(a.bytes[6] >> 4, 4);
    EXPECT_EQ(a.bytes[8] >> 6, 2);
}

TEST(EditingTest, CreateDatabase)
{
    const model::Database database = createDatabase("Mine", 1000);
    EXPECT_EQ(database.meta.databaseName, "Mine");
    EXPECT_EQ(database.meta.databaseNameChanged, 1000);
    EXPECT_EQ(database.meta.masterKeyChanged, 1000);
    EXPECT_EQ(database.meta.settingsChanged, 1000);
    EXPECT_TRUE(database.meta.recycleBinEnabled);
    EXPECT_TRUE(database.meta.recycleBinUuid.isNull());
    EXPECT_FALSE(database.root.uuid.isNull());
    EXPECT_EQ(database.root.name, "Mine");
    EXPECT_EQ(database.root.times.creation, 1000);
    EXPECT_EQ(database.root.times.lastModification, 1000);
    EXPECT_TRUE(database.root.entries.empty());
    EXPECT_TRUE(database.root.groups.empty());
}

TEST(EditingTest, RenameDatabaseDatesTheName)
{
    model::Database database = createDatabase("Old", 100);
    EXPECT_FALSE(renameDatabase(database, "Old", 200));
    EXPECT_EQ(database.meta.databaseNameChanged, 100);
    EXPECT_TRUE(renameDatabase(database, "Household", 200));
    EXPECT_EQ(database.meta.databaseName, "Household");
    EXPECT_EQ(database.meta.databaseNameChanged, 200);
    EXPECT_EQ(database.root.name, "Old");
}

TEST(EditingTest, AddEntry)
{
    model::Database database = createDatabase("db", 1000);
    model::Entry draft = makeEntry("Site");
    draft.uuid = test::uuidOf(5);
    draft.times.expires = true;
    draft.times.expiry = 9999;
    draft.history.push_back(makeEntry("old"));
    const std::optional<model::Uuid> uuid = addEntry(database, database.root.uuid, draft, 2000);
    ASSERT_TRUE(uuid);
    EXPECT_NE(*uuid, test::uuidOf(5));
    const model::Entry& added = database.root.entries.at(0);
    EXPECT_EQ(added.uuid, *uuid);
    EXPECT_EQ(added.value(model::fields::Title), "Site");
    EXPECT_EQ(added.times.creation, 2000);
    EXPECT_EQ(added.times.lastModification, 2000);
    EXPECT_EQ(added.times.locationChanged, 2000);
    EXPECT_TRUE(added.times.expires);
    EXPECT_EQ(added.times.expiry, 9999);
    EXPECT_TRUE(added.history.empty());

    EXPECT_EQ(addEntry(database, test::uuidOf(77), makeEntry("x"), 2000), std::nullopt);
}

TEST(EditingTest, AddEntryWithTimesKeepsTheSourcesTimes)
{
    model::Database database = createDatabase("db", 1000);
    const std::optional<model::Uuid> uuid =
        addEntryWithTimes(database, database.root.uuid, makeEntry("Imported"), 1200, 1500, 2000);
    ASSERT_TRUE(uuid);
    const model::Entry& added = *findEntry(database, *uuid).item;
    EXPECT_EQ(added.times.creation, 1200);
    EXPECT_EQ(added.times.lastModification, 1500);
    EXPECT_EQ(added.times.lastAccess, 1500);
    EXPECT_EQ(added.times.locationChanged, 2000);
    EXPECT_TRUE(added.history.empty());

    // Unknown, in the future, or created after modified.
    const model::Entry& unknown = *findEntry(database, *addEntryWithTimes(database, database.root.uuid,
                                                                          makeEntry("a"), 0, 0, 2000)).item;
    EXPECT_EQ(unknown.times.creation, 2000);
    EXPECT_EQ(unknown.times.lastModification, 2000);
    const model::Entry& future = *findEntry(database, *addEntryWithTimes(database, database.root.uuid,
                                                                         makeEntry("b"), 1100, 9000, 2000)).item;
    EXPECT_EQ(future.times.creation, 1100);
    EXPECT_EQ(future.times.lastModification, 2000);
    const model::Entry& reversed = *findEntry(database, *addEntryWithTimes(database, database.root.uuid,
                                                                           makeEntry("c"), 1800, 1300, 2000)).item;
    EXPECT_EQ(reversed.times.creation, 1300);
    EXPECT_EQ(reversed.times.lastModification, 1300);
}

TEST(EditingTest, UpdateEntryKeepsHistory)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);

    model::Entry edited = *findEntry(database, uuid).item;
    EXPECT_FALSE(updateEntry(database, uuid, edited, 2000));
    EXPECT_EQ(findEntry(database, uuid).item->times.lastModification, 1000);

    edited.setValue(model::fields::Password, "new password");
    edited.uuid = test::uuidOf(9);
    edited.times.creation = 5;
    edited.history.push_back(makeEntry("ignored"));
    EXPECT_TRUE(updateEntry(database, uuid, edited, 2000));
    const model::Entry& updated = *findEntry(database, uuid).item;
    EXPECT_EQ(updated.uuid, uuid);
    EXPECT_EQ(updated.value(model::fields::Password), "new password");
    EXPECT_EQ(updated.times.creation, 1000);
    EXPECT_EQ(updated.times.lastModification, 2000);
    ASSERT_EQ(updated.history.size(), 1u);
    EXPECT_EQ(updated.history[0].value(model::fields::Password), "secret");
    EXPECT_EQ(updated.history[0].times.lastModification, 1000);
    EXPECT_TRUE(updated.history[0].history.empty());

    EXPECT_FALSE(updateEntry(database, test::uuidOf(77), edited, 3000));
}

TEST(EditingTest, UpdateEntryExpiryCounts)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    model::Entry edited = *findEntry(database, uuid).item;
    edited.times.expires = true;
    edited.times.expiry = 5000;
    edited.times.usageCount = 99;
    EXPECT_TRUE(updateEntry(database, uuid, edited, 2000));
    const model::Entry& updated = *findEntry(database, uuid).item;
    EXPECT_TRUE(updated.times.expires);
    EXPECT_EQ(updated.times.expiry, 5000);
    EXPECT_EQ(updated.times.usageCount, 0u);
}

TEST(EditingTest, HistoryItemLimit)
{
    model::Database database = createDatabase("db", 1000);
    database.meta.historyMaxItems = 3;
    const model::Uuid uuid = addTo(database, database.root.uuid, "v0", 1000);
    for (int i = 1; i <= 5; ++i) {
        model::Entry edited = *findEntry(database, uuid).item;
        edited.setValue(model::fields::Title, "v" + std::to_string(i));
        ASSERT_TRUE(updateEntry(database, uuid, edited, 1000 + i));
    }
    const model::Entry& entry = *findEntry(database, uuid).item;
    ASSERT_EQ(entry.history.size(), 3u);
    EXPECT_EQ(entry.history[0].value(model::fields::Title), "v2");
    EXPECT_EQ(entry.history[2].value(model::fields::Title), "v4");

    database.meta.historyMaxItems = 0;
    model::Entry edited = entry;
    edited.setValue(model::fields::Title, "v6");
    ASSERT_TRUE(updateEntry(database, uuid, edited, 2000));
    EXPECT_TRUE(findEntry(database, uuid).item->history.empty());
}

TEST(EditingTest, HistorySizeLimit)
{
    model::Database database = createDatabase("db", 1000);
    database.meta.historyMaxItems = -1;
    const model::Uuid uuid = addTo(database, database.root.uuid, "v0", 1000);
    const int64_t itemSize = historySize(*findEntry(database, uuid).item);
    database.meta.historyMaxSize = itemSize * 2;
    for (int i = 1; i <= 5; ++i) {
        model::Entry edited = *findEntry(database, uuid).item;
        edited.setValue(model::fields::Title, "v" + std::to_string(i));
        ASSERT_TRUE(updateEntry(database, uuid, edited, 1000 + i));
    }
    const model::Entry& entry = *findEntry(database, uuid).item;
    ASSERT_EQ(entry.history.size(), 2u);
    EXPECT_EQ(entry.history[0].value(model::fields::Title), "v3");

    // An attachment counts with its bytes.
    model::Entry heavy = makeEntry("heavy");
    heavy.attachments.push_back({"file.bin", std::make_shared<const std::string>(1000, 'x'), false});
    EXPECT_EQ(historySize(heavy), historySize(makeEntry("heavy")) + 1000 + 8);

    // Negative limits keep everything.
    model::Entry unlimited = entry;
    model::Meta meta;
    meta.historyMaxItems = -1;
    meta.historyMaxSize = -1;
    for (int i = 0; i < 50; ++i)
        unlimited.history.push_back(heavy);
    trimHistory(unlimited, meta);
    EXPECT_EQ(unlimited.history.size(), 52u);
}

TEST(EditingTest, TouchEntry)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    EXPECT_TRUE(touchEntry(database, uuid, 3000));
    EXPECT_TRUE(touchEntry(database, uuid, 4000));
    const model::Entry& entry = *findEntry(database, uuid).item;
    EXPECT_EQ(entry.times.lastAccess, 4000);
    EXPECT_EQ(entry.times.usageCount, 2u);
    EXPECT_EQ(entry.times.lastModification, 1000);
    EXPECT_TRUE(entry.history.empty());
    EXPECT_FALSE(touchEntry(database, test::uuidOf(77), 4000));
}

TEST(EditingTest, RecycleCreatesTheBin)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid group = addGroupTo(database, database.root.uuid, "Work", 1000);
    const model::Uuid uuid = addTo(database, group, "Site", 1000);
    EXPECT_EQ(recycleEntry(database, uuid, 2000), Removal::Recycled);

    const model::Group* bin = recycleBin(database);
    ASSERT_TRUE(bin);
    EXPECT_EQ(database.meta.recycleBinChanged, 2000);
    EXPECT_EQ(bin->enableSearching, model::TriState::Disabled);
    EXPECT_EQ(findGroup(database, bin->uuid).parent, &database.root);
    const ConstEntryLocation found = findEntry(std::as_const(database), uuid);
    EXPECT_EQ(found.parent, bin);
    EXPECT_EQ(found.item->previousParentGroup, group);
    EXPECT_EQ(found.item->times.locationChanged, 2000);
    EXPECT_EQ(found.item->times.lastModification, 1000);
    EXPECT_TRUE(database.deletedObjects.empty());

    // A second recycle reuses the bin.
    const model::Uuid other = addTo(database, group, "Other", 1000);
    EXPECT_EQ(recycleEntry(database, other, 2500), Removal::Recycled);
    EXPECT_EQ(database.root.groups.size(), 2u);
    EXPECT_EQ(database.meta.recycleBinChanged, 2000);
}

TEST(EditingTest, RecycleInTheBinOrWithoutOneDeletes)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    ASSERT_EQ(recycleEntry(database, uuid, 2000), Removal::Recycled);
    EXPECT_EQ(recycleEntry(database, uuid, 3000), Removal::Deleted);
    EXPECT_FALSE(findEntry(database, uuid));
    ASSERT_TRUE(deletionOf(database, uuid));
    EXPECT_EQ(deletionOf(database, uuid)->deletionTime, 3000);

    database.meta.recycleBinEnabled = false;
    const model::Uuid other = addTo(database, database.root.uuid, "Other", 1000);
    EXPECT_EQ(recycleEntry(database, other, 4000), Removal::Deleted);
    EXPECT_TRUE(deletionOf(database, other));
    EXPECT_EQ(recycleEntry(database, other, 4000), Removal::Refused);
}

TEST(EditingTest, RestoreEntry)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid group = addGroupTo(database, database.root.uuid, "Work", 1000);
    const model::Uuid uuid = addTo(database, group, "Site", 1000);
    EXPECT_FALSE(restoreEntry(database, uuid, 1500));
    ASSERT_EQ(recycleEntry(database, uuid, 2000), Removal::Recycled);
    EXPECT_TRUE(restoreEntry(database, uuid, 3000));
    const ConstEntryLocation found = findEntry(std::as_const(database), uuid);
    EXPECT_EQ(found.parent->uuid, group);
    EXPECT_EQ(found.item->times.locationChanged, 3000);

    // Its old group gone, it goes to the root.
    ASSERT_EQ(recycleEntry(database, uuid, 4000), Removal::Recycled);
    ASSERT_TRUE(deleteGroupPermanently(database, group, 4500));
    EXPECT_TRUE(restoreEntry(database, uuid, 5000));
    EXPECT_EQ(findEntry(database, uuid).parent, &database.root);

    // Its old group in the bin too, it goes to the root.
    const model::Uuid second = addGroupTo(database, database.root.uuid, "Second", 6000);
    const model::Uuid inSecond = addTo(database, second, "In second", 6000);
    ASSERT_EQ(recycleEntry(database, inSecond, 7000), Removal::Recycled);
    ASSERT_EQ(recycleGroup(database, second, 7500), Removal::Recycled);
    EXPECT_TRUE(restoreEntry(database, inSecond, 8000));
    EXPECT_EQ(findEntry(database, inSecond).parent, &database.root);
}

TEST(EditingTest, MoveEntry)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid group = addGroupTo(database, database.root.uuid, "Work", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    EXPECT_FALSE(moveEntry(database, uuid, database.root.uuid, 2000));
    EXPECT_FALSE(moveEntry(database, uuid, test::uuidOf(77), 2000));
    EXPECT_FALSE(moveEntry(database, test::uuidOf(77), group, 2000));
    EXPECT_TRUE(moveEntry(database, uuid, group, 2000));
    const ConstEntryLocation found = findEntry(std::as_const(database), uuid);
    EXPECT_EQ(found.parent->uuid, group);
    EXPECT_EQ(found.item->previousParentGroup, database.root.uuid);
    EXPECT_EQ(found.item->times.locationChanged, 2000);
}

TEST(EditingTest, DeleteEntryPermanently)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    EXPECT_TRUE(deleteEntryPermanently(database, uuid, 2000));
    EXPECT_FALSE(findEntry(database, uuid));
    EXPECT_EQ(database.deletedObjects, (std::vector<model::DeletedObject>{{uuid, 2000}}));
    EXPECT_FALSE(deleteEntryPermanently(database, uuid, 3000));
    EXPECT_TRUE(recycleBin(database) == nullptr);
}

TEST(EditingTest, Groups)
{
    model::Database database = createDatabase("db", 1000);
    model::Group draft;
    draft.name = "Work";
    draft.entries.push_back(makeEntry("smuggled"));
    const model::Uuid work = addGroup(database, database.root.uuid, draft, 2000).value();
    const model::Group& added = *findGroup(database, work).item;
    EXPECT_EQ(added.name, "Work");
    EXPECT_TRUE(added.entries.empty());
    EXPECT_EQ(added.times.creation, 2000);
    EXPECT_EQ(addGroup(database, test::uuidOf(77), draft, 2000), std::nullopt);

    EXPECT_FALSE(renameGroup(database, work, "Work", 3000));
    EXPECT_TRUE(renameGroup(database, work, "Office", 3000));
    EXPECT_EQ(findGroup(database, work).item->name, "Office");
    EXPECT_EQ(findGroup(database, work).item->times.lastModification, 3000);
    EXPECT_FALSE(renameGroup(database, test::uuidOf(77), "x", 3000));

    model::Group edited = *findGroup(database, work).item;
    EXPECT_FALSE(updateGroup(database, work, edited, 4000));
    edited.notes = "Notes";
    edited.enableSearching = model::TriState::Disabled;
    edited.isExpanded = false;
    EXPECT_TRUE(updateGroup(database, work, edited, 4000));
    const model::Group& updated = *findGroup(database, work).item;
    EXPECT_EQ(updated.notes, "Notes");
    EXPECT_EQ(updated.enableSearching, model::TriState::Disabled);
    EXPECT_TRUE(updated.isExpanded);
    EXPECT_EQ(updated.times.lastModification, 4000);
}

TEST(EditingTest, MoveGroupRefusals)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid a = addGroupTo(database, database.root.uuid, "A", 1000);
    const model::Uuid b = addGroupTo(database, a, "B", 1000);
    const model::Uuid c = addGroupTo(database, b, "C", 1000);
    const model::Uuid d = addGroupTo(database, database.root.uuid, "D", 1000);
    addTo(database, c, "deep", 1000);

    EXPECT_FALSE(moveGroup(database, database.root.uuid, a, 2000));
    EXPECT_FALSE(moveGroup(database, a, a, 2000));
    EXPECT_FALSE(moveGroup(database, a, c, 2000));
    EXPECT_FALSE(moveGroup(database, b, a, 2000));
    EXPECT_FALSE(moveGroup(database, a, test::uuidOf(77), 2000));
    EXPECT_FALSE(moveGroup(database, test::uuidOf(77), a, 2000));

    EXPECT_TRUE(moveGroup(database, b, d, 2000));
    const ConstGroupLocation moved = findGroup(std::as_const(database), b);
    EXPECT_EQ(moved.parent->uuid, d);
    EXPECT_EQ(moved.item->previousParentGroup, a);
    EXPECT_EQ(moved.item->times.locationChanged, 2000);
    EXPECT_TRUE(findGroup(database, c));
    EXPECT_EQ(findGroup(database, c).parent->uuid, b);
}

TEST(EditingTest, RecycleGroup)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid a = addGroupTo(database, database.root.uuid, "A", 1000);
    const model::Uuid b = addGroupTo(database, a, "B", 1000);
    const model::Uuid entry = addTo(database, b, "Site", 1000);

    EXPECT_EQ(recycleGroup(database, database.root.uuid, 2000), Removal::Refused);
    EXPECT_EQ(recycleGroup(database, a, 2000), Removal::Recycled);
    EXPECT_TRUE(isInRecycleBin(database, a));
    EXPECT_TRUE(isInRecycleBin(database, entry));
    EXPECT_EQ(findGroup(database, a).item->previousParentGroup, database.root.uuid);

    EXPECT_TRUE(restoreGroup(database, a, 3000));
    EXPECT_FALSE(isInRecycleBin(database, entry));
    EXPECT_EQ(findGroup(database, a).parent, &database.root);
    EXPECT_FALSE(restoreGroup(database, a, 3000));

    // Again, and then deleting it from the bin records everything in it.
    ASSERT_EQ(recycleGroup(database, a, 4000), Removal::Recycled);
    EXPECT_EQ(recycleGroup(database, a, 5000), Removal::Deleted);
    EXPECT_FALSE(findGroup(database, a));
    EXPECT_TRUE(deletionOf(database, a));
    EXPECT_TRUE(deletionOf(database, b));
    EXPECT_TRUE(deletionOf(database, entry));
}

TEST(EditingTest, RecycleBinItself)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    ASSERT_EQ(recycleEntry(database, uuid, 2000), Removal::Recycled);
    const model::Uuid bin = database.meta.recycleBinUuid;
    EXPECT_FALSE(restoreGroup(database, bin, 2500));
    EXPECT_EQ(recycleGroup(database, bin, 3000), Removal::Deleted);
    EXPECT_TRUE(database.meta.recycleBinUuid.isNull());
    EXPECT_EQ(database.meta.recycleBinChanged, 3000);
    EXPECT_TRUE(deletionOf(database, bin));
    EXPECT_TRUE(deletionOf(database, uuid));
}

TEST(EditingTest, GroupHoldingTheBinIsNotRecycled)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid a = addGroupTo(database, database.root.uuid, "A", 1000);
    const model::Uuid bin = addGroupTo(database, a, "Bin", 1000);
    database.meta.recycleBinUuid = bin;
    EXPECT_EQ(recycleGroup(database, a, 2000), Removal::Refused);
    EXPECT_TRUE(findGroup(database, a));

    // With the bin disabled it is deleted, bin and all.
    database.meta.recycleBinEnabled = false;
    EXPECT_EQ(recycleGroup(database, a, 3000), Removal::Deleted);
    EXPECT_TRUE(database.meta.recycleBinUuid.isNull());
}

TEST(EditingTest, DeleteGroupPermanently)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid a = addGroupTo(database, database.root.uuid, "A", 1000);
    const model::Uuid templates = addGroupTo(database, a, "Templates", 1000);
    const model::Uuid entry = addTo(database, templates, "Template", 1000);
    database.meta.entryTemplatesGroup = templates;
    EXPECT_FALSE(deleteGroupPermanently(database, database.root.uuid, 2000));
    EXPECT_FALSE(deleteGroupPermanently(database, test::uuidOf(77), 2000));
    EXPECT_TRUE(deleteGroupPermanently(database, a, 2000));
    EXPECT_EQ(database.deletedObjects.size(), 3u);
    EXPECT_TRUE(deletionOf(database, entry));
    EXPECT_TRUE(database.meta.entryTemplatesGroup.isNull());
    EXPECT_EQ(database.meta.entryTemplatesGroupChanged, 2000);
}

TEST(EditingTest, EmptyRecycleBin)
{
    model::Database database = createDatabase("db", 1000);
    EXPECT_EQ(emptyRecycleBin(database, 1500), 0u);
    const model::Uuid a = addGroupTo(database, database.root.uuid, "A", 1000);
    const model::Uuid inA = addTo(database, a, "In A", 1000);
    const model::Uuid loose = addTo(database, database.root.uuid, "Loose", 1000);
    ASSERT_EQ(recycleGroup(database, a, 2000), Removal::Recycled);
    ASSERT_EQ(recycleEntry(database, loose, 2000), Removal::Recycled);

    EXPECT_EQ(emptyRecycleBin(database, 3000), 3u);
    const model::Group* bin = recycleBin(database);
    ASSERT_TRUE(bin);
    EXPECT_TRUE(bin->entries.empty());
    EXPECT_TRUE(bin->groups.empty());
    for (const model::Uuid& uuid : {a, inA, loose}) {
        ASSERT_TRUE(deletionOf(database, uuid));
        EXPECT_EQ(deletionOf(database, uuid)->deletionTime, 3000);
    }
}

TEST(EditingTest, DeletionRecordsAreNotDuplicated)
{
    model::Database database = createDatabase("db", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    database.deletedObjects.push_back({uuid, 500});
    ASSERT_TRUE(deleteEntryPermanently(database, uuid, 2000));
    EXPECT_EQ(database.deletedObjects, (std::vector<model::DeletedObject>{{uuid, 2000}}));
}

TEST(EditingTest, EntryCustomDataMakesNoHistory)
{
    model::Database database = createDatabase("Test", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);

    EXPECT_TRUE(setEntryCustomData(database, uuid, "remembered", std::string("a"), 2000));
    const model::Entry* entry = findEntry(database, uuid).item;
    EXPECT_TRUE(entry->history.empty());
    EXPECT_EQ(entry->times.lastModification, 2000);
    ASSERT_EQ(entry->customData.size(), 1u);
    EXPECT_EQ(entry->customData[0], (model::CustomDataItem{"remembered", "a", 2000}));

    EXPECT_FALSE(setEntryCustomData(database, uuid, "remembered", std::string("a"), 3000));
    EXPECT_EQ(findEntry(database, uuid).item->times.lastModification, 2000);
    EXPECT_TRUE(setEntryCustomData(database, uuid, "remembered", std::string("b"), 3000));
    EXPECT_EQ(findEntry(database, uuid).item->customData[0], (model::CustomDataItem{"remembered", "b", 3000}));
    EXPECT_TRUE(setEntryCustomData(database, uuid, "remembered", std::nullopt, 4000));
    // Only the record of the removal is left, so that merging keeps it.
    ASSERT_EQ(findEntry(database, uuid).item->customData.size(), 1u);
    EXPECT_EQ(findEntry(database, uuid).item->customData[0],
              (model::CustomDataItem{std::string(kRemovedCustomDataKey), "4000 remembered\n", 4000}));
    EXPECT_EQ(findEntry(database, uuid).item->times.lastModification, 4000);
    EXPECT_FALSE(setEntryCustomData(database, uuid, "remembered", std::nullopt, 5000));
    EXPECT_FALSE(setEntryCustomData(database, test::uuidOf(9), "remembered", std::string("a"), 5000));
    EXPECT_TRUE(findEntry(database, uuid).item->history.empty());
}

TEST(EditingTest, DatabaseCustomData)
{
    model::Database database = createDatabase("Test", 1000);
    EXPECT_TRUE(setDatabaseCustomData(database, "key", std::string("value"), 2000));
    ASSERT_EQ(database.meta.customData.size(), 1u);
    EXPECT_EQ(database.meta.customData[0], (model::CustomDataItem{"key", "value", 2000}));
    EXPECT_FALSE(setDatabaseCustomData(database, "key", std::string("value"), 3000));
    EXPECT_TRUE(setDatabaseCustomData(database, "key", std::nullopt, 3000));
    ASSERT_EQ(database.meta.customData.size(), 1u);
    EXPECT_EQ(database.meta.customData[0],
              (model::CustomDataItem{std::string(kRemovedCustomDataKey), "3000 key\n", 3000}));

    // Set again, the item is back, after the removal, which goes.
    EXPECT_TRUE(setDatabaseCustomData(database, "key", std::string("again"), 3000));
    ASSERT_EQ(database.meta.customData.size(), 1u);
    EXPECT_EQ(database.meta.customData[0], (model::CustomDataItem{"key", "again", 3001}));
}

TEST(EditingTest, AChangeOfFormAloneMakesNoHistory)
{
    model::Database database = createDatabase("Test", 1000);
    model::Entry draft = makeEntry("Site");
    draft.tags = {"b", "a"};
    const model::Uuid uuid = addEntry(database, database.root.uuid, draft, 1000).value();

    model::Entry edited = *findEntry(database, uuid).item;
    edited.tags = {"a", "b"};
    edited.strings[1].isProtected = true;
    ASSERT_TRUE(updateEntry(database, uuid, edited, 2000));
    const model::Entry* entry = findEntry(database, uuid).item;
    EXPECT_TRUE(entry->history.empty());
    EXPECT_EQ(entry->tags, (std::vector<std::string>{"a", "b"}));
    EXPECT_EQ(entry->times.lastModification, 2000);
}

TEST(EditingTest, HistoryStaysInTimeOrderWhenClocksDisagree)
{
    model::Database database = createDatabase("Test", 1000);
    const model::Uuid uuid = addTo(database, database.root.uuid, "Site", 1000);
    const auto setPassword = [&](const std::string& password, model::Time now) {
        model::Entry edited = *findEntry(database, uuid).item;
        edited.setValue(model::fields::Password, password);
        ASSERT_TRUE(updateEntry(database, uuid, edited, now));
    };
    setPassword("first", 3000);
    setPassword("second", 2000);
    setPassword("third", 2500);
    std::vector<model::Time> times;
    for (const model::Entry& item : findEntry(database, uuid).item->history)
        times.push_back(item.times.lastModification);
    // An edit on a clock behind the last change is dated after it, so it
    // wins every merge.
    EXPECT_EQ(times, (std::vector<model::Time>{1000, 3000, 3001}));
    EXPECT_EQ(findEntry(database, uuid).item->times.lastModification, 3002);
}
