// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/security.h"

#include "support.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::vault;

static constexpr const char* kStrong = "vT7#qL9!xZ2@mR4$wE5&";

static model::Entry entryWith(int n, const std::string& password)
{
    model::Entry entry = test::makeEntry("Entry " + std::to_string(n));
    entry.uuid = test::uuidOf(n);
    entry.setValue(model::fields::Password, password, true);
    return entry;
}

static model::Database databaseOf(std::vector<model::Entry> entries)
{
    model::Database database;
    database.root.uuid = test::uuidOf(1000);
    database.root.entries = std::move(entries);
    return database;
}

TEST(SecurityTest, AStrongUniquePasswordHasNoIssue)
{
    const SecurityReport report = analyzeSecurity(databaseOf({entryWith(1, kStrong)}));
    EXPECT_TRUE(report.issues.empty());
    EXPECT_EQ(report.find(test::uuidOf(1)), nullptr);
}

TEST(SecurityTest, AWeakPasswordIsReported)
{
    const SecurityReport report = analyzeSecurity(databaseOf({entryWith(1, "summer24"), entryWith(2, kStrong)}));
    ASSERT_EQ(report.issues.size(), 1u);
    const PasswordIssues* issues = report.find(test::uuidOf(1));
    ASSERT_NE(issues, nullptr);
    EXPECT_TRUE(issues->weak);
    EXPECT_EQ(issues->reusedBy, 0u);
    EXPECT_TRUE(issues->any());
}

TEST(SecurityTest, ThePasswordSharedByEntriesIsReportedForEach)
{
    const SecurityReport report = analyzeSecurity(
        databaseOf({entryWith(1, kStrong), entryWith(2, kStrong), entryWith(3, kStrong), entryWith(4, "other " + std::string(kStrong))}));
    ASSERT_EQ(report.issues.size(), 3u);
    for (int n : {1, 2, 3}) {
        const PasswordIssues* issues = report.find(test::uuidOf(n));
        ASSERT_NE(issues, nullptr);
        EXPECT_FALSE(issues->weak);
        EXPECT_EQ(issues->reusedBy, 2u);
    }
    EXPECT_EQ(report.find(test::uuidOf(4)), nullptr);
}

TEST(SecurityTest, ReuseIsAnExactMatch)
{
    const std::string password = kStrong;
    std::string upper = password;
    upper[1] = 'S';
    const SecurityReport report =
        analyzeSecurity(databaseOf({entryWith(1, password), entryWith(2, password + " "), entryWith(3, upper)}));
    EXPECT_TRUE(report.issues.empty());
}

TEST(SecurityTest, AWeakReusedPasswordHasBothIssues)
{
    const SecurityReport report = analyzeSecurity(databaseOf({entryWith(1, "1234"), entryWith(2, "1234")}));
    ASSERT_EQ(report.issues.size(), 2u);
    EXPECT_EQ(*report.find(test::uuidOf(1)), (PasswordIssues{true, 1}));
}

TEST(SecurityTest, EntriesWithoutAPasswordAreLeftOut)
{
    const SecurityReport report = analyzeSecurity(databaseOf({entryWith(1, ""), entryWith(2, "")}));
    EXPECT_TRUE(report.issues.empty());
}

TEST(SecurityTest, TheRecycleBinIsLeftOut)
{
    model::Database database = databaseOf({entryWith(1, kStrong)});
    model::Group bin;
    bin.uuid = test::uuidOf(2000);
    model::Group inner;
    inner.uuid = test::uuidOf(2001);
    inner.entries.push_back(entryWith(2, kStrong));
    bin.groups.push_back(inner);
    bin.entries.push_back(entryWith(3, "weak"));
    database.root.groups.push_back(bin);
    database.meta.recycleBinUuid = bin.uuid;
    EXPECT_TRUE(analyzeSecurity(database).issues.empty());
}

TEST(SecurityTest, EntriesInNestedGroupsAreCompared)
{
    model::Database database = databaseOf({entryWith(1, kStrong)});
    model::Group group;
    group.uuid = test::uuidOf(3000);
    model::Group inner;
    inner.uuid = test::uuidOf(3001);
    inner.entries.push_back(entryWith(2, kStrong));
    group.groups.push_back(inner);
    database.root.groups.push_back(group);
    const SecurityReport report = analyzeSecurity(database);
    EXPECT_EQ(report.issues.size(), 2u);
    EXPECT_EQ(report.find(test::uuidOf(2))->reusedBy, 1u);
}

TEST(SecurityTest, HistoryIsNotLookedAt)
{
    model::Entry entry = entryWith(1, kStrong);
    entry.history.push_back(entryWith(1, "weak"));
    entry.history.push_back(entryWith(1, kStrong));
    EXPECT_TRUE(analyzeSecurity(databaseOf({entry})).issues.empty());
}
