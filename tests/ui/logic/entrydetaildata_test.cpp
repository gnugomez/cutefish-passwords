// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/sampledatabase.h"
#include "ui/entrydetaildata.h"

#include <gtest/gtest.h>

#include <algorithm>

using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;
using Kind = EntryDetailData::Field::Kind;

static const model::Entry& entryOf(const model::Database& database, const model::Uuid& uuid)
{
    for (const model::Entry* entry : allEntries(database)) {
        if (entry->uuid == uuid)
            return *entry;
    }
    throw std::runtime_error("no such entry");
}

TEST(EntryDetailData, EveryFieldKind)
{
    const model::Database database = sampleDatabase();
    const EntryDetailData data = entryDetailData(entryOf(database, fullEntryUuid()));
    EXPECT_EQ(data.uuid, fullEntryUuid());
    EXPECT_EQ(data.title, "Everything Account");
    ASSERT_EQ(data.fields.size(), 6u);
    EXPECT_EQ(data.fields[0].kind, Kind::UserName);
    EXPECT_EQ(data.fields[0].value, "sam.rivera@example.org");
    EXPECT_EQ(data.fields[1].kind, Kind::Password);
    EXPECT_TRUE(data.fields[1].isProtected);
    EXPECT_EQ(data.fields[1].key, "Password");
    EXPECT_EQ(data.fields[2].kind, Kind::Url);
    EXPECT_EQ(data.fields[3].kind, Kind::Custom);
    EXPECT_EQ(data.fields[3].key, "Recovery Email");
    EXPECT_FALSE(data.fields[3].isProtected);
    EXPECT_EQ(data.fields[4].key, "Security Answer");
    EXPECT_TRUE(data.fields[4].isProtected);
    EXPECT_EQ(data.fields[5].key, "Account Number");
    EXPECT_TRUE(data.hasVerificationCode);
    EXPECT_EQ(data.notes, "Opened when we moved.\nThe recovery codes are in the safe, envelope B.");
    ASSERT_EQ(data.attachments.size(), 2u);
    EXPECT_EQ(data.attachments[0].name, "recovery-codes.txt");
    EXPECT_EQ(data.attachments[0].size, 412u);
    EXPECT_EQ(data.attachments[1].size, 284311u);
    EXPECT_EQ(data.tags, std::vector<std::string>{"important"});
    EXPECT_GT(data.modified, data.created);
}

TEST(EntryDetailData, EmptyFieldsAreLeftOut)
{
    model::Entry entry = makeEntry(1, "Bare");
    entry.setValue(model::fields::Password, "");
    entry.setValue("Empty", "");
    const EntryDetailData data = entryDetailData(entry);
    EXPECT_TRUE(data.fields.empty());
    EXPECT_FALSE(data.hasVerificationCode);
}

TEST(EntryDetailData, OneTimePasswordSettingsAreNotFields)
{
    model::Entry entry = makeEntry(1, "Old Style");
    entry.setValue("TOTP Seed", "JBSWY3DPEHPK3PXP", true);
    entry.setValue("TOTP Settings", "30;6");
    const EntryDetailData data = entryDetailData(entry);
    EXPECT_TRUE(data.hasVerificationCode);
    EXPECT_TRUE(std::none_of(data.fields.begin(), data.fields.end(),
                             [](const EntryDetailData::Field& field) { return field.key.starts_with("TOTP"); }));
}

TEST(EntryDetailData, StandardFields)
{
    for (const char* key : {"Title", "UserName", "Password", "URL", "Notes", "otp", "TOTP Seed", "TOTP Settings"})
        EXPECT_TRUE(isStandardField(key)) << key;
    EXPECT_FALSE(isStandardField("PIN"));
    EXPECT_FALSE(isStandardField("title"));
}

TEST(EntryDetailData, GroupedCode)
{
    EXPECT_EQ(groupedCode("123456"), "123 456");
    EXPECT_EQ(groupedCode("12345678"), "1234 5678");
    EXPECT_EQ(groupedCode("123456789"), "123 456 789");
    EXPECT_EQ(groupedCode("1234567"), "1234 567");
    EXPECT_EQ(groupedCode("12345"), "123 45");
    EXPECT_EQ(groupedCode("123"), "123");
    EXPECT_EQ(groupedCode("12ab56"), "12ab56");
    EXPECT_EQ(groupedCode(""), "");
}
