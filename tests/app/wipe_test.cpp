// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/wipe.h"

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

TEST(WipeTest, ADatabaseIsLeftEmpty)
{
    model::Database database = vault::createDatabase("Secret name", 1);
    model::Entry entry = entryTitled("bank");
    entry.history.push_back(entryTitled("old bank"));
    vault::addEntry(database, database.root.uuid, entry, 1);
    wipe(database);
    EXPECT_TRUE(database == model::Database());
}

TEST(WipeTest, AStringIsEmptied)
{
    std::string text = "a password long enough to live on the heap, not in the string";
    wipe(text);
    EXPECT_TRUE(text.empty());
}

TEST(WipeTest, AKeyIsZeroed)
{
    kdbx::TransformedKey key;
    key.key.fill(0xAB);
    wipe(key);
    EXPECT_EQ(key.key, (std::array<uint8_t, 32>{}));
}
