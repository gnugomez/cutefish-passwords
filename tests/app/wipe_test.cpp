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

TEST(WipeTest, AStringsWholeBufferIsScrubbed)
{
    // An earlier, longer value leaves its tail past the current size.
    std::string text(100, 'x');
    text.resize(4);
    const char* buffer = text.data();
    const size_t capacity = text.capacity();
    wipe(text);
    ASSERT_EQ(text.data(), buffer);
    EXPECT_EQ(std::count(buffer, buffer + capacity, '\0'), std::ptrdiff_t(capacity));
}

TEST(WipeTest, CredentialsAssignedOverWipeTheirPassword)
{
    Credentials credentials(std::string("short"), {});
    Credentials other(std::string("other"), "key");
    credentials = std::move(other);
    EXPECT_EQ(credentials.password, std::optional<std::string>("other"));
    EXPECT_EQ(credentials.keyFilePath, "key");
    EXPECT_FALSE(other.password);
    credentials = Credentials();
    EXPECT_FALSE(credentials.password);
}
