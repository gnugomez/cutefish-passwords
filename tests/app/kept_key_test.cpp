// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/kept_key.h"

#include <unistd.h>

#include <fstream>
#include <sstream>
#include <string>

using namespace passwords::app;

namespace {

// The keys of this process that /proc/keys lists under the store's name.
int keysListed()
{
    std::ifstream keys("/proc/keys");
    const std::string mark = "cutefish-passwords:kept-key:" + std::to_string(::getpid()) + ":";
    int count = 0;
    for (std::string line; std::getline(keys, line);) {
        std::istringstream fields(line);
        std::string serial;
        std::string flags;
        fields >> serial >> flags;
        // Revoked, dead or invalidated keys linger a moment until collected.
        if (line.find(mark) != std::string::npos && flags.find_first_of("RDi") == std::string::npos)
            ++count;
    }
    return count;
}

} // namespace

// The real store, on the test process's own keyring: nothing else is
// touched.
TEST(KernelKeyringStoreTest, KeepsReadsAndForgets)
{
    std::unique_ptr<KeptKeyStore> store = kernelKeyringStore();
    ASSERT_TRUE(store->isAvailable()) << "the kernel offers this process no keyring";
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(store->read());

    const int before = keysListed();
    ASSERT_TRUE(store->keep(std::string("first secret\0with a zero", 24)));
    EXPECT_TRUE(store->holdsSecret());
    EXPECT_EQ(store->read(), std::string("first secret\0with a zero", 24));
    EXPECT_EQ(keysListed(), before + 1);

    // Keeping again replaces it, outside key included.
    ASSERT_TRUE(store->keep("second secret"));
    EXPECT_EQ(store->read(), "second secret");
    EXPECT_EQ(keysListed(), before + 1);

    store->forget();
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(store->read());
}

TEST(KernelKeyringStoreTest, EachStoreHasAKeyOfItsOwn)
{
    std::unique_ptr<KeptKeyStore> one = kernelKeyringStore();
    std::unique_ptr<KeptKeyStore> two = kernelKeyringStore();
    ASSERT_TRUE(one->isAvailable() && two->isAvailable());
    ASSERT_TRUE(one->keep("one"));
    ASSERT_TRUE(two->keep("two"));
    EXPECT_EQ(one->read(), "one");
    EXPECT_EQ(two->read(), "two");
    one->forget();
    EXPECT_EQ(two->read(), "two");
}

TEST(KernelKeyringStoreTest, GoingAwayForgets)
{
    const int before = keysListed();
    {
        std::unique_ptr<KeptKeyStore> store = kernelKeyringStore();
        ASSERT_TRUE(store->keep("secret"));
        EXPECT_EQ(keysListed(), before + 1);
    }
    EXPECT_EQ(keysListed(), before);
}
