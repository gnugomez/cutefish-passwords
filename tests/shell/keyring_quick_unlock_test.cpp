// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "keyring_fixture.h"

#include <optional>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;

namespace {

// Unlocking with the system's password, for an app: the card names the app
// and offers Unlock…, and only its click asks the system.
class KeyringQuickUnlockTest : public KeyringTest
{
protected:
    void SetUp() override
    {
        KeyringTest::SetUp();
        if (HasFatalFailure())
            return;
        writeSampleDatabase(databasePath);
        preferences->setDatabasePath(databasePath);
        preferences->setKeyring(true);
        preferences->setQuickUnlock(true);
        start();
        unlockWith(kPassword);
        ASSERT_EQ(session->state(), app::State::Unlocked);
    }

    // Locked with the key kept, the user elsewhere, and an app searching.
    void lockAndSearch()
    {
        session->lock();
        ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isBusy(); }));
        leaveWindow();
        search();
    }
    void search()
    {
        reply.reset();
        call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                            protocol::Attributes{});
    }
    bool answered() { return TestDriver::waitFor([this] { return reply.has_value(); }); }

    // The card first, naming the app, with nothing asked of the system
    // until its Unlock… is clicked.
    bool systemAsksAfterTheCard()
    {
        if (!waitForCard() || !shell->unlockPrompt().isQuickCard())
            return false;
        const int asked = authorizer->asked;
        EXPECT_FALSE(authorizer->isAsking());
        EXPECT_EQ(prompt->text("prompt:title"), "Unlock for an App");
        EXPECT_FALSE(prompt->text("prompt:client").empty());
        EXPECT_FALSE(prompt->shows("prompt:password"));
        EXPECT_TRUE(shell->unlockPrompt().prompt()->isGuarded());
        prompt->typeKey(cutefish::ui::key::Return);
        EXPECT_FALSE(authorizer->isAsking());
        passGuard();
        prompt->layout();
        if (!prompt->click("prompt:confirm"))
            return false;
        prompt.reset();
        return TestDriver::waitFor([this] { return authorizer->isAsking(); }) && authorizer->asked == asked + 1;
    }

    secrets::test::Client client{loop()};
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call;
};

} // namespace

TEST_F(KeyringQuickUnlockTest, AuthorizedUnlocksAndACancelIsADismissedCard)
{
    lockAndSearch();
    ASSERT_TRUE(systemAsksAfterTheCard());
    EXPECT_TRUE(shell->unlockPrompt().isOpen());
    EXPECT_EQ(shell->unlockPrompt().prompt(), nullptr);
    ASSERT_TRUE(authorizer->answer(app::Authorization::Authorized));
    ASSERT_TRUE(answered());
    EXPECT_FALSE(reply->isError()) << reply->error().name;
    EXPECT_EQ(session->state(), app::State::Unlocked);
    EXPECT_FALSE(shell->unlockPrompt().isOpen());

    lockAndSearch();
    ASSERT_TRUE(systemAsksAfterTheCard());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Cancelled));
    ASSERT_TRUE(answered());
    EXPECT_EQ(reply->error().name, protocol::errors::IsLocked);
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    EXPECT_TRUE(keptKeys->holdsSecret());
    // Asked again at once: locked, and nothing asks the user.
    search();
    ASSERT_TRUE(answered());
    EXPECT_EQ(reply->error().name, protocol::errors::IsLocked);
    EXPECT_EQ(authorizer->asked, 2);
}

// A denial forgets the key and says so in the card; a system that cannot
// ask keeps it and the card says nothing.
TEST_F(KeyringQuickUnlockTest, ARefusalOrNoAnswerBringsTheCard)
{
    for (const app::Authorization answer : {app::Authorization::Unavailable, app::Authorization::Denied}) {
        const bool denied = answer == app::Authorization::Denied;
        lockAndSearch();
        ASSERT_TRUE(systemAsksAfterTheCard());
        ASSERT_TRUE(authorizer->answer(answer));
        ASSERT_NE(waitForCard(), nullptr);
        EXPECT_EQ(prompt->text("prompt:error").empty(), !denied);
        EXPECT_EQ(keptKeys->holdsSecret(), !denied);
        typeIntoCard(kPassword);
        ASSERT_TRUE(answered());
        EXPECT_FALSE(reply->isError()) << reply->error().name;
        EXPECT_EQ(session->state(), app::State::Unlocked);
    }
}

// Dismissing the card asks nothing and answers locked.
TEST_F(KeyringQuickUnlockTest, DismissingTheCardAsksTheSystemNothing)
{
    lockAndSearch();
    ASSERT_NE(waitForCard(), nullptr);
    ASSERT_TRUE(shell->unlockPrompt().isQuickCard());
    prompt->typeKey(cutefish::ui::key::Escape);
    prompt.reset();
    ASSERT_TRUE(answered());
    EXPECT_EQ(reply->error().name, protocol::errors::IsLocked);
    EXPECT_EQ(authorizer->asked, 0);
    EXPECT_TRUE(keptKeys->holdsSecret());
}
