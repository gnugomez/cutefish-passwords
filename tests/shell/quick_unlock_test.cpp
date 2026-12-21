// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "ui/keys.h"
#include "ui/view.h"

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using app::Authorization;
using Content = ui::PasswordsWindow::Content;
using cutefish::ui::TestDriver;
namespace key = cutefish::ui::key;

namespace {

class QuickUnlockShellTest : public ShellTest
{
protected:
    // Unlocked with the password, the switch on, then locked.
    void startLockedWithKeptKey()
    {
        preferences->setQuickUnlock(true);
        startUnlocked();
        session->lock();
        ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20)));
        driver().layout();
        ASSERT_TRUE(keptKeys->holdsSecret());
    }

    // The system's answer, and what the session does with it.
    void answer(Authorization authorization)
    {
        ASSERT_TRUE(authorizer->answer(authorization));
        TestDriver::waitFor([this] { return session->state() != app::State::Unlocking && !session->isBusy(); },
                            std::chrono::seconds(20));
        driver().layout();
    }

    bool showsQuickUnlock() { return driver().shows("unlock:quick") && !driver().shows("unlock:password"); }
    bool showsPasswordForm() { return driver().shows("unlock:password") && !driver().shows("unlock:quick"); }
};

} // namespace

TEST_F(QuickUnlockShellTest, LockedTheWindowOffersUnlockAndThenItsPassword)
{
    startLockedWithKeptKey();
    EXPECT_EQ(window().content(), Content::Unlock);
    EXPECT_TRUE(showsQuickUnlock());
    EXPECT_TRUE(driver().shows("unlock:usePassword"));
    EXPECT_EQ(driver().text("unlock:quick"), "Unlock…");
    // The window stayed open: nothing asks by itself.
    EXPECT_EQ(authorizer->asked, 0);

    ASSERT_TRUE(driver().click("unlock:quick"));
    EXPECT_EQ(authorizer->asked, 1);
    driver().layout();
    EXPECT_EQ(driver().text("unlock:quick"), "Unlocking…");
    answer(Authorization::Authorized);
    EXPECT_EQ(session->state(), app::State::Unlocked);
    EXPECT_EQ(window().content(), Content::Browser);
}

TEST_F(QuickUnlockShellTest, OffTheWindowAsksForThePassword)
{
    startUnlocked();
    session->lock();
    TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20));
    driver().layout();
    EXPECT_TRUE(showsPasswordForm());
    EXPECT_EQ(keptKeys->kept, 0);
}

TEST_F(QuickUnlockShellTest, ADenialShowsThePasswordFormAndSaysWhy)
{
    startLockedWithKeptKey();
    ASSERT_TRUE(driver().click("unlock:quick"));
    answer(Authorization::Denied);
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_TRUE(showsPasswordForm());
    EXPECT_EQ(driver().text("unlock:error"), "Your system password wasn’t accepted.");
    EXPECT_EQ(driver().text("unlock:hint"), "Enter the database’s password instead.");
    EXPECT_FALSE(keptKeys->holdsSecret());
    unlockWith(kPassword);
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(QuickUnlockShellTest, ACancelLeavesUnlockThereAndAsksNoMore)
{
    startLockedWithKeptKey();
    ASSERT_TRUE(driver().click("unlock:quick"));
    answer(Authorization::Cancelled);
    EXPECT_TRUE(showsQuickUnlock());
    EXPECT_FALSE(driver().shows("unlock:error"));
    EXPECT_EQ(driver().text("unlock:quick"), "Unlock…");
    EXPECT_FALSE(TestDriver::waitFor([this] { return authorizer->asked > 1; }, std::chrono::milliseconds(100)));
    ASSERT_TRUE(driver().click("unlock:quick"));
    EXPECT_EQ(authorizer->asked, 2);
}

TEST_F(QuickUnlockShellTest, WhenTheSystemCannotAskThePasswordFormSaysSo)
{
    startLockedWithKeptKey();
    ASSERT_TRUE(driver().click("unlock:quick"));
    answer(Authorization::Unavailable);
    EXPECT_TRUE(showsPasswordForm());
    EXPECT_EQ(driver().text("unlock:error"), "Your system password can’t be asked for now.");
    EXPECT_EQ(driver().text("unlock:hint"), "Enter the database’s password instead.");
    // Not forgotten: the next lock offers it again.
    EXPECT_TRUE(keptKeys->holdsSecret());
    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
    session->lock();
    TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20));
    driver().layout();
    EXPECT_TRUE(showsQuickUnlock());
}

TEST_F(QuickUnlockShellTest, UsePasswordInsteadWithdrawsTheQuestion)
{
    startLockedWithKeptKey();
    ASSERT_TRUE(driver().click("unlock:quick"));
    ASSERT_TRUE(authorizer->isAsking());
    ASSERT_TRUE(driver().click("unlock:usePassword"));
    driver().layout();
    EXPECT_FALSE(authorizer->isAsking());
    EXPECT_EQ(authorizer->cancelled, 1);
    EXPECT_TRUE(showsPasswordForm());
    EXPECT_TRUE(driver().hasFocus("unlock:password"));
    unlockWith(kPassword);
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(QuickUnlockShellTest, AFileRekeyedElsewhereAsksForTheNewPassword)
{
    startLockedWithKeptKey();
    ASSERT_TRUE(app::test::OtherProgram(databasePath, kPassword).rekey("a new password"));
    ASSERT_TRUE(driver().click("unlock:quick"));
    answer(Authorization::Authorized);
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_TRUE(showsPasswordForm());
    EXPECT_EQ(driver().text("unlock:error"), "The password or key file was changed.");
    EXPECT_EQ(driver().text("unlock:hint"), "Enter the database’s new one to unlock.");
    EXPECT_FALSE(keptKeys->holdsSecret());
    unlockWith("a new password");
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(QuickUnlockShellTest, ExpiredWhileLockedTheFormComesBack)
{
    startLockedWithKeptKey();
    elapsed.now += std::chrono::hours(24);
    ASSERT_TRUE(sessionTimers.at(4).fire());
    driver().layout();
    EXPECT_TRUE(showsPasswordForm());
    EXPECT_FALSE(keptKeys->holdsSecret());
}

// Opening or raising the window asks the system nothing by itself: any
// program of the user can open it. Unlock… or Return in it asks.
TEST_F(QuickUnlockShellTest, OpeningTheWindowAsksNothingUntilUnlockIsChosen)
{
    keepRunningForBrowsers();
    startLockedWithKeptKey();
    shell->closeWindow();
    TestDriver::waitFor([this] { return shell->window() == nullptr; });
    ASSERT_EQ(shell->window(), nullptr);

    shell->activate();
    ASSERT_NE(shell->window(), nullptr);
    driver().layout();
    EXPECT_TRUE(showsQuickUnlock());
    EXPECT_TRUE(driver().hasFocus("unlock:quick"));
    // Raised again, as a second launch or the bus's open asks.
    shell->activate();
    EXPECT_FALSE(TestDriver::waitFor([this] { return authorizer->asked > 0; }, std::chrono::milliseconds(100)));
    EXPECT_EQ(authorizer->policyChecks, 1);

    driver().setKeyboardFocus(true);
    driver().typeKey(key::Return);
    EXPECT_EQ(authorizer->asked, 1);
    answer(Authorization::Authorized);
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(QuickUnlockShellTest, TheHardwareKeyIsStillAskedAndAwaited)
{
    const hardware::SoftwareKeys::Key key{1111, 2, "0123456789abcdefghij", true, false};
    hardwareKeys->plug(key);
    preferences->setQuickUnlock(true);
    preferences->setDatabasePath(databasePath);
    app::Credentials credentials(std::string(kPassword), {});
    credentials.hardwareKey = hardware::KeySlot{1111, 2};
    start();
    ASSERT_TRUE(session->createDatabase(databasePath, "Test", std::move(credentials)));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    saveNow();
    session->lock();
    TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20));
    driver().layout();
    ASSERT_TRUE(showsQuickUnlock());

    hardwareKeys->unplug(1111);
    ASSERT_TRUE(driver().click("unlock:quick"));
    answer(Authorization::Authorized);
    EXPECT_EQ(session->state(), app::State::Locked);
    // The key is missing, not the password: Unlock stays.
    EXPECT_TRUE(showsQuickUnlock());
    EXPECT_TRUE(driver().shows("unlock:error"));
    EXPECT_TRUE(keptKeys->holdsSecret());

    const int challenges = hardwareKeys->challenges();
    hardwareKeys->plug(key);
    ASSERT_TRUE(driver().click("unlock:quick"));
    answer(Authorization::Authorized);
    EXPECT_EQ(session->state(), app::State::Unlocked);
    EXPECT_GT(hardwareKeys->challenges(), challenges);
}

// Settings ------------------------------------------------------------------

TEST_F(QuickUnlockShellTest, SettingsTurnItOnAndChooseHowLong)
{
    startUnlocked();
    std::unique_ptr<TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    scrollTo(*dialog, "page:general", "preferences:quickUnlockAfter");
    EXPECT_TRUE(dialog->shows("preferences:quickUnlock"));
    EXPECT_EQ(dialog->text("preferences:quickUnlockRowDetail"),
              "A locked database then opens with the password you log in with, until the time below passes. While "
              "it is locked, its key stays in memory, protected by the system: weaker than a lock without it.");
    EXPECT_FALSE(dialog->find("preferences:quickUnlockAfter")->isEnabled());

    ASSERT_TRUE(dialog->click("preferences:quickUnlock"));
    EXPECT_TRUE(preferences->quickUnlock());
    dialog->layout();
    EXPECT_TRUE(dialog->find("preferences:quickUnlockAfter")->isEnabled());
    EXPECT_EQ(dialog->text("preferences:quickUnlockAfter"), "1 day");
    ASSERT_TRUE(dialog->click("preferences:quickUnlockAfter"));
    ASSERT_TRUE(dialog->choosePopupItem("1 hour"));
    EXPECT_EQ(preferences->quickUnlockMinutes(), 60);

    // Turned on after the unlock with the password, it counts from there.
    session->lock();
    TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20));
    EXPECT_TRUE(session->canQuickUnlock());
    elapsed.now += std::chrono::hours(1);
    EXPECT_FALSE(session->canQuickUnlock());
    ASSERT_TRUE(sessionTimers.at(4).fire());

    // Off again forgets.
    ASSERT_TRUE(session->unlock(app::Credentials(std::string(kPassword), {})));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    session->lock();
    TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20));
    ASSERT_TRUE(keptKeys->holdsSecret());
    dialog->layout();
    scrollTo(*dialog, "page:general", "preferences:quickUnlockAfter");
    ASSERT_TRUE(dialog->click("preferences:quickUnlock"));
    EXPECT_FALSE(preferences->quickUnlock());
    EXPECT_FALSE(keptKeys->holdsSecret());
    dialog->layout();
    EXPECT_FALSE(dialog->find("preferences:quickUnlockAfter")->isEnabled());
}

TEST_F(QuickUnlockShellTest, SettingsSayWhyItIsNotAvailable)
{
    preferences->setQuickUnlock(true);
    authorizer->available = false;
    startUnlocked();
    std::unique_ptr<TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    scrollTo(*dialog, "page:general", "preferences:quickUnlockAfter");
    EXPECT_FALSE(dialog->find("preferences:quickUnlock")->isEnabled());
    EXPECT_FALSE(dialog->find("preferences:quickUnlockAfter")->isEnabled());
    EXPECT_EQ(dialog->text("preferences:quickUnlockRowDetail"),
              "Not available: the system’s authentication service isn’t running.");

    // The service starting is seen at once.
    authorizer->setAvailable(true);
    dialog->layout();
    EXPECT_TRUE(dialog->find("preferences:quickUnlock")->isEnabled());
    EXPECT_TRUE(dialog->find("preferences:quickUnlockAfter")->isEnabled());
    // The choice made before was kept.
    EXPECT_TRUE(preferences->quickUnlock());
}

TEST_F(QuickUnlockShellTest, RulesThatAskNobodyMakeItUnavailableAndSettingsSayWhy)
{
    authorizer->policy = app::AuthorizationPolicy::AsksNobody;
    preferences->setQuickUnlock(true);
    startUnlocked();
    session->lock();
    TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20));
    driver().layout();
    EXPECT_EQ(keptKeys->kept, 0);
    EXPECT_TRUE(showsPasswordForm());

    std::unique_ptr<TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    scrollTo(*dialog, "page:general", "preferences:quickUnlockAfter");
    EXPECT_FALSE(dialog->find("preferences:quickUnlock")->isEnabled());
    EXPECT_EQ(dialog->text("preferences:quickUnlockRowDetail"),
              "This system’s rules would unlock without asking for your password.");
}

TEST_F(QuickUnlockShellTest, ARuleChangedSinceIsCaughtAtUnlock)
{
    startLockedWithKeptKey();
    authorizer->policy = app::AuthorizationPolicy::AsksNobody;
    ASSERT_TRUE(driver().click("unlock:quick"));
    driver().layout();
    EXPECT_EQ(authorizer->asked, 0);
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_FALSE(keptKeys->holdsSecret());
    EXPECT_TRUE(showsPasswordForm());
    EXPECT_EQ(driver().text("unlock:error"), "This system’s rules would unlock without asking for your password.");
}

TEST_F(QuickUnlockShellTest, SettingsWarnWhereOtherProgramsMayReadMemory)
{
    startUnlocked();
    std::unique_ptr<TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    EXPECT_FALSE(dialog->shows("preferences:memoryNote"));
    dialog.reset();
    shell.reset();

    memoryReadableByOthers = true;
    start();
    dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    scrollTo(*dialog, "page:general", "preferences:memoryNote");
    EXPECT_TRUE(dialog->shows("preferences:memoryNote"));
    EXPECT_EQ(dialog->text("preferences:memoryNote"),
              "On this system, other programs you run can read this app’s memory, and with it an unlocked database.");
}

TEST_F(QuickUnlockShellTest, WithoutAKeyringSettingsSaySo)
{
    keptKeys->available = false;
    startUnlocked();
    std::unique_ptr<TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    scrollTo(*dialog, "page:general", "preferences:quickUnlockAfter");
    EXPECT_FALSE(dialog->find("preferences:quickUnlock")->isEnabled());
    EXPECT_EQ(dialog->text("preferences:quickUnlockRowDetail"),
              "Not available: this system has no safe place to keep the key while the database is locked.");
}

TEST_F(QuickUnlockShellTest, AnotherDatabaseFromSettingsForgets)
{
    startLockedWithKeptKey();
    const std::string other = scratch.file("other.kdbx");
    writeSampleDatabase(other);
    preferences->setDatabasePath(other);
    EXPECT_FALSE(keptKeys->holdsSecret());
    driver().layout();
    EXPECT_TRUE(showsPasswordForm());
}

TEST_F(QuickUnlockShellTest, QuittingForgets)
{
    startLockedWithKeptKey();
    window().quitRequested.emit();
    ASSERT_TRUE(TestDriver::waitFor([this] { return exits == 1; }, std::chrono::seconds(20)));
    EXPECT_FALSE(keptKeys->holdsSecret());
}
