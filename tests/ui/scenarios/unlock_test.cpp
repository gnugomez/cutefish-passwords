// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "ui/hardwarekeydialog.h"
#include "ui/unlockview.h"

#include "ui/keys.h"
#include "ui/text_field.h"

using namespace cutefish::ui;
using namespace passwords::ui;

namespace {

struct UnlockScenario : Scenario
{
    UnlockScenario()
    {
        unlock().setDatabase("Household", "/srv/vaults/household.kdbx");
        window.showContent(PasswordsWindow::Content::Unlock);
        driver.layout();
        subscription = unlock().unlockRequested.connect([this](std::string password, std::string keyFile) {
            requests.emplace_back(password, keyFile);
        });
    }

    UnlockView& unlock() { return window.unlockView(); }

    std::vector<std::pair<std::string, std::string>> requests;
    cutefish::base::Subscription subscription;
};

} // namespace

TEST(UnlockScenario, ShowsTheDatabase)
{
    UnlockScenario scenario;
    EXPECT_EQ(scenario.driver.text("unlock:name"), "Passwords Is Locked");
    EXPECT_TRUE(scenario.driver.shows("unlock:icon"));
    EXPECT_TRUE(scenario.driver.shows("unlock:badge"));
    EXPECT_EQ(scenario.driver.find("unlock:path")->toolTip(), "/srv/vaults/household.kdbx");
    // Only the password and Unlock; the rest behind More Options.
    EXPECT_TRUE(scenario.driver.shows("unlock:moreOptions"));
    for (const char* name : {"unlock:keyFile", "unlock:hardwareKey", "unlock:other", "unlock:quick",
                             "unlock:usePassword"})
        EXPECT_FALSE(scenario.driver.shows(name)) << name;
    EXPECT_EQ(scenario.driver.text("unlock:path"), "Enter the password for “Household” to continue.");
    EXPECT_TRUE(scenario.driver.hasFocus("unlock:password"));
    EXPECT_FALSE(scenario.driver.shows("unlock:error"));
    EXPECT_FALSE(scenario.driver.shows("unlock:busy"));
    EXPECT_EQ(scenario.unlock().passwordField()->echoMode(), TextField::EchoMode::Password);
}

TEST(UnlockScenario, NameFallsBackToTheFile)
{
    UnlockScenario scenario;
    scenario.unlock().setDatabase("", "/srv/vaults/household.kdbx");
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("unlock:path"), "Enter the password for “household.kdbx” to continue.");
}

TEST(UnlockScenario, ReturnUnlocks)
{
    UnlockScenario scenario;
    scenario.driver.typeKey(key::Return);
    EXPECT_TRUE(scenario.requests.empty());
    scenario.driver.typeText("hunter2");
    scenario.driver.typeKey(key::Return);
    ASSERT_EQ(scenario.requests.size(), 1u);
    EXPECT_EQ(scenario.requests[0].first, "hunter2");
    EXPECT_EQ(scenario.requests[0].second, "");
}

TEST(UnlockScenario, ButtonUnlocks)
{
    UnlockScenario scenario;
    scenario.driver.typeText("pw");
    scenario.driver.click("unlock:submit");
    ASSERT_EQ(scenario.requests.size(), 1u);
    EXPECT_EQ(scenario.requests[0].first, "pw");
}

TEST(UnlockScenario, KeyFile)
{
    UnlockScenario scenario;
    int choose = 0;
    auto subscription = scenario.unlock().chooseKeyFileRequested.connect([&] { ++choose; });
    EXPECT_FALSE(scenario.driver.shows("unlock:keyFile"));
    ASSERT_TRUE(scenario.driver.click("unlock:moreOptions"));
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:moreOptions"));
    EXPECT_TRUE(scenario.driver.shows("unlock:keyFile"));
    EXPECT_FALSE(scenario.driver.shows("unlock:keyFileName"));
    scenario.driver.click("unlock:keyFile");
    EXPECT_EQ(choose, 1);

    scenario.unlock().setKeyFile("/media/stick/household.keyx");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:keyFile"));
    EXPECT_TRUE(scenario.driver.shows("unlock:keyFileName"));
    EXPECT_EQ(scenario.driver.text("unlock:keyFileName"), "Key file: household.keyx");

    // A key file alone is enough.
    scenario.driver.focus("unlock:password");
    scenario.driver.typeKey(key::Return);
    ASSERT_EQ(scenario.requests.size(), 1u);
    EXPECT_EQ(scenario.requests[0].second, "/media/stick/household.keyx");

    scenario.driver.click("unlock:clearKeyFile");
    EXPECT_EQ(scenario.unlock().keyFile(), "");
    EXPECT_TRUE(scenario.driver.shows("unlock:keyFile"));
}

TEST(UnlockScenario, BusyDisablesTheForm)
{
    UnlockScenario scenario;
    scenario.driver.typeText("pw");
    scenario.unlock().setBusy(true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("unlock:busy"));
    EXPECT_FALSE(scenario.unlock().passwordField()->isEnabled());
    EXPECT_EQ(scenario.driver.text("unlock:submit"), "Unlocking…");
    scenario.driver.typeKey(key::Return);
    scenario.driver.click("unlock:submit");
    EXPECT_TRUE(scenario.requests.empty());

    scenario.unlock().setBusy(false);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:busy"));
    EXPECT_TRUE(scenario.unlock().passwordField()->isEnabled());
}

TEST(UnlockScenario, ErrorClearsAndRefocuses)
{
    UnlockScenario scenario;
    scenario.driver.typeText("wrong");
    scenario.unlock().setBusy(true);
    scenario.unlock().showError("Wrong password or key file");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.unlock().isBusy());
    EXPECT_TRUE(scenario.driver.shows("unlock:error"));
    EXPECT_EQ(scenario.driver.text("unlock:error"), "Wrong password or key file");
    EXPECT_EQ(scenario.unlock().passwordField()->text(), "");
    EXPECT_TRUE(scenario.driver.hasFocus("unlock:password"));

    scenario.unlock().setBusy(true);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:error"));

    scenario.unlock().reset();
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:error"));
    EXPECT_FALSE(scenario.driver.shows("unlock:busy"));
}

TEST(UnlockScenario, OpenAnother)
{
    UnlockScenario scenario;
    int other = 0;
    auto subscription = scenario.unlock().openOtherRequested.connect([&] { ++other; });
    scenario.driver.click("unlock:moreOptions");
    scenario.driver.layout();
    scenario.driver.click("unlock:other");
    EXPECT_EQ(other, 1);
}

TEST(UnlockScenario, HardwareKeyLineAndChoice)
{
    UnlockScenario scenario;
    int chosen = 0;
    auto subscription = scenario.unlock().chooseHardwareKeyRequested.connect([&chosen] { ++chosen; });
    // Without hardware keys in this build nothing is offered.
    EXPECT_FALSE(scenario.driver.shows("unlock:hardwareKey"));
    scenario.unlock().setHardwareKeysAvailable(true);
    scenario.unlock().showMoreOptions();
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.click("unlock:hardwareKey"));
    EXPECT_EQ(chosen, 1);

    scenario.unlock().setHardwareKey(passwords::hardware::KeySlot{42, 2}, "Key 42, slot 2");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:hardwareKey"));
    EXPECT_EQ(scenario.driver.text("unlock:hardwareKeyName"), "Hardware key: Key 42, slot 2");
    EXPECT_TRUE(scenario.driver.click("unlock:clearHardwareKey"));
    scenario.driver.layout();
    EXPECT_FALSE(scenario.unlock().hardwareKey());
    EXPECT_TRUE(scenario.driver.shows("unlock:hardwareKey"));
}

TEST(UnlockScenario, ANoticeKeepsThePassword)
{
    UnlockScenario scenario;
    scenario.driver.typeText("hunter2");
    scenario.unlock().setBusy(true);
    scenario.unlock().showNotice("Insert your hardware key.", "Unlocking goes on as soon as the key is plugged in.");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.unlock().isBusy());
    EXPECT_EQ(scenario.driver.text("unlock:error"), "Insert your hardware key.");
    EXPECT_TRUE(scenario.driver.shows("unlock:hint"));
    EXPECT_EQ(scenario.unlock().passwordField()->text(), "hunter2");
    EXPECT_TRUE(scenario.driver.hasFocus("unlock:password"));

    // A real error afterwards clears it as before.
    scenario.unlock().showError("The password is not correct.");
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("unlock:error"), "The password is not correct.");
    EXPECT_EQ(scenario.unlock().passwordField()->text(), "");
}

TEST(UnlockScenario, WaitingForATouchOffersCancel)
{
    UnlockScenario scenario;
    int cancels = 0;
    auto subscription = scenario.unlock().cancelTouchRequested.connect([&cancels] { ++cancels; });
    scenario.driver.typeText("hunter2");
    scenario.driver.typeKey(key::Return);
    scenario.unlock().setBusy(true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("unlock:busy"));
    EXPECT_FALSE(scenario.driver.shows("unlock:cancelTouch"));

    scenario.unlock().setWaitingForTouch(true);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:busy"));
    EXPECT_EQ(scenario.driver.text("unlock:error"), "Touch your hardware key.");
    EXPECT_TRUE(scenario.driver.click("unlock:cancelTouch"));
    EXPECT_EQ(cancels, 1);

    scenario.unlock().setWaitingForTouch(false);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("unlock:busy"));
    EXPECT_FALSE(scenario.driver.shows("unlock:error"));
    scenario.unlock().setBusy(false);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:cancelTouch"));
}

TEST(HardwareKeyDialogScenario, OffersTheKeysPluggedInAndSaysWhenThereAreNone)
{
    UnlockScenario scenario;
    HardwareKeyDialog::Options options;
    options.title = "Add a Hardware Key";
    options.message = "Choose a key.";
    options.confirmText = "Add Key";
    options.warning = "Set up a second key.";
    HardwareKeyDialog dialog(&scenario.window.window(), options);
    std::vector<passwords::hardware::KeySlot> accepted;
    auto subscription = dialog.accepted.connect([&accepted](passwords::hardware::KeySlot key) { accepted.push_back(key); });
    dialog.setSearching(true);
    dialog.show();
    ASSERT_NE(dialog.window(), nullptr);
    TestDriver keys(*dialog.window(), [](const std::string& message) { ADD_FAILURE() << message; });
    keys.layout();
    EXPECT_EQ(keys.text("hardwareKey:none"), "Looking for hardware keys…");
    EXPECT_FALSE(keys.shows("hardwareKey:remove"));
    EXPECT_TRUE(keys.shows("hardwareKey:warning"));

    dialog.setChoices({});
    keys.layout();
    EXPECT_NE(keys.text("hardwareKey:none").find("management tool"), std::string::npos);
    EXPECT_TRUE(keys.click("hardwareKey:confirm"));
    EXPECT_TRUE(accepted.empty());

    dialog.setChoices({{{1, 1}, "Key 1, slot 1"}, {{2, 2}, "Key 2, slot 2 (touch)"}});
    keys.layout();
    EXPECT_TRUE(keys.shows("hardwareKey:choice"));
    EXPECT_FALSE(keys.shows("hardwareKey:none"));
    EXPECT_TRUE(keys.click("hardwareKey:confirm"));
    EXPECT_EQ(accepted, (std::vector<passwords::hardware::KeySlot>{{1, 1}}));
    EXPECT_FALSE(dialog.isOpen());
}

TEST(UnlockScenario, TheSystemsPasswordInTheFormsPlace)
{
    UnlockScenario scenario;
    int quick = 0;
    int instead = 0;
    auto asked = scenario.unlock().quickUnlockRequested.connect([&] { ++quick; });
    auto declined = scenario.unlock().passwordInsteadRequested.connect([&] { ++instead; });
    scenario.unlock().setHardwareKeysAvailable(true);
    scenario.unlock().setQuickUnlock(true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.unlock().isQuickUnlockShown());
    EXPECT_EQ(scenario.driver.text("unlock:path"), "Unlock “Household” with your system password to continue.");
    EXPECT_FALSE(scenario.driver.shows("unlock:password"));
    EXPECT_FALSE(scenario.driver.shows("unlock:hardwareKey"));
    EXPECT_EQ(scenario.driver.text("unlock:quick"), "Unlock…");
    EXPECT_EQ(scenario.driver.text("unlock:usePassword"), "Use Password Instead");
    // Nothing else.
    for (const char* name : {"unlock:moreOptions", "unlock:keyFile", "unlock:other", "unlock:submit"})
        EXPECT_FALSE(scenario.driver.shows(name)) << name;

    ASSERT_TRUE(scenario.driver.click("unlock:quick"));
    EXPECT_EQ(quick, 1);
    // While the system asks: Unlock waits, the way back stays.
    scenario.unlock().setAuthorizing(true);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("unlock:quick"), "Unlocking…");
    EXPECT_FALSE(scenario.driver.find("unlock:quick")->isEnabled());
    EXPECT_TRUE(scenario.driver.find("unlock:usePassword")->isEnabled());

    ASSERT_TRUE(scenario.driver.click("unlock:usePassword"));
    scenario.driver.layout();
    EXPECT_EQ(instead, 1);
    EXPECT_FALSE(scenario.unlock().isQuickUnlockShown());
    EXPECT_TRUE(scenario.driver.shows("unlock:password"));
    EXPECT_TRUE(scenario.driver.hasFocus("unlock:password"));
    EXPECT_FALSE(scenario.driver.shows("unlock:hardwareKey"));
    EXPECT_TRUE(scenario.driver.shows("unlock:moreOptions"));
    EXPECT_EQ(scenario.driver.text("unlock:path"), "Enter the password for “Household” to continue.");
    scenario.driver.typeText("pw");
    scenario.driver.typeKey(key::Return);
    ASSERT_EQ(scenario.requests.size(), 1u);
    EXPECT_EQ(scenario.requests[0].first, "pw");
}

TEST(UnlockScenario, ReturnAsksTheSystem)
{
    UnlockScenario scenario;
    int quick = 0;
    auto asked = scenario.unlock().quickUnlockRequested.connect([&] { ++quick; });
    scenario.unlock().setQuickUnlock(true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.hasFocus("unlock:quick"));
    scenario.driver.typeKey(key::Return);
    EXPECT_EQ(quick, 1);
    EXPECT_TRUE(scenario.requests.empty());
}

TEST(UnlockScenario, ARememberedKeyShowsTheOptionsAtOnce)
{
    UnlockScenario scenario;
    scenario.unlock().setKeyFile("/media/stick/household.keyx");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:moreOptions"));
    EXPECT_TRUE(scenario.driver.shows("unlock:keyFileName"));
    EXPECT_TRUE(scenario.driver.shows("unlock:other"));

    scenario.unlock().setKeyFile({});
    scenario.unlock().setHardwareKeysAvailable(true);
    scenario.unlock().setHardwareKey(passwords::hardware::KeySlot{42, 2}, "Key 42, slot 2");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:moreOptions"));
    EXPECT_TRUE(scenario.driver.shows("unlock:hardwareKeyName"));
    EXPECT_TRUE(scenario.driver.shows("unlock:keyFile"));

    // Removing the last one leaves them shown until the form starts afresh.
    scenario.driver.click("unlock:clearHardwareKey");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("unlock:moreOptions"));
    scenario.unlock().reset();
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("unlock:moreOptions"));
    EXPECT_FALSE(scenario.driver.shows("unlock:keyFile"));
}

TEST(UnlockScenario, WaitingForATouchShowsTheOptions)
{
    UnlockScenario scenario;
    scenario.driver.typeText("hunter2");
    scenario.unlock().setBusy(true);
    scenario.unlock().setWaitingForTouch(true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.unlock().areOptionsShown());
    EXPECT_FALSE(scenario.driver.shows("unlock:moreOptions"));
    EXPECT_TRUE(scenario.driver.shows("unlock:cancelTouch"));
    EXPECT_FALSE(scenario.driver.find("unlock:other")->isEnabled());
}
