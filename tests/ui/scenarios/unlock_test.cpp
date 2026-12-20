// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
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
    EXPECT_EQ(scenario.driver.text("unlock:path"), "Enter the password for “Household” to unlock.");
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
    EXPECT_EQ(scenario.driver.text("unlock:path"), "Enter the password for “household.kdbx” to unlock.");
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
    scenario.driver.click("unlock:other");
    EXPECT_EQ(other, 1);
}
