// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The keyring and the browser integration on at once: what a program with
// keyring access writes never reaches the browser.

#include "browser_bridge_fixture.h"

#include "shell/keyring.h"

#include "../secrets/support.h"

#include "base/dbus.h"

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using browser::protocol::Error;

namespace {

class KeyringBrowserTest : public BrowserBridgeTest
{
protected:
    void SetUp() override
    {
        const std::string problem = secrets::test::privateBusProblem();
        ASSERT_TRUE(problem.empty()) << problem;
        bus = cutefish::base::dbus::Connection::open(cutefish::base::dbus::Connection::Bus::Session, &loop());
        ASSERT_TRUE(bus);
        keyringOptions.available = true;
        keyringOptions.bus = bus.get();
        keyringOptions.dataHome = scratch.file("data");
        keyringOptions.executable = scratch.file("bin/cutefish-passwords");
        keyringOptions.loginConfigDirectory = scratch.file("pam");
        preferences->setKeyring(true);
        BrowserBridgeTest::SetUp();
    }

    void TearDown() override
    {
        prompt.reset();
        peer.reset();
        shell.reset();
    }

    std::unique_ptr<cutefish::base::dbus::Connection> bus;
};

} // namespace

TEST_F(KeyringBrowserTest, AnItemOfTheKeyringIsNeverOfferedToTheBrowser)
{
    ASSERT_TRUE(TestDriver::waitFor([this] { return shell->keyring().isServing(); }));
    // A keyring client stores an item for the site, as any program on the
    // bus may: its URL and user name are plain attributes.
    model::Group group;
    group.name = "Keyring";
    const std::optional<model::Uuid> keyring = session->addGroup(session->database().root.uuid, group);
    ASSERT_TRUE(keyring);
    model::Entry planted;
    planted.setValue(model::fields::Title, "Planted");
    planted.setValue(model::fields::UserName, "mallory");
    planted.setValue(model::fields::Password, "planted", true);
    planted.setValue(model::fields::Url, "https://example.com");
    ASSERT_TRUE(session->addEntry(*keyring, planted));
    EXPECT_EQ(shell->keyring().servedGroup(), *keyring);

    associate();
    send(loginRequest("https://example.com/login"));
    ui::PromptDialog* dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    ASSERT_EQ(dialog->content().choices.size(), 1u);
    EXPECT_EQ(dialog->content().choices[0].detail, "alice");
    prompt->typeKey(key::Escape);
    ASSERT_TRUE(receive());

    // With the keyring off, the group is a group like any other.
    preferences->setKeyring(false);
    EXPECT_TRUE(shell->keyring().servedGroup().isNull());
    send(loginRequest("https://example.com/login"));
    dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->content().choices.size(), 2u);
}
