// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "browser/entry_access.h"
#include "browser/entry_fields.h"
#include "browser/manifest.h"
#include "browser/protocol.h"
#include "shell/browserintegration.h"
#include "shell/browserprompter.h"
#include "shell/settingscontroller.h"
#include "ui/browserprompt.h"
#include "ui/preferencesdialog.h"
#include "ui/quickaccess.h"

#include "../browser/browser_peer.h"
#include "../browser/browser_support.h"

#include "base/event_loop.h"
#include "ui/application.h"
#include "ui/keys.h"
#include "ui/window.h"

#include <filesystem>
#include <sys/stat.h>

using namespace passwords;
using namespace passwords::shell::test;
using browser::test::Peer;
using browser::test::TestClient;
using browser::test::Value;
using browser::protocol::Error;
using cutefish::ui::TestDriver;
namespace actions = browser::protocol::actions;
namespace key = cutefish::ui::key;

namespace {

void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

// The whole application with its browser integration on, a browser's
// extension talking to it through the real socket, and the user answering
// its prompts in their windows.
class BrowserBridgeTest : public ShellTest
{
protected:
    void SetUp() override
    {
        ::mkdir(scratch.file("run").c_str(), 0700);
        browserOptions.available = true;
        browserOptions.socketPath = scratch.file("run/browser.socket");
        browserOptions.home = scratch.file("home");
        browserOptions.hostPath = scratch.file("host");
        // A list of public suffixes of its own: sites match by registrable domain.
        browserOptions.publicSuffixListPath = scratch.file("suffixes.dat");
        app::test::writeRaw(browserOptions.publicSuffixListPath, "com\nnet\norg\n");
        writeDatabase(databasePath, {{"", {{"Example", "alice", "pw", "https://example.com", {}, {}},
                                           {"Other", "carol", "other pw", "https://other.org", {}, {}}}}});
        preferences->setDatabasePath(databasePath);
        preferences->setBrowserIntegration(true);
        start();
        unlockWith(kPassword);
        ASSERT_EQ(session->state(), app::State::Unlocked);
        ASSERT_TRUE(shell->browserIntegration().isListening()) << shell->browserIntegration().errorText();
        peer = std::make_unique<Peer>(browser::test::connectTo(browserOptions.socketPath));
        ASSERT_TRUE(peer->isValid());
    }

    cutefish::base::EventLoop& loop() { return cutefish::ui::Application::instance()->loop(); }

    std::optional<Value> exchange(const Value& message)
    {
        peer->send(message);
        return peer->receive(loop());
    }

    // Sends without waiting, for a request that asks the user first.
    void send(const Value& message) { peer->send(message); }
    std::optional<Value> receive() { return peer->receive(loop()); }

    // The prompt waiting, once it shows, with a driver on its window.
    ui::PromptDialog* waitForPrompt()
    {
        TestDriver::waitFor([this] {
            peer->pump();
            return !shell->prompter().prompts().empty();
        });
        const std::vector<ui::PromptDialog*> prompts = shell->prompter().prompts();
        if (prompts.empty() || !prompts.front()->window())
            return nullptr;
        prompt = std::make_unique<TestDriver>(*prompts.front()->window(), reportFailure);
        prompt->setKeyboardFocus(true);
        prompt->setActive(true);
        prompt->layout();
        return prompts.front();
    }

    void exchangeKeys()
    {
        const std::optional<Value> keys = exchange(client.changePublicKeys());
        ASSERT_TRUE(keys && client.acceptKeys(*keys));
    }

    // Pairs the extension, the user accepting the proposed name.
    void associate()
    {
        exchangeKeys();
        Value inner = Value::object();
        inner.insert("key", browser::envelope::toBase64(client.keys.publicKey));
        inner.insert("idKey", browser::envelope::toBase64(client.idKeys.publicKey));
        send(client.request(actions::Associate, inner));
        ui::PromptDialog* dialog = waitForPrompt();
        ASSERT_NE(dialog, nullptr);
        EXPECT_EQ(dialog->content().title, "Connect Browser");
        EXPECT_EQ(prompt->text("prompt:name"), "Browser");
        EXPECT_TRUE(prompt->click("prompt:confirm"));
        const std::optional<Value> reply = receive();
        ASSERT_TRUE(reply);
        const std::optional<Value> answer = client.open(*reply);
        ASSERT_TRUE(answer) << reply->serialize();
        EXPECT_EQ((*answer)["id"].toString(), "Browser");
    }

    Value loginRequest(const std::string& url)
    {
        Value inner = Value::object();
        inner.insert("url", url);
        inner.insert("keys", client.keysMember("Browser"));
        return client.request(actions::GetLogins, inner);
    }

    Value registration()
    {
        Value inner = Value::object();
        inner.insert("keys", client.keysMember("Browser"));
        inner.insert("origin", "https://www.example.com");
        inner.insert("publicKey", *Value::parse(R"({"challenge":"dGhpcyBpcyBhIGNoYWxsZW5nZSE",
            "rp":{"id":"example.com","name":"Example"},
            "user":{"id":"dXNlci0xMjM","name":"alice","displayName":"Alice"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}]})"));
        return client.request(actions::PasskeysRegister, inner);
    }

    Value assertion()
    {
        Value inner = Value::object();
        inner.insert("keys", client.keysMember("Browser"));
        inner.insert("origin", "https://www.example.com");
        inner.insert("publicKey", *Value::parse(R"({"challenge":"YW5vdGhlciBjaGFsbGVuZ2U","rpId":"example.com"})"));
        return client.request(actions::PasskeysGet, inner);
    }

    bool promptsGone()
    {
        return TestDriver::waitFor([this] { return shell->prompter().prompts().empty(); });
    }

    TestClient client{"extension"};
    std::unique_ptr<Peer> peer;
    std::unique_ptr<TestDriver> prompt;
};

} // namespace

TEST_F(BrowserBridgeTest, PairsAllowsRemembersAndSaves)
{
    associate();

    // A site's logins: the user allows the one and remembers it.
    send(loginRequest("https://example.com/login"));
    ui::PromptDialog* dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_TRUE(shell->quickAccess().hasAttention());
    EXPECT_EQ(prompt->text("prompt:site"), "example.com");
    EXPECT_TRUE(prompt->shows("prompt:choice:0"));
    EXPECT_FALSE(prompt->shows("prompt:choice:1"));
    // Never a secret in the prompt.
    for (const std::string& text : prompt->texts("prompt"))
        EXPECT_EQ(text.find("pw"), std::string::npos) << text;
    EXPECT_TRUE(prompt->click("prompt:remember"));
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    std::optional<Value> logins = client.open(*reply);
    ASSERT_TRUE(logins) << reply->serialize();
    ASSERT_EQ((*logins)["entries"].size(), 1u);
    EXPECT_EQ((*logins)["entries"][0]["login"].toString(), "alice");
    EXPECT_EQ((*logins)["entries"][0]["password"].toString(), "pw");
    EXPECT_TRUE(promptsGone());
    EXPECT_FALSE(shell->quickAccess().hasAttention());
    const model::Entry* example = session->findEntry(uuidOf("Example"));
    ASSERT_TRUE(example && browser::sitePermissions(*example));
    EXPECT_EQ(browser::sitePermissions(*example)->allowed, (std::vector<std::string>{"example.com"}));

    // Remembered: no question the second time.
    reply = exchange(loginRequest("https://example.com/login"));
    ASSERT_TRUE(reply);
    ASSERT_TRUE(client.open(*reply)) << reply->serialize();
    EXPECT_TRUE(shell->prompter().prompts().empty());

    // A new login, saved after the user agrees.
    Value save = Value::object();
    save.insert("url", "https://shop.example.net/signup");
    save.insert("login", "bob");
    save.insert("password", "new-secret");
    save.insert("keys", client.keysMember("Browser"));
    send(client.request(actions::SetLogin, save));
    dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->content().title, "Save Password");
    EXPECT_EQ(prompt->text("prompt:site"), "example.net");
    EXPECT_EQ(prompt->text("prompt:host"), "shop.example.net");
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    reply = receive();
    ASSERT_TRUE(reply);
    ASSERT_TRUE(client.open(*reply)) << reply->serialize();
    EXPECT_FALSE(uuidOf("shop.example.net").isNull());
}

TEST_F(BrowserBridgeTest, DenyingAndWithdrawingReleaseNothing)
{
    associate();

    // Escape denies.
    send(loginRequest("https://other.org/"));
    ASSERT_NE(waitForPrompt(), nullptr);
    EXPECT_EQ(prompt->text("prompt:cancel"), "Deny");
    prompt->typeKey(key::Escape);
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound)) << reply->serialize();
    EXPECT_TRUE(promptsGone());

    // So does the window's close button.
    send(loginRequest("https://other.org/"));
    ui::PromptDialog* dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    dialog->window()->onCloseRequested();
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound));
    EXPECT_TRUE(promptsGone());

    // Unchecking every entry leaves nothing to allow.
    send(loginRequest("https://other.org/"));
    ASSERT_NE(waitForPrompt(), nullptr);
    EXPECT_TRUE(prompt->click("prompt:choice:0"));
    prompt->layout();
    EXPECT_TRUE(prompt->click("prompt:choice:0"));
    EXPECT_TRUE(prompt->click("prompt:cancel"));
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound));
    EXPECT_TRUE(promptsGone());

    // The browser going away withdraws its question, and the prompt closes.
    send(loginRequest("https://other.org/"));
    dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    peer->close();
    EXPECT_TRUE(promptsGone());
    const model::Entry* other = session->findEntry(uuidOf("Other"));
    ASSERT_TRUE(other);
    EXPECT_FALSE(browser::sitePermissions(*other));
}

TEST_F(BrowserBridgeTest, RegistersAndUsesAPasskey)
{
    associate();

    send(registration());
    ui::PromptDialog* dialog = waitForPrompt();
    if (!dialog) {
        const std::optional<Value> early = peer->take();
        const std::optional<Value> opened = early ? client.open(*early) : std::nullopt;
        FAIL() << (opened ? opened->serialize() : std::string("no reply"));
    }
    EXPECT_EQ(dialog->content().title, "Save Passkey");
    EXPECT_EQ(prompt->text("prompt:site"), "example.com");
    EXPECT_EQ(prompt->text("prompt:host"), "www.example.com");
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    std::optional<Value> registered = client.open(*reply);
    ASSERT_TRUE(registered) << reply->serialize();
    const std::string credential = (*registered)["response"]["id"].toString();
    ASSERT_FALSE(credential.empty()) << registered->serialize();

    // The window counts it and lists it.
    driver().layout();
    EXPECT_EQ(driver().text("sidebar:count:passkeys"), "1");

    // Signing in: the user picks it.
    send(assertion());
    dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->content().title, "Sign In with Passkey");
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    reply = receive();
    ASSERT_TRUE(reply);
    std::optional<Value> used = client.open(*reply);
    ASSERT_TRUE(used) << reply->serialize();
    EXPECT_EQ((*used)["response"]["id"].toString(), credential);

    // Declined: cancelled for the page.
    send(assertion());
    ASSERT_NE(waitForPrompt(), nullptr);
    prompt->typeKey(key::Escape);
    reply = receive();
    ASSERT_TRUE(reply);
    used = client.open(*reply);
    ASSERT_TRUE(used) << reply->serialize();
    EXPECT_EQ((*used)["response"]["errorCode"].toInt(), int(Error::PasskeysRequestCanceled));

    // Declining a registration stores nothing.
    const size_t before = session->search({}, {}).size();
    send(registration());
    ASSERT_NE(waitForPrompt(), nullptr);
    EXPECT_TRUE(prompt->click("prompt:cancel"));
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(session->search({}, {}).size(), before);
}

TEST_F(BrowserBridgeTest, LockingPushesAndTheUserUnlocksFromTheBrowser)
{
    associate();

    session->lock();
    std::optional<Value> pushed = receive();
    ASSERT_TRUE(pushed);
    EXPECT_EQ((*pushed)["action"].toString(), "database-locked");

    // The window is elsewhere: the unlock form comes in a window of its own.
    driver().setActive(false);
    Value hash = client.request(actions::GetDatabaseHash);
    hash.insert("triggerUnlock", "true");
    std::optional<Value> reply = exchange(hash);
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    ASSERT_TRUE(TestDriver::waitFor([this] { return shell->quickAccess().isOpen(); }));
    cutefish::ui::Window* popup = shell->quickAccess().window();
    ASSERT_NE(popup, nullptr);
    EXPECT_FALSE(popup->isPopup());
    TestDriver quick(*popup, reportFailure);
    quick.setKeyboardFocus(true);
    quick.setActive(true);
    quick.layout();
    ASSERT_TRUE(quick.shows("quick:password"));
    quick.focus("quick:password");
    quick.typeText(kPassword);
    quick.typeKey(key::Return);
    ASSERT_TRUE(waitForState(app::State::Unlocked));

    pushed = receive();
    ASSERT_TRUE(pushed);
    EXPECT_EQ((*pushed)["action"].toString(), "database-unlocked");

    // The pairing is in the database, so the extension's test passes again.
    Value test = Value::object();
    test.insert("id", "Browser");
    test.insert("key", browser::envelope::toBase64(client.idKeys.publicKey));
    reply = exchange(client.request(actions::TestAssociate, test));
    ASSERT_TRUE(reply);
    ASSERT_TRUE(client.open(*reply)) << reply->serialize();
}

TEST_F(BrowserBridgeTest, TurningItOffStopsListening)
{
    preferences->setBrowserIntegration(false);
    EXPECT_FALSE(shell->browserIntegration().isListening());
    EXPECT_TRUE(peer->closedByOtherEnd(loop()));
    struct stat info{};
    EXPECT_NE(::stat(browserOptions.socketPath.c_str(), &info), 0);
    preferences->setBrowserIntegration(true);
    EXPECT_TRUE(shell->browserIntegration().isListening());
}

TEST_F(BrowserBridgeTest, PromptsShowWithTheWindowClosed)
{
    associate();
    shell->closeWindow();
    TestDriver::waitFor([this] { return shell->window() == nullptr; });
    ASSERT_EQ(shell->window(), nullptr);

    send(loginRequest("https://example.com/"));
    ui::PromptDialog* dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_FALSE(dialog->window()->isPopup());
    EXPECT_TRUE(shell->quickAccess().hasAttention());
    // Pushed behind, it comes back in front from the menu bar.
    shell->quickAccess().attentionRequested.emit();
    ASSERT_EQ(shell->prompter().prompts().size(), 1u);
    ASSERT_NE(shell->prompter().prompts().front()->window(), nullptr);
    dialog = waitForPrompt();
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    const std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    ASSERT_TRUE(client.open(*reply)) << reply->serialize();
}

TEST_F(BrowserBridgeTest, SettingsConnectsTheBrowsersFound)
{
    const std::string config = browserOptions.home + "/.config";
    std::filesystem::create_directories(config + "/vivaldi");
    std::filesystem::create_directories(config + "/chromium/NativeMessagingHosts");
    // Another program answers this one already.
    const std::string taken = config + "/chromium/NativeMessagingHosts/" + browser::manifestFileName();
    app::test::writeRaw(taken, R"({"name":"x","path":"/usr/bin/another-program","type":"stdio"})");

    shell->settings()->open();
    std::unique_ptr<TestDriver> settings = dialogDriver();
    ASSERT_NE(settings, nullptr);
    EXPECT_TRUE(settings->shows("preferences:browserIntegration"));
    EXPECT_TRUE(settings->shows("preferences:browser:vivaldi"));
    EXPECT_TRUE(settings->shows("preferences:browser:chromium"));
    // One family shares a manifest directory that need not exist yet; the
    // others show only when their own directory does.
    EXPECT_TRUE(settings->shows("preferences:browser:mozilla"));
    EXPECT_FALSE(settings->shows("preferences:browser:brave"));
    EXPECT_NE(settings->text("preferences:browserNote").find(browser::extensionDisplayName()), std::string::npos);

    // Connecting writes the manifest naming the host, and remembers it.
    EXPECT_TRUE(settings->click("preferences:browser:vivaldi"));
    const std::string ours = config + "/vivaldi/NativeMessagingHosts/" + browser::manifestFileName();
    EXPECT_EQ(browser::manifestHostPath(config + "/vivaldi/NativeMessagingHosts"), browserOptions.hostPath);
    EXPECT_EQ(preferences->browserManifests(), std::vector<std::string>{"vivaldi"});

    // Another program's needs the user's word, and Cancel leaves it.
    EXPECT_TRUE(settings->click("preferences:browser:chromium"));
    cutefish::ui::Window* confirmation = settings->dialog();
    ASSERT_NE(confirmation, nullptr);
    TestDriver alert(*confirmation, reportFailure);
    alert.layout();
    EXPECT_TRUE(alert.clickText("Cancel"));
    EXPECT_EQ(app::test::contents(taken).find("another-program") != std::string::npos, true);

    // Disconnecting removes ours only.
    settings = dialogDriver();
    ASSERT_NE(settings, nullptr);
    EXPECT_TRUE(TestDriver::waitFor([&settings] { return settings->dialog() == nullptr; }));
    settings->layout();
    EXPECT_TRUE(settings->click("preferences:browser:vivaldi"));
    EXPECT_FALSE(std::filesystem::exists(ours));
    EXPECT_TRUE(preferences->browserManifests().empty());
    EXPECT_NE(app::test::contents(taken).find("another-program"), std::string::npos);
}
