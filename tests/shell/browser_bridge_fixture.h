// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The browser integration over the whole application: the fixture its
// tests share.
#pragma once

#include "fixture.h"

#include "browser/client.h"
#include "browser/entry_access.h"
#include "browser/entry_fields.h"
#include "browser/manifest.h"
#include "browser/protocol.h"
#include "shell/browserintegration.h"
#include "shell/browserprompter.h"
#include "shell/unlockprompt.h"
#include "shell/settingscontroller.h"
#include "ui/browserprompt.h"

#include "../browser/browser_peer.h"
#include "../browser/browser_support.h"

#include "base/event_loop.h"
#include "ui/application.h"
#include "ui/keys.h"
#include "ui/window.h"

#include <filesystem>
#include <sys/stat.h>

namespace passwords::shell::test {

using browser::test::Peer;
using browser::test::TestClient;
using browser::test::Value;
using cutefish::ui::TestDriver;
namespace actions = browser::protocol::actions;
namespace key = cutefish::ui::key;

inline void reportFailure(const std::string& message)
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
        // The test itself connects: as the host relay when `asRelay`.
        browserOptions.hostPath = asRelay ? std::filesystem::read_symlink("/proc/self/exe").string() : scratch.file("host");
        browserOptions.stateDirectory = scratch.file("state");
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

    // The prompt waiting, once it shows, with a driver on its window; past
    // its guard time unless `guarded`.
    ui::PromptDialog* waitForPrompt(bool guarded = false)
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
        if (!guarded)
            passGuard();
        prompt->layout();
        return prompts.front();
    }

    // The prompts' guard time passes.
    void passGuard() { uiTimers.fire(ui::PromptDialog::kInputGuard); }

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

    // get-databasehash as the extension sends it; with triggerUnlock from
    // a gesture in the page (the in-field icon, a fill from the menu or a
    // shortcut), without it on a page load.
    Value hashRequest(bool triggerUnlock)
    {
        Value inner = Value::object();
        inner.insert("connectedKeys", Value(Value::Array{Value("Browser")}));
        Value message = client.request(actions::GetDatabaseHash, inner);
        if (triggerUnlock)
            message.insert("triggerUnlock", "true");
        return message;
    }

    // The extension's association test: the hash, then test-associate.
    void testAssociation()
    {
        std::optional<Value> reply = exchange(hashRequest(false));
        ASSERT_TRUE(reply);
        const std::optional<Value> hash = client.open(*reply);
        ASSERT_TRUE(hash) << reply->serialize();
        EXPECT_FALSE((*hash)["hash"].toString().empty());
        Value test = Value::object();
        test.insert("id", "Browser");
        test.insert("key", browser::envelope::toBase64(client.idKeys.publicKey));
        reply = exchange(client.request(actions::TestAssociate, test));
        ASSERT_TRUE(reply);
        ASSERT_TRUE(client.open(*reply)) << reply->serialize();
    }

    // The unlock prompt a browser asked for, once it shows, with a driver.
    ui::PromptDialog* waitForUnlock()
    {
        TestDriver::waitFor([this] {
            peer->pump();
            return shell->unlockPrompt().isOpen();
        });
        ui::PromptDialog* dialog = shell->unlockPrompt().prompt();
        if (!dialog || !dialog->window())
            return nullptr;
        prompt = std::make_unique<TestDriver>(*dialog->window(), reportFailure);
        prompt->setKeyboardFocus(true);
        prompt->setActive(true);
        prompt->layout();
        return dialog;
    }

    // With a key kept: the card that names the asker comes first, with no
    // question to the system until its Unlock… is clicked, which asks.
    bool systemAsksAfterTheCard()
    {
        if (!waitForUnlock() || !shell->unlockPrompt().isQuickCard())
            return false;
        const int asked = authorizer->asked;
        EXPECT_FALSE(authorizer->isAsking());
        EXPECT_EQ(prompt->text("prompt:confirm"), "Unlock…");
        EXPECT_FALSE(prompt->shows("prompt:password"));
        // Nothing to type into, so it is guarded: Return and a click do
        // nothing until the guard time is over.
        EXPECT_TRUE(shell->unlockPrompt().prompt()->isGuarded());
        prompt->typeKey(key::Return);
        prompt->click("prompt:confirm");
        EXPECT_FALSE(authorizer->isAsking());
        EXPECT_TRUE(shell->unlockPrompt().isQuickCard());
        passGuard();
        prompt->layout();
        if (!prompt->click("prompt:confirm"))
            return false;
        // The card has closed: its window goes on the next pass.
        prompt.reset();
        return TestDriver::waitFor([this] {
            peer->pump();
            return authorizer->isAsking();
        }) && authorizer->asked == asked + 1;
    }

    void lockFromElsewhere()
    {
        session->lock();
        const std::optional<Value> pushed = receive();
        ASSERT_TRUE(pushed);
        EXPECT_EQ((*pushed)["action"].toString(), "database-locked");
        // The extension tests its pairing again, as it does on database-locked.
        testAssociation();
        // The user is in the browser, not in this window.
        driver().setActive(false);
    }

    // The integration turned off and on while locked: nothing is known of
    // the database until it unlocks, as when it was never unlocked with the
    // integration on. The extension connects again.
    void forgetTheDatabase()
    {
        preferences->setBrowserIntegration(false);
        preferences->setBrowserIntegration(true);
        ASSERT_TRUE(shell->browserIntegration().isListening());
        ASSERT_EQ(shell->browserIntegration().knownDatabase(), nullptr);
        peer = std::make_unique<Peer>(browser::test::connectTo(browserOptions.socketPath));
        ASSERT_TRUE(peer->isValid());
        exchangeKeys();
    }

    bool asRelay = false;
    TestClient client{"extension"};
    std::unique_ptr<Peer> peer;
    std::unique_ptr<TestDriver> prompt;
};

} // namespace passwords::shell::test
