// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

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

    void lockFromElsewhere()
    {
        session->lock();
        const std::optional<Value> pushed = receive();
        ASSERT_TRUE(pushed);
        EXPECT_EQ((*pushed)["action"].toString(), "database-locked");
        // The user is in the browser, not in this window.
        driver().setActive(false);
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
    EXPECT_EQ(prompt->text("prompt:title"), "Allow Access");
    EXPECT_EQ(prompt->text("prompt:site"), "example.com");
    EXPECT_EQ(prompt->text("prompt:client"), "Asked by “Browser”");
    EXPECT_FALSE(dialog->window()->isPopup());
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

// A page loading while the database is locked: the extension's content
// script retrieves credentials, which tests the association without
// triggerUnlock (its retrieveCredentials with force false). It is
// told the database is not open, and nothing asks the user.
TEST_F(BrowserBridgeTest, LoadingPagesWhileLockedAsksNothing)
{
    associate();
    lockFromElsewhere();

    for (int page = 0; page < 3; ++page) {
        const std::optional<Value> reply = exchange(hashRequest(false));
        ASSERT_TRUE(reply);
        EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened)) << reply->serialize();
    }
    // Nothing locked is answered from memory either: not the database's
    // identity, nor whether a pairing is known.
    Value test = Value::object();
    test.insert("id", "Browser");
    test.insert("key", browser::envelope::toBase64(client.idKeys.publicKey));
    std::optional<Value> reply = exchange(client.request(actions::TestAssociate, test));
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    reply = exchange(loginRequest("https://example.com/login"));
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    EXPECT_TRUE(shell->prompter().prompts().empty());
}

// The in-field icon pressed on a locked database (username-field.js
// iconClicked): get-databasehash with triggerUnlock is answered at once,
// as the extension times other requests out, and the unlock prompt shows.
// A wrong password stays in it; the right one pushes database-unlocked,
// on which the extension tests the association again (its
// updateDatabase), tells the page (detectDatabaseChange), which retrieves
// the credentials: the site's access prompt, then the logins, and the
// fill it asked for carries on without another gesture.
TEST_F(BrowserBridgeTest, TheInFieldIconUnlocksAndTheFillCarriesOn)
{
    associate();
    lockFromElsewhere();
    // The page loaded first.
    std::optional<Value> reply = exchange(hashRequest(false));
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));

    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    ui::PromptDialog* unlock = waitForUnlock();
    ASSERT_NE(unlock, nullptr);
    EXPECT_FALSE(unlock->window()->isPopup());
    EXPECT_EQ(prompt->text("prompt:title"), "Unlock to Fill In");
    EXPECT_EQ(prompt->text("prompt:site"), session->fileName());
    EXPECT_TRUE(prompt->shows("prompt:password"));
    EXPECT_TRUE(prompt->hasFocus("prompt:password"));
    EXPECT_TRUE(shell->prompter().prompts().empty());

    // Wrong: it stays, says so, and is ready again.
    prompt->typeText("wrong");
    prompt->typeKey(key::Return);
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isBusy() && !shell->unlockPrompt().prompt()->isBusy(); },
                                    std::chrono::seconds(20)));
    EXPECT_EQ(session->state(), app::State::Locked);
    ASSERT_TRUE(shell->unlockPrompt().isOpen());
    prompt->layout();
    EXPECT_EQ(prompt->text("prompt:error"), "The password or key file is not correct.");
    EXPECT_EQ(prompt->text("prompt:password"), "");
    EXPECT_TRUE(prompt->hasFocus("prompt:password"));

    prompt->typeText(kPassword);
    prompt->typeKey(key::Return);
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    EXPECT_TRUE(TestDriver::waitFor([this] { return !shell->unlockPrompt().isOpen(); }));
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ((*reply)["action"].toString(), "database-unlocked");

    // The extension's updateDatabase, then the page's retrieval.
    testAssociation();
    testAssociation();
    send(loginRequest("https://example.com/login"));
    ui::PromptDialog* access = waitForPrompt();
    ASSERT_NE(access, nullptr);
    EXPECT_EQ(access->content().title, "Allow Access");
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    reply = receive();
    ASSERT_TRUE(reply);
    const std::optional<Value> logins = client.open(*reply);
    ASSERT_TRUE(logins) << reply->serialize();
    ASSERT_EQ((*logins)["entries"].size(), 1u);
    EXPECT_EQ((*logins)["entries"][0]["login"].toString(), "alice");
}

// Cancel: the request was answered already, so nothing more goes to the
// browser, and nothing asks again by itself; the next gesture does.
TEST_F(BrowserBridgeTest, CancellingTheUnlockAsksAgainOnTheNextGestureAfterAWhile)
{
    associate();
    lockFromElsewhere();
    std::optional<Value> reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_NE(waitForUnlock(), nullptr);
    prompt->typeKey(key::Escape);
    EXPECT_TRUE(TestDriver::waitFor([this] { return !shell->unlockPrompt().isOpen(); }));
    EXPECT_FALSE(TestDriver::waitFor([this] { return peer->take().has_value(); }, std::chrono::milliseconds(100)));
    EXPECT_FALSE(shell->unlockPrompt().isOpen());

    // A page load still asks nothing.
    reply = exchange(hashRequest(false));
    ASSERT_TRUE(reply);
    EXPECT_FALSE(shell->unlockPrompt().isOpen());

    // The icon pressed again at once: nothing yet, so that no page can
    // bring the prompt back in a loop.
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    EXPECT_FALSE(TestDriver::waitFor([this] { return shell->unlockPrompt().isOpen(); }, std::chrono::milliseconds(100)));
    const browser::ClientPolicy policy;
    EXPECT_EQ(uiTimers.fire(policy.quietAfterDismiss), 1u);
    EXPECT_EQ(uiTimers.fire(policy.connectionQuietAfterDismiss), 1u);

    // Then the prompt again, and its close button (as the compositor
    // closes it) is a cancel too.
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ui::PromptDialog* unlock = waitForUnlock();
    ASSERT_NE(unlock, nullptr);
    unlock->window()->onCloseRequested();
    EXPECT_TRUE(TestDriver::waitFor([this] { return !shell->unlockPrompt().isOpen(); }));
    EXPECT_EQ(session->state(), app::State::Locked);
}

// With a kept key the system asks in the prompt's place; its cancel is a
// dismissed prompt, its denial or absence brings the prompt.
TEST_F(BrowserBridgeTest, WithAKeptKeyTheSystemAsksInThePromptsPlace)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    ASSERT_TRUE(keptKeys->holdsSecret());
    std::optional<Value> reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_TRUE(TestDriver::waitFor([this] {
        peer->pump();
        return authorizer->isAsking();
    }));
    EXPECT_TRUE(shell->unlockPrompt().isOpen());
    EXPECT_EQ(shell->unlockPrompt().prompt(), nullptr);
    ASSERT_TRUE(authorizer->answer(app::Authorization::Authorized));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    EXPECT_TRUE(TestDriver::waitFor([this] { return !shell->unlockPrompt().isOpen(); }));
}

TEST_F(BrowserBridgeTest, CancellingTheSystemsQuestionIsADismissedPrompt)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    std::optional<Value> reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_TRUE(TestDriver::waitFor([this] {
        peer->pump();
        return authorizer->isAsking();
    }));
    ASSERT_TRUE(authorizer->answer(app::Authorization::Cancelled));
    EXPECT_TRUE(TestDriver::waitFor([this] { return !shell->unlockPrompt().isOpen(); }));
    EXPECT_TRUE(keptKeys->holdsSecret());

    // Pressed again at once: nothing asks, no loop.
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    EXPECT_FALSE(TestDriver::waitFor(
        [this] {
            peer->pump();
            return authorizer->asked > 1 || shell->unlockPrompt().isOpen();
        },
        std::chrono::milliseconds(100)));
    const browser::ClientPolicy policy;
    EXPECT_EQ(uiTimers.fire(policy.quietAfterDismiss), 1u);
    EXPECT_EQ(uiTimers.fire(policy.connectionQuietAfterDismiss), 1u);

    // After a while, a denial: the prompt, and the key forgotten.
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_TRUE(TestDriver::waitFor([this] {
        peer->pump();
        return authorizer->isAsking();
    }));
    EXPECT_EQ(authorizer->asked, 2);
    ASSERT_TRUE(authorizer->answer(app::Authorization::Denied));
    ASSERT_NE(waitForUnlock(), nullptr);
    EXPECT_FALSE(prompt->text("prompt:error").empty());
    EXPECT_FALSE(keptKeys->holdsSecret());
}

TEST_F(BrowserBridgeTest, WhenTheSystemCannotAskThePromptComes)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    std::optional<Value> reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_TRUE(TestDriver::waitFor([this] {
        peer->pump();
        return authorizer->isAsking();
    }));
    ASSERT_TRUE(authorizer->answer(app::Authorization::Unavailable));
    ASSERT_NE(waitForUnlock(), nullptr);
    EXPECT_TRUE(keptKeys->holdsSecret());
    prompt->focus("prompt:password");
    prompt->typeText(kPassword);
    prompt->typeKey(key::Return);
    ASSERT_TRUE(waitForState(app::State::Unlocked));
}

// Several tabs, and another browser, asking at once: one prompt, and every
// request answered at once.
TEST_F(BrowserBridgeTest, SeveralRequestsAtOnceShowOnePrompt)
{
    associate();
    TestClient other{"other-browser"};
    Peer second(browser::test::connectTo(browserOptions.socketPath));
    ASSERT_TRUE(second.isValid());
    second.send(other.changePublicKeys());
    std::optional<Value> keys = second.receive(loop());
    ASSERT_TRUE(keys && other.acceptKeys(*keys));
    lockFromElsewhere();
    ASSERT_TRUE(second.receive(loop()));

    send(hashRequest(true));
    send(hashRequest(true));
    Value fromOther = other.request(actions::GetDatabaseHash);
    fromOther.insert("triggerUnlock", "true");
    second.send(fromOther);
    for (int i = 0; i < 2; ++i) {
        const std::optional<Value> reply = receive();
        ASSERT_TRUE(reply);
        EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    }
    const std::optional<Value> otherReply = second.receive(loop());
    ASSERT_TRUE(otherReply);
    EXPECT_EQ(browser::test::errorCode(*otherReply), int(Error::DatabaseNotOpened));
    ui::PromptDialog* unlock = waitForUnlock();
    ASSERT_NE(unlock, nullptr);
    send(hashRequest(true));
    ASSERT_TRUE(receive());
    EXPECT_EQ(shell->unlockPrompt().prompt(), unlock);

    prompt->typeText(kPassword);
    prompt->typeKey(key::Return);
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    // Both browsers hear of it.
    std::optional<Value> pushed = receive();
    ASSERT_TRUE(pushed);
    EXPECT_EQ((*pushed)["action"].toString(), "database-unlocked");
    pushed = second.receive(loop());
    ASSERT_TRUE(pushed);
    EXPECT_EQ((*pushed)["action"].toString(), "database-unlocked");
}

// The database locking while a site's question waits: the question goes,
// the request is answered, and the browser is told.
TEST_F(BrowserBridgeTest, LockingWithdrawsAWaitingQuestion)
{
    associate();
    send(loginRequest("https://example.com/login"));
    ASSERT_NE(waitForPrompt(), nullptr);
    session->lock();
    EXPECT_TRUE(promptsGone());
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ((*reply)["action"].toString(), "database-locked");
    // An unlock prompt that waits goes when the database is unlocked
    // elsewhere, as from the window.
    driver().setActive(false);
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_NE(waitForUnlock(), nullptr);
    ASSERT_TRUE(session->unlock(app::Credentials(std::string(kPassword), {})));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
}

// The window in front shows the unlock form already: no prompt over it.
// Without a database at all, nothing to unlock: no prompt either.
TEST_F(BrowserBridgeTest, NoPromptOverTheFormOrWithoutADatabase)
{
    associate();
    session->lock();
    ASSERT_TRUE(receive());
    driver().setActive(true);
    std::optional<Value> reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    EXPECT_FALSE(TestDriver::waitFor([this] { return shell->unlockPrompt().isOpen(); }, std::chrono::milliseconds(100)));

    // Asked again from the browser, with the window behind: now it shows.
    driver().setActive(false);
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_NE(waitForUnlock(), nullptr);
    prompt->typeKey(key::Escape);

    preferences->setDatabasePath({});
    ASSERT_EQ(session->state(), app::State::NoDatabase);
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
    EXPECT_FALSE(TestDriver::waitFor([this] { return shell->unlockPrompt().isOpen(); }, std::chrono::milliseconds(100)));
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
    // With the browsers' setting on, the process stays to answer them.
    EXPECT_FALSE(shell->isQuitting());

    send(loginRequest("https://example.com/"));
    ui::PromptDialog* dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_FALSE(dialog->window()->isPopup());
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    ASSERT_TRUE(client.open(*reply)) << reply->serialize();

    // Locked with no window: the unlock prompt alone.
    session->lock();
    ASSERT_TRUE(receive());
    reply = exchange(hashRequest(true));
    ASSERT_TRUE(reply);
    ASSERT_NE(waitForUnlock(), nullptr);
    EXPECT_EQ(shell->window(), nullptr);
    prompt->typeText(kPassword);
    prompt->typeKey(key::Return);
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    EXPECT_EQ(shell->window(), nullptr);
    EXPECT_FALSE(shell->isQuitting());
}

TEST_F(BrowserBridgeTest, SettingsConnectsTheBrowsersFound)
{
    const std::string config = browserOptions.home + "/.config";
    std::filesystem::create_directories(config + "/vivaldi");
    std::filesystem::create_directories(config + "/chromium/NativeMessagingHosts");
    // Another program answers this one already.
    const std::string taken = config + "/chromium/NativeMessagingHosts/" + browser::manifestFileName();
    app::test::writeRaw(taken, R"({"name":"x","path":"/usr/bin/another-program","type":"stdio"})");

    std::unique_ptr<TestDriver> settings = openSettings(ui::SettingsSection::Browsers);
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
