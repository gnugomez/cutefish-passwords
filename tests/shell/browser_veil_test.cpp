// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser_bridge_fixture.h"

#include "secrets/prompter.h"
#include "shell/keyringprompter.h"

using namespace passwords;
using namespace passwords::shell::test;
using browser::protocol::Error;

namespace {

// A locked database the integration knows, from this run or the file it
// keeps: the extension takes it as open, and what needs its contents
// unlocks it.
class BrowserVeilTest : public BrowserBridgeTest
{
protected:
    // Nothing reaches the browser for a while.
    bool quiet()
    {
        return !TestDriver::waitFor([this] { return peer->take().has_value(); }, std::chrono::milliseconds(100));
    }

    bool systemAsks() { return systemAsksAfterTheCard(); }

    void testAssociate()
    {
        Value test = Value::object();
        test.insert("id", "Browser");
        test.insert("key", browser::envelope::toBase64(client.idKeys.publicKey));
        const std::optional<Value> reply = exchange(client.request(actions::TestAssociate, test));
        ASSERT_TRUE(reply);
        ASSERT_TRUE(client.open(*reply)) << reply->serialize();
    }

    // The extension's retrieval after a gesture (receiveCredentialsIfNecessary):
    // the hash with triggerUnlock, answered at once as open, the pairing's
    // test, then get-logins, which waits.
    void gestureForLogins(const std::string& url = "https://example.com/login")
    {
        const std::optional<Value> reply = exchange(hashRequest(true));
        ASSERT_TRUE(reply);
        ASSERT_TRUE(client.open(*reply)) << reply->serialize();
        testAssociate();
        send(loginRequest(url));
    }

    // The site's access question, allowed, and the logins it releases.
    void allowAndExpectAlice()
    {
        ui::PromptDialog* access = waitForPrompt();
        ASSERT_NE(access, nullptr);
        EXPECT_EQ(access->content().title, "Allow Access");
        EXPECT_TRUE(prompt->click("prompt:choice:0"));
        EXPECT_TRUE(prompt->click("prompt:confirm"));
        const std::optional<Value> reply = receive();
        ASSERT_TRUE(reply);
        const std::optional<Value> logins = client.open(*reply);
        ASSERT_TRUE(logins) << reply->serialize();
        ASSERT_EQ((*logins)["entries"].size(), 1u);
        EXPECT_EQ((*logins)["entries"][0]["login"].toString(), "alice");
    }

    void typePassword()
    {
        ASSERT_NE(waitForUnlock(), nullptr);
        EXPECT_EQ(prompt->text("prompt:title"), "Unlock to Fill In");
        prompt->focus("prompt:password");
        prompt->typeText(kPassword);
        prompt->typeKey(key::Return);
        ASSERT_TRUE(waitForState(app::State::Unlocked));
    }

    // The application started again, locked, as the browser's host starts
    // it: it knows only what it kept in its state directory.
    void restartLocked()
    {
        prompt.reset();
        peer.reset();
        shell.reset();
        start();
        driver().setActive(false);
        peer = std::make_unique<Peer>(browser::test::connectTo(browserOptions.socketPath));
        ASSERT_TRUE(peer->isValid());
        exchangeKeys();
    }

    std::string knownFile() { return shell->browserIntegration().knownDatabasePath(); }
};

} // namespace

// A page loading: the extension tests the association, which passes, and
// asks for the page's logins by itself; told there are none, it shows
// nothing, and nothing asks the user.
TEST_F(BrowserVeilTest, LoadingPagesAsksNothingAndTheDatabaseLooksOpen)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    for (int page = 0; page < 3; ++page) {
        testAssociation();
        const std::optional<Value> reply = exchange(loginRequest("https://example.com/login"));
        ASSERT_TRUE(reply);
        EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound)) << reply->serialize();
    }
    EXPECT_EQ(authorizer->asked, 0);
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    EXPECT_TRUE(shell->prompter().prompts().empty());
    EXPECT_EQ(session->state(), app::State::Locked);
}

// The in-field icon: one password prompt, and the logins it asked for
// come after the unlock and the site's access, with no second step and no
// database-unlocked, which would clear what was just filled.
TEST_F(BrowserVeilTest, AGestureUnlocksWithThePasswordAndTheLoginsFollow)
{
    associate();
    lockFromElsewhere();
    gestureForLogins();
    EXPECT_TRUE(quiet());
    typePassword();
    allowAndExpectAlice();
    EXPECT_TRUE(quiet());
}

TEST_F(BrowserVeilTest, DismissingThePasswordPromptDeclinesAndStaysQuiet)
{
    associate();
    lockFromElsewhere();
    gestureForLogins();
    ASSERT_NE(waitForUnlock(), nullptr);
    prompt->typeKey(key::Escape);
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound));

    // Asked again at once: still open, answered, nothing shows.
    gestureForLogins();
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound));
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    const browser::ClientPolicy policy;
    EXPECT_EQ(uiTimers.fire(policy.quietAfterDismiss), 1u);
    EXPECT_EQ(uiTimers.fire(policy.connectionQuietAfterDismiss), 1u);
    gestureForLogins();
    ASSERT_NE(waitForUnlock(), nullptr);
}

TEST_F(BrowserVeilTest, WithAKeptKeyOneSystemQuestionServesTheRequest)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    gestureForLogins();
    ASSERT_TRUE(systemAsks());
    EXPECT_TRUE(shell->unlockPrompt().isAuthorizing());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Authorized));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    allowAndExpectAlice();
    EXPECT_EQ(authorizer->asked, 1);
    EXPECT_TRUE(quiet());
}

TEST_F(BrowserVeilTest, CancellingTheSystemsQuestionDeclinesAndStaysOpen)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    gestureForLogins();
    ASSERT_TRUE(systemAsks());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Cancelled));
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound));
    EXPECT_TRUE(keptKeys->holdsSecret());

    gestureForLogins();
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound));
    EXPECT_EQ(authorizer->asked, 1);
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    testAssociation();
}

// A refusal forgets the kept key and brings the password prompt; the
// request waits on, and the database still looks open.
TEST_F(BrowserVeilTest, ARefusalFallsToThePasswordAndTheRequestWaits)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    gestureForLogins();
    ASSERT_TRUE(systemAsks());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Denied));
    EXPECT_FALSE(keptKeys->holdsSecret());
    EXPECT_TRUE(quiet());
    typePassword();
    allowAndExpectAlice();
}

TEST_F(BrowserVeilTest, AfterTheKeptKeyExpiresThePasswordIsAsked)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    elapsed.now += std::chrono::hours(25);
    gestureForLogins();
    typePassword();
    EXPECT_EQ(authorizer->asked, 0);
    allowAndExpectAlice();
}

// Two requests at once, the site's access remembered: one question to the
// system, and both answered.
TEST_F(BrowserVeilTest, TwoRequestsAtOnceShareOneAuthentication)
{
    preferences->setQuickUnlock(true);
    associate();
    send(loginRequest("https://example.com/login"));
    ASSERT_NE(waitForPrompt(), nullptr);
    EXPECT_TRUE(prompt->click("prompt:choice:0"));
    EXPECT_TRUE(prompt->click("prompt:remember"));
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    ASSERT_TRUE(receive());
    EXPECT_TRUE(promptsGone());
    lockFromElsewhere();

    gestureForLogins();
    const browser::envelope::Nonce first = client.lastNonce;
    send(loginRequest("https://example.com/other"));
    const browser::envelope::Nonce second = client.lastNonce;
    ASSERT_TRUE(systemAsks());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Authorized));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    for (const browser::envelope::Nonce& nonce : {first, second}) {
        const std::optional<Value> reply = receive();
        ASSERT_TRUE(reply);
        client.lastNonce = nonce;
        const std::optional<Value> logins = client.open(*reply);
        ASSERT_TRUE(logins) << reply->serialize();
        EXPECT_EQ((*logins)["entries"].size(), 1u);
    }
    EXPECT_EQ(authorizer->asked, 1);
}

// A passkey's sign-in and registration come from the page's ceremony and
// ask by themselves.
TEST_F(BrowserVeilTest, PasskeysUnlockThenAsk)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    testAssociate();
    send(registration());
    ASSERT_TRUE(systemAsks());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Authorized));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    ui::PromptDialog* dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->content().title, "Save Passkey");
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    const std::optional<Value> registered = client.open(*reply);
    ASSERT_TRUE(registered) << reply->serialize();
    const std::string credential = (*registered)["response"]["id"].toString();
    EXPECT_TRUE(promptsGone());

    lockFromElsewhere();
    testAssociate();
    send(assertion());
    ASSERT_TRUE(systemAsks());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Authorized));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->content().title, "Sign In with Passkey");
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    reply = receive();
    ASSERT_TRUE(reply);
    const std::optional<Value> used = client.open(*reply);
    ASSERT_TRUE(used) << reply->serialize();
    EXPECT_EQ((*used)["response"]["id"].toString(), credential);
    EXPECT_EQ(authorizer->asked, 2);
}

TEST_F(BrowserVeilTest, ADeclinedPasskeyIsTheCancelThePageFallsBackOn)
{
    associate();
    lockFromElsewhere();
    testAssociate();
    send(assertion());
    ASSERT_NE(waitForUnlock(), nullptr);
    prompt->typeKey(key::Escape);
    const std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    const std::optional<Value> used = client.open(*reply);
    ASSERT_TRUE(used) << reply->serialize();
    EXPECT_EQ((*used)["response"]["errorCode"].toInt(), int(Error::PasskeysRequestCanceled));
}

TEST_F(BrowserVeilTest, SavingALoginUnlocksThenAsks)
{
    associate();
    lockFromElsewhere();
    testAssociate();
    Value save = Value::object();
    save.insert("url", "https://shop.example.net/signup");
    save.insert("login", "bob");
    save.insert("password", "new-secret");
    save.insert("keys", client.keysMember("Browser"));
    send(client.request(actions::SetLogin, save));
    typePassword();
    ui::PromptDialog* dialog = waitForPrompt();
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->content().title, "Save Password");
    EXPECT_TRUE(prompt->click("prompt:confirm"));
    const std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    ASSERT_TRUE(client.open(*reply)) << reply->serialize();
    EXPECT_FALSE(uuidOf("shop.example.net").isNull());
}

// An app of the keyring and a browser asking at once: one question to
// the system answers both.
TEST_F(BrowserVeilTest, TheKeyringAndABrowserShareOneAuthentication)
{
    preferences->setQuickUnlock(true);
    associate();
    lockFromElsewhere();
    std::optional<bool> appAnswer;
    secrets::PromptHandle handle =
            shell->keyringPrompter().unlock(secrets::UnlockRequest{}, [&appAnswer](bool unlocked) { appAnswer = unlocked; });
    ASSERT_TRUE(systemAsks());
    gestureForLogins();
    EXPECT_TRUE(quiet());
    ASSERT_TRUE(authorizer->answer(app::Authorization::Authorized));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    allowAndExpectAlice();
    EXPECT_EQ(appAnswer, std::optional<bool>(true));
    EXPECT_EQ(authorizer->asked, 1);
}

// Started again, never unlocked in this run: the kept file answers for the
// database, and holds nothing of its entries.
TEST_F(BrowserVeilTest, AfterARestartTheKeptFileAnswers)
{
    associate();
    const std::string file = knownFile();
    struct stat info{};
    ASSERT_EQ(::stat(file.c_str(), &info), 0);
    EXPECT_EQ(info.st_mode & 0777, 0600u);
    const std::string text = app::test::contents(file);
    for (const char* absent : {"Example", "example.com", "alice", "carol", "other.org"})
        EXPECT_EQ(text.find(absent), std::string::npos) << absent;

    session->lock();
    restartLocked();
    testAssociation();
    send(loginRequest("https://example.com/login"));
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::NoLoginsFound));
    gestureForLogins();
    typePassword();
    allowAndExpectAlice();
}

// The file was replaced while locked by another database: the hash told
// was the old one, so the held request fails its pairing, the extension is
// told of the unlock and tests again, and what was kept goes.
TEST_F(BrowserVeilTest, AnotherDatabaseInTheFileIsAnnouncedAfterTheUnlock)
{
    associate();
    lockFromElsewhere();
    writeDatabase(databasePath, {{"", {{"Example", "alice", "pw", "https://example.com", {}, {}}}}});
    gestureForLogins();
    typePassword();
    std::optional<Value> reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::AssociationFailed));
    reply = receive();
    ASSERT_TRUE(reply);
    EXPECT_EQ((*reply)["action"].toString(), "database-unlocked");
    EXPECT_FALSE(std::filesystem::exists(knownFile()));
}

// Off while locked: nothing is known until the next unlock with it on.
TEST_F(BrowserVeilTest, TurningTheIntegrationOffForgetsWhatWasKept)
{
    associate();
    lockFromElsewhere();
    ASSERT_TRUE(std::filesystem::exists(knownFile()));
    preferences->setBrowserIntegration(false);
    EXPECT_FALSE(std::filesystem::exists(knownFile()));
    preferences->setBrowserIntegration(true);
    EXPECT_FALSE(std::filesystem::exists(knownFile()));
    EXPECT_EQ(shell->browserIntegration().knownDatabase(), nullptr);
    ASSERT_TRUE(session->unlock(app::Credentials(std::string(kPassword), {})));
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    EXPECT_TRUE(std::filesystem::exists(knownFile()));
}

// Another database chosen while locked: nothing is known of it, and the
// extension is told it is not open.
TEST_F(BrowserVeilTest, AnotherDatabaseChosenIsNotKnown)
{
    associate();
    lockFromElsewhere();
    const std::string other = scratch.file("other.kdbx");
    writeDatabase(other, {{"", {{"Example", "alice", "pw", "https://example.com", {}, {}}}}});
    preferences->setDatabasePath(other);
    ASSERT_EQ(session->state(), app::State::Locked);
    const std::optional<Value> reply = exchange(hashRequest(false));
    ASSERT_TRUE(reply);
    EXPECT_EQ(browser::test::errorCode(*reply), int(Error::DatabaseNotOpened));
}
