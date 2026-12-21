// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/client.h"
#include "browser/known_database.h"
#include "browser/public_suffix.h"

#include "../app/support.h"
#include "browser_support.h"
#include "psl_fixture.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::browser;
using namespace passwords::browser::test;
using protocol::Error;
namespace actions = protocol::actions;

namespace {

// A client of a locked database the integration knows: what it answers at
// once, and what waits for the unlock.
class VeiledClientTest : public testing::Test
{
protected:
    VeiledClientTest()
    {
        policy.suffixes = &list;
        policy.timers = timers.factory();
        context = std::make_unique<ClientContext>(
                ClientContext{store, prompter, policy, [this] { ++unlocks; }, 0, false, {}, {}, {}});
        context->knownDatabase = [this] { return known ? &*known : nullptr; };
        session = std::make_unique<ClientSession>(*context, [this](const Value& reply) { replies.push_back(reply); });
        store.add(login("Example", "https://example.com", "alice"));
    }

    Value send(const Value& message)
    {
        const size_t before = replies.size();
        session->handle(message);
        EXPECT_EQ(replies.size(), before + 1) << message.serialize();
        return replies.size() > before ? replies.back() : Value();
    }

    // Sent without expecting an answer yet.
    void post(const Value& message) { session->handle(message); }

    std::optional<Value> call(std::string_view action, Value inner = Value::object())
    {
        last = send(client.request(action, std::move(inner)));
        return client.open(last);
    }

    // Paired while unlocked, then locked as the server locks it.
    void pairAndLock()
    {
        ASSERT_TRUE(client.acceptKeys(send(client.changePublicKeys())));
        prompter.autoAssociate = AssociationDecision{true, "Laptop", false};
        Value inner = Value::object();
        inner.insert("key", envelope::toBase64(client.keys.publicKey));
        inner.insert("idKey", envelope::toBase64(client.idKeys.publicKey));
        ASSERT_TRUE(call(actions::Associate, inner)) << last.serialize();
        prompter.autoAssociate.reset();
        known = knownDatabase(store.data, "/db.kdbx");
        ASSERT_TRUE(known);
        realHash = databaseHash(store);
        store.setUnlocked(false);
        session->databaseLocked();
    }

    std::optional<Value> testAssociate(const std::string& name = "Laptop")
    {
        Value inner = Value::object();
        inner.insert("id", name);
        inner.insert("key", envelope::toBase64(client.idKeys.publicKey));
        return call(actions::TestAssociate, inner);
    }

    Value hashRequest(bool triggerUnlock)
    {
        Value request = client.request(actions::GetDatabaseHash);
        if (triggerUnlock)
            request.insert("triggerUnlock", "true");
        return request;
    }

    Value loginRequest()
    {
        Value inner = Value::object();
        inner.insert("url", "https://example.com/login");
        inner.insert("id", "Laptop");
        inner.insert("keys", client.keysMember("Laptop"));
        return client.request(actions::GetLogins, inner);
    }

    Value passkeyRequest()
    {
        Value inner = Value::object();
        inner.insert("keys", client.keysMember("Laptop"));
        inner.insert("origin", "https://www.example.com");
        inner.insert("publicKey", parse(R"({"challenge":"YW5vdGhlciBjaGFsbGVuZ2U","rpId":"example.com"})"));
        return client.request(actions::PasskeysGet, inner);
    }

    void unlock()
    {
        store.setUnlocked(true);
        context->unlockRequested = false;
        served = session->databaseUnlocked();
    }

    PublicSuffixList list = PublicSuffixList::parse(kSuffixFixture);
    FakeStore store;
    FakePrompter prompter;
    app::test::FakeTimers timers;
    ClientPolicy policy;
    std::unique_ptr<ClientContext> context;
    std::vector<Value> replies;
    std::unique_ptr<ClientSession> session;
    TestClient client;
    Value last;
    std::optional<KnownDatabase> known;
    std::string realHash;
    bool served = false;
    int unlocks = 0;
};

} // namespace

TEST_F(VeiledClientTest, TheHashAndThePairingAnswerAsOpen)
{
    pairAndLock();
    const std::optional<Value> hash = call(actions::GetDatabaseHash);
    ASSERT_TRUE(hash) << last.serialize();
    EXPECT_EQ((*hash)["hash"].toString(), realHash);
    const std::optional<Value> tested = testAssociate();
    ASSERT_TRUE(tested) << last.serialize();
    EXPECT_EQ((*tested)["id"].toString(), "Laptop");
    EXPECT_EQ((*tested)["hash"].toString(), realHash);
    EXPECT_EQ(unlocks, 0);

    // Another key under the same name, or a name not paired, fails.
    TestClient stranger;
    Value inner = Value::object();
    inner.insert("id", "Laptop");
    inner.insert("key", envelope::toBase64(stranger.idKeys.publicKey));
    EXPECT_FALSE(call(actions::TestAssociate, inner));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
    EXPECT_FALSE(testAssociate("Desktop"));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
}

TEST_F(VeiledClientTest, WhatNeedsNoContentsIsAnsweredAtOnce)
{
    pairAndLock();
    // Not yet tested: nothing but the hash.
    EXPECT_FALSE(call(actions::GeneratePassword));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
    ASSERT_TRUE(testAssociate());

    std::optional<Value> answer = call(actions::GeneratePassword);
    ASSERT_TRUE(answer) << last.serialize();
    EXPECT_FALSE((*answer)["password"].toString().empty());
    EXPECT_TRUE(call(actions::LockDatabase));
    Value totp = Value::object();
    totp.insert("uuid", "00112233445566778899aabbccddeeff");
    EXPECT_FALSE(call(actions::GetTotp, totp));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));
    EXPECT_EQ(unlocks, 0);
    EXPECT_EQ(store.edits, 0);
}

// A page load: get-logins without a gesture before it. Nothing asks, and
// the answer is that there are none, not that the database is closed.
TEST_F(VeiledClientTest, LogInsAskedForByAPageLoadAskNothing)
{
    pairAndLock();
    send(hashRequest(false));
    ASSERT_TRUE(testAssociate());
    EXPECT_EQ(errorCode(send(loginRequest())), int(Error::NoLoginsFound));
    EXPECT_EQ(unlocks, 0);
    EXPECT_EQ(session->heldRequests(), 0u);
    EXPECT_TRUE(prompter.accessRequests.empty());
}

// The in-field icon or a fill command: get-databasehash with triggerUnlock,
// then get-logins, which waits for the unlock and then goes through the
// site's access question as usual.
TEST_F(VeiledClientTest, AGestureAsksOnceAndTheLoginsFollowTheUnlock)
{
    pairAndLock();
    // The pairing is tested again after the lock: the unlock is asked once
    // it passes.
    ASSERT_TRUE(client.open(send(hashRequest(true))));
    EXPECT_EQ(unlocks, 0);
    ASSERT_TRUE(testAssociate());
    EXPECT_EQ(unlocks, 1);
    const size_t before = replies.size();
    post(loginRequest());
    EXPECT_EQ(replies.size(), before);
    EXPECT_EQ(session->heldRequests(), 1u);
    EXPECT_EQ(unlocks, 1);

    prompter.autoAccess = true;
    unlock();
    EXPECT_TRUE(served);
    ASSERT_EQ(replies.size(), before + 1);
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    const std::optional<Value> logins = client.open(replies.back());
    ASSERT_TRUE(logins) << replies.back().serialize();
    ASSERT_EQ((*logins)["entries"].size(), 1u);
    EXPECT_EQ((*logins)["entries"][0]["login"].toString(), "alice");
}

// triggerUnlock is outside the sealed message: a process that is not a
// paired browser cannot use it, nor anything else, to bring up the unlock.
TEST_F(VeiledClientTest, AnUnpairedClientCannotAskForTheUnlock)
{
    store.setCustomData("KPXC_BROWSER_Laptop", envelope::toBase64(envelope::generateKeyPair().publicKey));
    known = knownDatabase(store.data, "/db.kdbx");
    ASSERT_TRUE(known);
    store.setUnlocked(false);
    ASSERT_TRUE(client.acceptKeys(send(client.changePublicKeys())));

    ASSERT_TRUE(client.open(send(hashRequest(true))));
    EXPECT_FALSE(testAssociate());
    EXPECT_EQ(errorCode(send(loginRequest())), int(Error::AssociationFailed));
    Value inner = Value::object();
    inner.insert("url", "https://example.com/");
    inner.insert("login", "bob");
    inner.insert("password", "x");
    EXPECT_EQ(errorCode(send(client.request(actions::SetLogin, inner))), int(Error::AssociationFailed));
    EXPECT_EQ(errorCode(send(passkeyRequest())), int(Error::AssociationFailed));
    send(hashRequest(true));
    EXPECT_EQ(unlocks, 0);
    EXPECT_EQ(session->heldRequests(), 0u);
}

// Pairing while locked is answered as the locked database answers, and asks
// nothing: else the pairing question could follow the user's own unlock.
TEST_F(VeiledClientTest, PairingWhileLockedAsksNothing)
{
    pairAndLock();
    ASSERT_TRUE(testAssociate());
    const size_t asked = prompter.associations.size();
    TestClient stranger("client-2");
    client = stranger;
    ASSERT_TRUE(client.acceptKeys(send(client.changePublicKeys())));
    Value inner = Value::object();
    inner.insert("key", envelope::toBase64(client.keys.publicKey));
    inner.insert("idKey", envelope::toBase64(client.idKeys.publicKey));
    for (int i = 0; i < 2; ++i) {
        EXPECT_FALSE(call(actions::Associate, inner));
        EXPECT_EQ(errorCode(last), int(Error::DatabaseNotOpened));
    }
    EXPECT_EQ(unlocks, 0);
    EXPECT_EQ(session->heldRequests(), 0u);
    EXPECT_EQ(prompter.associations.size(), asked);
}

TEST_F(VeiledClientTest, AGestureOfATestedPairingAsksAtOnce)
{
    pairAndLock();
    ASSERT_TRUE(testAssociate());
    ASSERT_TRUE(client.open(send(hashRequest(true))));
    EXPECT_EQ(unlocks, 1);
}

TEST_F(VeiledClientTest, ADismissedUnlockDeclinesAndStaysQuiet)
{
    pairAndLock();
    send(hashRequest(true));
    ASSERT_TRUE(testAssociate());
    post(loginRequest());
    context->unlockDismissed();
    session->unlockDeclined();
    ASSERT_FALSE(replies.empty());
    EXPECT_EQ(errorCode(replies.back()), int(Error::NoLoginsFound));
    EXPECT_EQ(session->heldRequests(), 0u);

    // Pressed again at once: answered, nothing asked; still open.
    ASSERT_TRUE(client.open(send(hashRequest(true))));
    EXPECT_EQ(errorCode(send(loginRequest())), int(Error::NoLoginsFound));
    EXPECT_EQ(unlocks, 1);
    EXPECT_EQ(timers.fire(policy.quietAfterDismiss), 1u);
    EXPECT_EQ(timers.fire(policy.connectionQuietAfterDismiss), 1u);
    send(hashRequest(true));
    EXPECT_EQ(unlocks, 2);
}

// Passkeys come from the page's own ceremony: they ask for the unlock
// themselves, and a decline is the page's cancel, on which the extension
// falls back to the browser's own passkeys.
TEST_F(VeiledClientTest, PasskeysAskAndADeclineIsACancel)
{
    pairAndLock();
    ASSERT_TRUE(testAssociate());
    const size_t before = replies.size();
    post(passkeyRequest());
    EXPECT_EQ(replies.size(), before);
    EXPECT_EQ(unlocks, 1);
    session->unlockDeclined();
    ASSERT_EQ(replies.size(), before + 1);
    const std::optional<Value> answer = client.open(replies.back());
    ASSERT_TRUE(answer) << replies.back().serialize();
    EXPECT_EQ((*answer)["response"]["errorCode"].toInt(), int(Error::PasskeysRequestCanceled));
}

TEST_F(VeiledClientTest, SavingALoginWaitsForTheUnlockAndAsks)
{
    pairAndLock();
    ASSERT_TRUE(testAssociate());
    Value inner = Value::object();
    inner.insert("url", "https://shop.example.net/");
    inner.insert("login", "bob");
    inner.insert("password", "new-secret");
    inner.insert("keys", client.keysMember("Laptop"));
    post(client.request(actions::SetLogin, inner));
    EXPECT_EQ(unlocks, 1);
    EXPECT_EQ(session->heldRequests(), 1u);
    prompter.autoSave = true;
    unlock();
    ASSERT_EQ(prompter.saves.size(), 1u);
    const std::optional<Value> answer = client.open(replies.back());
    ASSERT_TRUE(answer) << replies.back().serialize();
    EXPECT_EQ((*answer)["error"].toString(), "success");
}

TEST_F(VeiledClientTest, HeldRequestsGoAfterAWhileOrWithANewKeyExchange)
{
    pairAndLock();
    send(hashRequest(true));
    ASSERT_TRUE(testAssociate());
    post(loginRequest());
    EXPECT_EQ(timers.fire(policy.promptTimeout), 1u);
    EXPECT_EQ(errorCode(replies.back()), int(Error::NoLoginsFound));
    EXPECT_EQ(session->heldRequests(), 0u);

    post(loginRequest());
    EXPECT_EQ(session->heldRequests(), 1u);
    const size_t before = replies.size();
    post(client.changePublicKeys());
    ASSERT_EQ(replies.size(), before + 2);
    EXPECT_EQ(errorCode(replies[before]), int(Error::NoLoginsFound));
    EXPECT_TRUE(client.acceptKeys(replies.back()));
    EXPECT_EQ(session->heldRequests(), 0u);
}

// Unlocked into another database than the one the client was told of: the
// held request fails its pairing, and the server is told to announce it.
TEST_F(VeiledClientTest, AnotherDatabaseBehindTheFileFailsThePairing)
{
    pairAndLock();
    send(hashRequest(true));
    ASSERT_TRUE(testAssociate());
    post(loginRequest());
    store.data.root.uuid = vault::newUuid();
    unlock();
    EXPECT_FALSE(served);
    EXPECT_EQ(errorCode(replies.back()), int(Error::AssociationFailed));
}

TEST_F(VeiledClientTest, NothingKnownIsTheLockedDatabaseOfBefore)
{
    pairAndLock();
    known.reset();
    EXPECT_EQ(errorCode(send(hashRequest(false))), int(Error::DatabaseNotOpened));
    EXPECT_EQ(errorCode(send(loginRequest())), int(Error::DatabaseNotOpened));
    EXPECT_EQ(unlocks, 0);
}

TEST(KnownDatabaseTest, KeepsTheHashAndKeyDigestsOnly)
{
    FakeStore store;
    store.add(login("Secret title", "https://example.com", "alice", "hunter2"));
    EXPECT_FALSE(knownDatabase(store.data, "/db.kdbx"));
    store.setCustomData("KPXC_BROWSER_Laptop", "identity-key");
    const std::optional<KnownDatabase> known = knownDatabase(store.data, "/db.kdbx");
    ASSERT_TRUE(known);
    EXPECT_EQ(known->hash, databaseHash(store));
    ASSERT_EQ(known->pairings.size(), 1u);
    EXPECT_TRUE(known->proves("Laptop", "identity-key"));
    EXPECT_FALSE(known->proves("Laptop", "another-key"));
    EXPECT_FALSE(known->proves("Desktop", "identity-key"));

    const std::string text = serializeKnownDatabase(*known);
    for (const char* absent : {"identity-key", "Secret title", "example.com", "alice", "hunter2"})
        EXPECT_EQ(text.find(absent), std::string::npos) << absent;
    EXPECT_EQ(parseKnownDatabase(text), known);
    EXPECT_FALSE(parseKnownDatabase("{}"));
    EXPECT_FALSE(parseKnownDatabase(R"({"format":1,"path":"/db.kdbx","hash":"00","pairings":[]})"));
    EXPECT_FALSE(parseKnownDatabase("not json"));
}
