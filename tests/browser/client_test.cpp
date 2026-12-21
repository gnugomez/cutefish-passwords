// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/client.h"
#include "browser/entry_access.h"
#include "browser/passkey_entry.h"
#include "browser/public_suffix.h"
#include "vault/search.h"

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

class ClientTest : public testing::Test
{
protected:
    ClientTest()
    {
        policy.suffixes = &list;
        policy.timers = timers.factory();
        policy.generator.length = 24;
        context = std::make_unique<ClientContext>(ClientContext{store, prompter, policy, [this] { ++unlocks; }, 0, false, {}, {}, {}});
        session = makeSession();
    }

    std::unique_ptr<ClientSession> makeSession(std::vector<Value>* into = nullptr)
    {
        std::vector<Value>* target = into ? into : &replies;
        return std::make_unique<ClientSession>(*context, [target](const Value& reply) { target->push_back(reply); });
    }

    Value send(const Value& message)
    {
        const size_t before = replies.size();
        session->handle(message);
        EXPECT_EQ(replies.size(), before + 1) << message.serialize();
        return replies.size() > before ? replies.back() : Value();
    }

    void exchangeKeys()
    {
        ASSERT_TRUE(client.acceptKeys(send(client.changePublicKeys())));
    }

    // A request and its decrypted answer; nullopt for an error.
    std::optional<Value> call(std::string_view action, Value inner = Value::object())
    {
        last = send(client.request(action, std::move(inner)));
        return client.open(last);
    }

    void associate(const std::string& name = "Laptop")
    {
        exchangeKeys();
        prompter.autoAssociate = AssociationDecision{true, name, false};
        Value inner = Value::object();
        inner.insert("key", envelope::toBase64(client.keys.publicKey));
        inner.insert("idKey", envelope::toBase64(client.idKeys.publicKey));
        const std::optional<Value> answer = call(actions::Associate, inner);
        ASSERT_TRUE(answer) << last.serialize();
        EXPECT_EQ((*answer)["id"].toString(), name);
        prompter.autoAssociate.reset();
        associationName = name;
    }

    Value withKeys(Value inner)
    {
        inner.insert("keys", client.keysMember(associationName));
        return inner;
    }

    Value loginRequest(const std::string& url)
    {
        Value inner = Value::object();
        inner.insert("url", url);
        inner.insert("id", associationName);
        return withKeys(inner);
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
    std::string associationName;
    int unlocks = 0;
};

} // namespace

TEST_F(ClientTest, ExchangesKeysAndAnswersTheHash)
{
    const Value reply = send(client.changePublicKeys());
    EXPECT_EQ(reply["action"].toString(), "change-public-keys");
    EXPECT_EQ(reply["version"].toString(), "2.8.0");
    ASSERT_TRUE(client.acceptKeys(reply));

    const std::optional<Value> hash = call(actions::GetDatabaseHash);
    ASSERT_TRUE(hash) << last.serialize();
    EXPECT_EQ((*hash)["hash"].toString(), databaseHash(store));
    EXPECT_EQ((*hash)["version"].toString(), "2.8.0");
    EXPECT_EQ((*hash)["hash"].toString(), encodeHex(sha256Bytes(uuidToHex(store.data.root.uuid))));
    EXPECT_EQ(last["action"].toString(), "get-databasehash");
}

TEST_F(ClientTest, RefusesEverythingBeforeTheKeyExchange)
{
    Value message = Value::object();
    message.insert("action", "get-databasehash");
    message.insert("requestID", "r1");
    const Value reply = send(message);
    EXPECT_EQ(errorCode(reply), int(Error::ClientPublicKeyNotReceived));
    EXPECT_EQ(reply["requestID"].toString(), "r1");

    Value broken = client.changePublicKeys();
    broken.insert("publicKey", "AAAA");
    EXPECT_EQ(errorCode(send(broken)), int(Error::ClientPublicKeyNotReceived));
    broken = client.changePublicKeys();
    broken.insert("nonce", "short");
    EXPECT_EQ(errorCode(send(broken)), int(Error::ClientPublicKeyNotReceived));
}

TEST_F(ClientTest, AssociatesAndStoresTheKeyTheReferenceWay)
{
    associate("Laptop");
    EXPECT_EQ(store.customData("KPXC_BROWSER_Laptop"), envelope::toBase64(client.idKeys.publicKey));
    EXPECT_EQ(store.customData("_CREATED_Laptop").size(), std::string("2027-01-15 08:00").size());
    ASSERT_EQ(prompter.associations.size(), 1u);

    Value test = Value::object();
    test.insert("id", "Laptop");
    test.insert("key", envelope::toBase64(client.idKeys.publicKey));
    const std::optional<Value> answer = call(actions::TestAssociate, test);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["id"].toString(), "Laptop");
    EXPECT_EQ((*answer)["hash"].toString(), databaseHash(store));

    test.insert("key", envelope::toBase64(client.keys.publicKey));
    EXPECT_FALSE(call(actions::TestAssociate, test));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
    test.insert("id", "Other");
    EXPECT_FALSE(call(actions::TestAssociate, test));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
}

TEST_F(ClientTest, AssociationNeedsTheExchangedKeyAndTheUsersYes)
{
    exchangeKeys();
    Value inner = Value::object();
    inner.insert("key", envelope::toBase64(envelope::generateKeyPair().publicKey));
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
    EXPECT_TRUE(prompter.associations.empty());

    inner.insert("key", envelope::toBase64(client.keys.publicKey));
    prompter.autoAssociate = AssociationDecision{false, "", false};
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));
    // Quiet for a while after the no.
    timers.fire(policy.quietAfterDismiss);
    timers.fire(policy.connectionQuietAfterDismiss);

    // The name goes into later prompts: stored as one clean line.
    prompter.autoAssociate = AssociationDecision{true, "bad\nname\u202E", false};
    EXPECT_TRUE(call(actions::Associate, inner)) << last.serialize();
    EXPECT_EQ(store.customData("KPXC_BROWSER_bad name"), envelope::toBase64(client.keys.publicKey));
    prompter.autoAssociate = AssociationDecision{true, "\n\u200E", false};
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));

    store.setCustomData("KPXC_BROWSER_Taken", "x");
    prompter.autoAssociate = AssociationDecision{true, "Taken", false};
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(store.customData("KPXC_BROWSER_Taken"), "x");
    EXPECT_EQ(prompter.associations.back().existingNames, (std::vector<std::string>{"bad name", "Taken"}));
    prompter.autoAssociate = AssociationDecision{true, "Taken", true};
    EXPECT_TRUE(call(actions::Associate, inner));
    EXPECT_EQ(store.customData("KPXC_BROWSER_Taken"), envelope::toBase64(client.keys.publicKey));

    store.refuseCustomData = true;
    prompter.autoAssociate = AssociationDecision{true, "Fresh", false};
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));
}

TEST_F(ClientTest, ReplaysAndForgeriesAreRefused)
{
    associate();
    const Value request = client.request(actions::GetDatabaseHash);
    EXPECT_TRUE(client.open(send(request)));
    // The same message again.
    EXPECT_EQ(errorCode(send(request)), int(Error::CannotDecryptMessage));

    // A new message under the nonce the last answer used.
    const envelope::Nonce used = envelope::increment(client.lastNonce);
    EXPECT_EQ(errorCode(send(client.request(actions::GetDatabaseHash, Value::object(), used))),
              int(Error::CannotDecryptMessage));
    // A message whose answer would reuse the request's nonce.
    envelope::Nonce before = client.lastNonce;
    before[0] = uint8_t(before[0] - 1);
    EXPECT_EQ(errorCode(send(client.request(actions::GetDatabaseHash, Value::object(), before))),
              int(Error::CannotDecryptMessage));

    Value tampered = client.request(actions::GetDatabaseHash);
    std::string box = *decodeBase64(tampered["message"].toString());
    box[5] = char(box[5] ^ 0x40);
    tampered.insert("message", encodeBase64(box));
    EXPECT_EQ(errorCode(send(tampered)), int(Error::CannotDecryptMessage));
    // The forged message did not spend its nonce.
    EXPECT_TRUE(client.open(send(client.request(actions::GetDatabaseHash, Value::object(), client.lastNonce))));

    Value garbage = client.request(actions::GetDatabaseHash);
    garbage.insert("message", "!!!");
    EXPECT_EQ(errorCode(send(garbage)), int(Error::CannotDecryptMessage));
    garbage.insert("message", encodeBase64("short"));
    EXPECT_EQ(errorCode(send(garbage)), int(Error::CannotDecryptMessage));
    garbage = client.request(actions::GetDatabaseHash);
    garbage.insert("nonce", "AAAA");
    EXPECT_EQ(errorCode(send(garbage)), int(Error::CannotDecryptMessage));

    // Another key pair cannot speak for this client.
    TestClient other;
    other.serverKey = client.serverKey;
    EXPECT_EQ(errorCode(send(other.request(actions::GetDatabaseHash))), int(Error::CannotDecryptMessage));
}

TEST_F(ClientTest, InnerAndOuterActionsMustAgree)
{
    exchangeKeys();
    client.lastNonce = TestClient::freshNonce();
    Value inner = Value::object();
    inner.insert("action", "get-logins");
    const Value message = client.wrap(actions::GetDatabaseHash, inner.serialize(), client.lastNonce);
    EXPECT_EQ(errorCode(send(message)), int(Error::IncorrectAction));

    client.lastNonce = TestClient::freshNonce();
    EXPECT_EQ(errorCode(send(client.wrap(actions::GetDatabaseHash, "not json", client.lastNonce))),
              int(Error::CannotDecryptMessage));
    client.lastNonce = TestClient::freshNonce();
    EXPECT_EQ(errorCode(send(client.wrap(actions::GetDatabaseHash, "[1,2]", client.lastNonce))),
              int(Error::CannotDecryptMessage));
    client.lastNonce = TestClient::freshNonce();
    EXPECT_EQ(errorCode(send(client.wrap(actions::GetDatabaseHash,
                                         R"({"action":"get-databasehash","action":"get-logins"})", client.lastNonce))),
              int(Error::CannotDecryptMessage));
    client.lastNonce = TestClient::freshNonce();
    EXPECT_EQ(errorCode(send(client.wrap(actions::GetDatabaseHash,
                                         R"({"action":"get-databasehash","x":)" + std::string(100, '[')
                                                 + std::string(100, ']') + "}",
                                         client.lastNonce))),
              int(Error::CannotDecryptMessage));
}

TEST_F(ClientTest, UnknownAndUnsupportedActions)
{
    associate();
    EXPECT_FALSE(call("no-such-action"));
    EXPECT_EQ(errorCode(last), int(Error::IncorrectAction));
    EXPECT_FALSE(call(actions::DeleteEntry));
    EXPECT_EQ(errorCode(last), int(Error::IncorrectAction));
    EXPECT_FALSE(call(actions::GetDatabaseEntries));
    EXPECT_EQ(errorCode(last), int(Error::AccessToAllEntriesDenied));
}

TEST_F(ClientTest, NothingButTheExchangeWhileLocked)
{
    exchangeKeys();
    store.setUnlocked(false);
    Value request = client.request(actions::GetDatabaseHash);
    EXPECT_EQ(errorCode(send(request)), int(Error::DatabaseNotOpened));
    EXPECT_EQ(unlocks, 0);

    request = client.request(actions::GetDatabaseHash);
    request.insert("triggerUnlock", "true");
    EXPECT_EQ(errorCode(send(request)), int(Error::DatabaseNotOpened));
    request = client.request(actions::GetDatabaseHash);
    request.insert("triggerUnlock", "true");
    EXPECT_EQ(errorCode(send(request)), int(Error::DatabaseNotOpened));
    EXPECT_EQ(unlocks, 1);
    EXPECT_TRUE(client.acceptKeys(send(client.changePublicKeys())));
}

TEST_F(ClientTest, AnAssociationEndsWhenItIsRemovedOrTheDatabaseChanges)
{
    associate();
    EXPECT_TRUE(call(actions::GeneratePassword));
    store.setCustomData("KPXC_BROWSER_Laptop", std::nullopt);
    EXPECT_FALSE(call(actions::GeneratePassword));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));

    associate("Second");
    store.data.root.uuid = vault::newUuid();
    EXPECT_FALSE(call(actions::GeneratePassword));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
}

TEST_F(ClientTest, GeneratesPasswords)
{
    exchangeKeys();
    EXPECT_FALSE(call(actions::GeneratePassword));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
    associate();
    Value inner = Value::object();
    const Value request = client.request(actions::GeneratePassword, inner);
    Value withId = request;
    withId.insert("requestID", "req-7");
    const std::optional<Value> answer = client.open(send(withId));
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["password"].toString().size(), 24u);
}

TEST_F(ClientTest, GetLoginsReleasesOnlyWhatTheUserAllowed)
{
    const model::Uuid allowed = store.add(login("Allowed", "https://example.com", "alice"));
    const model::Uuid asked = store.add(login("Asked", "https://example.com/login", "bob"));
    const model::Uuid denied = store.add(login("Denied", "https://example.com", "carol"));
    store.add(login("Other", "https://other.com", "dave"));
    {
        model::Entry entry = *vault::findEntry(store.data, allowed).item;
        SitePermissions permissions;
        allowSite(permissions, "www.example.com");
        entry.customData.push_back({std::string(kSitePermissionsKey), serializeSitePermissions(permissions), {}});
        vault::updateEntry(store.data, allowed, entry, store.clock);
        entry = *vault::findEntry(store.data, denied).item;
        permissions = {};
        denySite(permissions, "www.example.com");
        entry.customData = {{std::string(kSitePermissionsKey), serializeSitePermissions(permissions), {}}};
        vault::updateEntry(store.data, denied, entry, store.clock);
    }
    associate();

    session->handle(client.request(actions::GetLogins, loginRequest("https://www.example.com/login")));
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    ASSERT_EQ(prompter.accessRequests[0].entries.size(), 1u);
    EXPECT_EQ(prompter.accessRequests[0].entries[0].uuid, asked);
    EXPECT_EQ(prompter.accessRequests[0].pageHost, "www.example.com");
    const size_t before = replies.size();
    ASSERT_TRUE(prompter.answer(browser::test::parse(R"({"allow":true,"remember":true})")));
    ASSERT_EQ(replies.size(), before + 1);
    const std::optional<Value> answer = client.open(replies.back());
    ASSERT_TRUE(answer) << replies.back().serialize();
    EXPECT_EQ((*answer)["count"].toInt(), 2);
    const Value& entries = (*answer)["entries"];
    ASSERT_EQ(entries.size(), 2u);
    // Equally good matches, by title.
    EXPECT_EQ(entries[0]["name"].toString(), "Allowed");
    EXPECT_EQ(entries[1]["name"].toString(), "Asked");
    EXPECT_EQ(entries[1]["login"].toString(), "bob");
    EXPECT_EQ(entries[1]["password"].toString(), "hunter2");
    EXPECT_EQ(entries[1]["uuid"].toString(), uuidToHex(asked));
    EXPECT_EQ((*answer)["hash"].toString(), databaseHash(store));
    EXPECT_EQ((*answer)["id"].toString(), "Laptop");

    const std::optional<SitePermissions> remembered = sitePermissions(*vault::findEntry(store.data, asked).item);
    ASSERT_TRUE(remembered);
    EXPECT_EQ(remembered->allowed, (std::vector<std::string>{"www.example.com"}));

    // Remembered: the next request asks nothing.
    EXPECT_TRUE(call(actions::GetLogins, loginRequest("https://www.example.com/login")));
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
}

TEST_F(ClientTest, GetLoginsAnswersErrorsAndRefusals)
{
    store.add(login("Site", "https://example.com"));
    exchangeKeys();
    EXPECT_FALSE(call(actions::GetLogins, loginRequest("https://example.com/")));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
    associate();

    EXPECT_FALSE(call(actions::GetLogins, withKeys(Value::object())));
    EXPECT_EQ(errorCode(last), int(Error::NoUrlProvided));
    EXPECT_FALSE(call(actions::GetLogins, loginRequest("not a url")));
    EXPECT_EQ(errorCode(last), int(Error::NoUrlProvided));

    Value noKeys = Value::object();
    noKeys.insert("url", "https://example.com/");
    EXPECT_FALSE(call(actions::GetLogins, noKeys));
    EXPECT_EQ(errorCode(last), int(Error::NoLoginsFound));
    EXPECT_TRUE(prompter.accessRequests.empty());

    EXPECT_FALSE(call(actions::GetLogins, loginRequest("https://nothing.net/")));
    EXPECT_EQ(errorCode(last), int(Error::NoLoginsFound));
    EXPECT_FALSE(call(actions::GetLogins, loginRequest("http://example.com/")));
    EXPECT_EQ(errorCode(last), int(Error::NoLoginsFound));
    EXPECT_TRUE(prompter.accessRequests.empty());

    prompter.autoAccess = false;
    prompter.autoRemember = true;
    EXPECT_FALSE(call(actions::GetLogins, loginRequest("https://example.com/")));
    EXPECT_EQ(errorCode(last), int(Error::NoLoginsFound));
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
    // Refused and remembered: not asked again.
    EXPECT_FALSE(call(actions::GetLogins, loginRequest("https://example.com/")));
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
}

TEST_F(ClientTest, HiddenRestrictedExpiredAndBinnedEntriesStayOut)
{
    model::Group hidden;
    hidden.name = "Hidden";
    hidden.customData.push_back({std::string(options::HideEntry), "true", {}});
    const model::Uuid hiddenGroup = *vault::addGroup(store.data, store.data.root.uuid, hidden, store.clock);
    model::Group restricted;
    restricted.name = "Restricted";
    restricted.customData.push_back({std::string(options::RestrictKey), "Desktop", {}});
    const model::Uuid restrictedGroup =
            *vault::addGroup(store.data, store.data.root.uuid, restricted, store.clock);

    store.add(login("InHidden", "https://example.com"), hiddenGroup);
    store.add(login("InRestricted", "https://example.com"), restrictedGroup);
    model::Entry expired = login("Expired", "https://example.com");
    expired.times.expires = true;
    expired.times.expiry = store.clock - 1;
    store.add(expired);
    model::Entry hiddenEntry = login("HiddenEntry", "https://example.com");
    hiddenEntry.customData.push_back({std::string(options::HideEntry), "true", {}});
    store.add(hiddenEntry);
    model::Entry onlyHttpAuth = login("OnlyHttpAuth", "https://example.com");
    onlyHttpAuth.customData.push_back({std::string(options::OnlyHttpAuth), "true", {}});
    store.add(onlyHttpAuth);
    const model::Uuid binned = store.add(login("Binned", "https://example.com"));
    vault::recycleEntry(store.data, binned, store.clock);
    store.add(login("Visible", "https://example.com"));

    associate();
    prompter.autoAccess = true;
    std::optional<Value> answer = call(actions::GetLogins, loginRequest("https://example.com/"));
    ASSERT_TRUE(answer) << last.serialize();
    ASSERT_EQ((*answer)["entries"].size(), 1u);
    EXPECT_EQ((*answer)["entries"][0]["name"].toString(), "Visible");

    Value httpAuth = loginRequest("https://example.com/");
    httpAuth.insert("httpAuth", "true");
    answer = call(actions::GetLogins, httpAuth);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["entries"].size(), 2u);

    policy.allowExpiredEntries = true;
    answer = call(actions::GetLogins, loginRequest("https://example.com/"));
    ASSERT_TRUE(answer);
    ASSERT_EQ((*answer)["entries"].size(), 2u);
    EXPECT_EQ((*answer)["entries"][0]["expired"].toString(), "true");
}

TEST_F(ClientTest, OnlyOneQuestionPerClientAndAFewOverall)
{
    store.add(login("Site", "https://example.com"));
    associate();
    session->handle(client.request(actions::GetLogins, loginRequest("https://example.com/")));
    EXPECT_EQ(prompter.openQuestions(), 1u);
    EXPECT_TRUE(session->isWaiting());
    // A second request meanwhile gets what is already allowed: nothing.
    EXPECT_FALSE(call(actions::GetLogins, loginRequest("https://example.com/")));
    EXPECT_EQ(errorCode(last), int(Error::NoLoginsFound));
    EXPECT_EQ(prompter.openQuestions(), 1u);
    EXPECT_TRUE(call(actions::GeneratePassword));
    EXPECT_EQ(context->pendingPrompts, 1u);

    std::vector<std::unique_ptr<ClientSession>> others;
    std::vector<std::vector<Value>> otherReplies(8);
    std::vector<TestClient> otherClients(8);
    policy.maxPendingPrompts = 3;
    for (size_t i = 0; i < 4; ++i) {
        others.push_back(makeSession(&otherReplies[i]));
        others.back()->handle(otherClients[i].changePublicKeys());
        ASSERT_TRUE(otherClients[i].acceptKeys(otherReplies[i].back()));
        Value inner = Value::object();
        inner.insert("key", envelope::toBase64(otherClients[i].keys.publicKey));
        others.back()->handle(otherClients[i].request(actions::Associate, inner));
    }
    EXPECT_EQ(context->pendingPrompts, 3u);
    EXPECT_EQ(prompter.openQuestions(), 3u);
    EXPECT_EQ(errorCode(otherReplies[2].back()), int(Error::ActionCancelledOrDenied));
    EXPECT_EQ(errorCode(otherReplies[3].back()), int(Error::ActionCancelledOrDenied));

    // A client that goes withdraws its question without answering.
    const size_t sent = otherReplies[0].size();
    others[0].reset();
    EXPECT_EQ(context->pendingPrompts, 2u);
    EXPECT_EQ(otherReplies[0].size(), sent);
}

TEST_F(ClientTest, QuestionsTimeOutAndLockingRefusesThem)
{
    store.add(login("Site", "https://example.com"));
    associate();
    session->handle(client.request(actions::GetLogins, loginRequest("https://example.com/")));
    ASSERT_TRUE(session->isWaiting());
    ASSERT_GE(timers.size(), 1u);
    app::test::FakeTimer& timer = timers.at(timers.size() - 1);
    EXPECT_EQ(timer.interval(), std::chrono::milliseconds(120000));
    const size_t before = replies.size();
    ASSERT_TRUE(timer.fire());
    ASSERT_EQ(replies.size(), before + 1);
    EXPECT_EQ(errorCode(replies.back()), int(Error::NoLoginsFound));
    EXPECT_EQ(prompter.withdrawn, 1);
    EXPECT_FALSE(session->isWaiting());
    // A late answer goes nowhere.
    EXPECT_FALSE(prompter.answer(browser::test::parse(R"({"allow":true})")));

    session->handle(client.request(actions::GetLogins, loginRequest("https://example.com/")));
    ASSERT_TRUE(session->isWaiting());
    store.setUnlocked(false);
    session->databaseLocked();
    EXPECT_EQ(errorCode(replies.back()), int(Error::DatabaseNotOpened));
    EXPECT_EQ(prompter.withdrawn, 2);
    EXPECT_EQ(context->pendingPrompts, 0u);
    store.setUnlocked(true);
    EXPECT_FALSE(call(actions::GeneratePassword));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
}

TEST_F(ClientTest, SetLoginSavesNewAndChangedLogins)
{
    associate();
    Value inner = loginRequest("https://www.example.com/signup");
    inner.insert("login", "alice");
    inner.insert("password", "s3cret");
    prompter.autoSave = true;
    std::optional<Value> answer = call(actions::SetLogin, inner);
    ASSERT_TRUE(answer) << last.serialize();
    EXPECT_EQ((*answer)["error"].toString(), "success");
    EXPECT_TRUE((*answer)["count"].isNull());
    ASSERT_EQ(prompter.saves.size(), 1u);
    EXPECT_FALSE(prompter.saves[0].existing);
    EXPECT_EQ(prompter.saves[0].groupName, "KeePassXC-Browser Passwords");

    const model::Group* group = nullptr;
    for (const model::Group& child : store.data.root.groups) {
        if (child.name == "KeePassXC-Browser Passwords")
            group = &child;
    }
    ASSERT_TRUE(group);
    ASSERT_EQ(group->entries.size(), 1u);
    const model::Entry& saved = group->entries[0];
    EXPECT_EQ(saved.value(model::fields::Title), "www.example.com");
    EXPECT_EQ(saved.value(model::fields::UserName), "alice");
    EXPECT_EQ(saved.value(model::fields::Password), "s3cret");
    EXPECT_EQ(saved.value(model::fields::Url), "https://www.example.com/signup");
    const model::Uuid uuid = saved.uuid;

    inner.insert("uuid", uuidToHex(uuid));
    inner.insert("password", "n3w");
    answer = call(actions::SetLogin, inner);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["error"].toString(), "success");
    ASSERT_TRUE(prompter.saves.back().existing);
    const model::Entry& updated = *vault::findEntry(store.data, uuid).item;
    EXPECT_EQ(updated.value(model::fields::Password), "n3w");
    EXPECT_EQ(updated.history.size(), 1u);

    prompter.autoSave = false;
    inner.insert("password", "declined");
    EXPECT_FALSE(call(actions::SetLogin, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));
    EXPECT_EQ(vault::findEntry(store.data, uuid).item->value(model::fields::Password), "n3w");

    inner.insert("password", "{REF:P@I:0123}");
    EXPECT_FALSE(call(actions::SetLogin, inner));
    EXPECT_EQ(errorCode(last), int(Error::CannotUseReferences));
    inner.insert("password", "x");
    inner.insert("login", "{PASSWORD}");
    EXPECT_FALSE(call(actions::SetLogin, inner));
    EXPECT_EQ(errorCode(last), int(Error::CannotUseReferences));
    inner.insert("login", "alice");
    inner.insert("uuid", "zz");
    EXPECT_FALSE(call(actions::SetLogin, inner));
    EXPECT_EQ(errorCode(last), int(Error::NoValidUuidProvided));
}

TEST_F(ClientTest, GroupsAndNewGroups)
{
    associate();
    std::optional<Value> answer = call(actions::GetDatabaseGroups, withKeys(Value::object()));
    ASSERT_TRUE(answer);
    ASSERT_EQ((*answer)["groups"].size(), 1u);
    EXPECT_EQ((*answer)["groups"][0]["uuid"].toString(), uuidToHex(store.data.root.uuid));

    Value inner = withKeys(Value::object());
    inner.insert("groupName", "Web/Shops");
    prompter.autoGroup = true;
    answer = call(actions::CreateNewGroup, inner);
    ASSERT_TRUE(answer) << last.serialize();
    EXPECT_EQ((*answer)["name"].toString(), "Shops");
    ASSERT_EQ(prompter.groups.size(), 1u);
    const std::optional<model::Uuid> made = uuidFromHex((*answer)["uuid"].toString());
    ASSERT_TRUE(made);
    EXPECT_TRUE(vault::findGroup(store.data, *made));

    // An existing path is answered without asking.
    answer = call(actions::CreateNewGroup, inner);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["uuid"].toString(), uuidToHex(*made));
    EXPECT_EQ(prompter.groups.size(), 1u);

    for (const char* bad : {"", "/", "a//b", "a/", "x\ny"}) {
        inner.insert("groupName", bad);
        EXPECT_FALSE(call(actions::CreateNewGroup, inner)) << bad;
        EXPECT_EQ(errorCode(last), int(Error::CannotCreateNewGroup)) << bad;
    }
    prompter.autoGroup = false;
    inner.insert("groupName", "Declined");
    EXPECT_FALSE(call(actions::CreateNewGroup, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));
}

TEST_F(ClientTest, TotpOnlyForReleasedEntries)
{
    model::Entry entry = login("Totp", "https://example.com");
    entry.setValue("otp", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6", true);
    const model::Uuid uuid = store.add(entry);
    associate();
    Value inner = Value::object();
    inner.insert("uuid", uuidToHex(uuid));
    EXPECT_FALSE(call(actions::GetTotp, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));

    prompter.autoAccess = true;
    std::optional<Value> logins = call(actions::GetLogins, loginRequest("https://example.com/"));
    ASSERT_TRUE(logins);
    const std::string code = (*logins)["entries"][0]["totp"].toString();
    EXPECT_EQ(code.size(), 6u);
    std::optional<Value> answer = call(actions::GetTotp, inner);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["totp"].toString(), code);
}

TEST_F(ClientTest, LockDatabaseAnswersThenLocks)
{
    associate();
    EXPECT_TRUE(call(actions::LockDatabase));
    EXPECT_FALSE(store.isUnlocked());
}

TEST_F(ClientTest, OnlyAPairedClientMayLock)
{
    exchangeKeys();
    EXPECT_FALSE(call(actions::LockDatabase));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
    EXPECT_TRUE(store.isUnlocked());
}

// The extension asks for the hash before it pairs or tests a pairing, and
// takes an error as a closed database: an unpaired client gets it.
TEST_F(ClientTest, AnUnpairedClientGetsTheHashToPairWith)
{
    exchangeKeys();
    const std::optional<Value> hash = call(actions::GetDatabaseHash);
    ASSERT_TRUE(hash) << last.serialize();
    EXPECT_EQ((*hash)["hash"].toString(), databaseHash(store));
}

TEST_F(ClientTest, ADismissedUnlockIsNotAskedForAgainForAWhile)
{
    exchangeKeys();
    store.setUnlocked(false);
    auto trigger = [this](ClientSession& from, TestClient& as, std::vector<Value>& into) {
        Value request = as.request(actions::GetDatabaseHash);
        request.insert("triggerUnlock", "true");
        const size_t before = into.size();
        from.handle(request);
        ASSERT_EQ(into.size(), before + 1);
        EXPECT_EQ(errorCode(into.back()), int(Error::DatabaseNotOpened));
    };
    trigger(*session, client, replies);
    EXPECT_EQ(unlocks, 1);
    context->unlockDismissed();
    trigger(*session, client, replies);
    EXPECT_EQ(unlocks, 1);

    // Another connection waits out the quiet time for everyone; the one
    // that asked waits longer.
    std::vector<Value> otherReplies;
    std::unique_ptr<ClientSession> other = makeSession(&otherReplies);
    TestClient otherClient;
    other->handle(otherClient.changePublicKeys());
    ASSERT_TRUE(otherClient.acceptKeys(otherReplies.back()));
    trigger(*other, otherClient, otherReplies);
    EXPECT_EQ(unlocks, 1);
    EXPECT_EQ(timers.fire(policy.quietAfterDismiss), 1u);
    trigger(*session, client, replies);
    EXPECT_EQ(unlocks, 1);
    trigger(*other, otherClient, otherReplies);
    EXPECT_EQ(unlocks, 2);

    context->unlockRequested = false;
    EXPECT_EQ(timers.fire(policy.connectionQuietAfterDismiss), 1u);
    trigger(*session, client, replies);
    EXPECT_EQ(unlocks, 3);
}

TEST_F(ClientTest, ATurnedDownPairingIsNotAskedForAgainForAWhile)
{
    exchangeKeys();
    Value inner = Value::object();
    inner.insert("key", envelope::toBase64(client.keys.publicKey));
    inner.insert("idKey", envelope::toBase64(client.idKeys.publicKey));
    prompter.autoAssociate = AssociationDecision{false, "", false};
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(prompter.associations.size(), 1u);
    prompter.autoAssociate = AssociationDecision{true, "Laptop", false};
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));
    EXPECT_EQ(prompter.associations.size(), 1u);
    EXPECT_EQ(timers.fire(policy.quietAfterDismiss), 1u);
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(prompter.associations.size(), 1u);
    EXPECT_EQ(timers.fire(policy.connectionQuietAfterDismiss), 1u);
    EXPECT_TRUE(call(actions::Associate, inner)) << last.serialize();
    EXPECT_EQ(prompter.associations.size(), 2u);
}

TEST_F(ClientTest, APairingQuestionWithdrawnByTheClientCountsAsTurnedDown)
{
    exchangeKeys();
    Value inner = Value::object();
    inner.insert("key", envelope::toBase64(client.keys.publicKey));
    inner.insert("idKey", envelope::toBase64(client.idKeys.publicKey));
    session->handle(client.request(actions::Associate, inner));
    ASSERT_TRUE(session->isWaiting());
    // A new key exchange withdraws the question; the pairing asked with
    // the new key is not shown.
    const size_t before = replies.size();
    session->handle(client.changePublicKeys());
    ASSERT_EQ(replies.size(), before + 2);
    ASSERT_TRUE(client.acceptKeys(replies.back()));
    EXPECT_FALSE(session->isWaiting());
    inner.insert("key", envelope::toBase64(client.keys.publicKey));
    EXPECT_FALSE(call(actions::Associate, inner));
    EXPECT_EQ(errorCode(last), int(Error::ActionCancelledOrDenied));
    EXPECT_EQ(prompter.associations.size(), 1u);

    // Going away with a question open counts too, for everyone.
    timers.fire(policy.quietAfterDismiss);
    timers.fire(policy.connectionQuietAfterDismiss);
    session->handle(client.request(actions::Associate, inner));
    ASSERT_TRUE(session->isWaiting());
    session.reset();
    std::vector<Value> otherReplies;
    std::unique_ptr<ClientSession> other = makeSession(&otherReplies);
    TestClient otherClient;
    other->handle(otherClient.changePublicKeys());
    ASSERT_TRUE(otherClient.acceptKeys(otherReplies.back()));
    Value otherInner = Value::object();
    otherInner.insert("key", envelope::toBase64(otherClient.keys.publicKey));
    other->handle(otherClient.request(actions::Associate, otherInner));
    EXPECT_EQ(errorCode(otherReplies.back()), int(Error::ActionCancelledOrDenied));
    EXPECT_EQ(prompter.associations.size(), 2u);
}

TEST_F(ClientTest, ANewKeyExchangeWithdrawsTheQuestionAndForgetsTheAssociation)
{
    store.add(login("Site", "https://example.com"));
    associate();
    session->handle(client.request(actions::GetLogins, loginRequest("https://example.com/")));
    ASSERT_TRUE(session->isWaiting());
    const size_t before = replies.size();
    session->handle(client.changePublicKeys());
    // The withdrawn request is answered first, then the exchange.
    ASSERT_EQ(replies.size(), before + 2);
    EXPECT_EQ(errorCode(replies[before]), int(Error::NoLoginsFound));
    EXPECT_TRUE(client.acceptKeys(replies.back()));
    EXPECT_FALSE(call(actions::GeneratePassword));
    EXPECT_EQ(errorCode(last), int(Error::AssociationFailed));
}

TEST_F(ClientTest, RegistersAndUsesPasskeys)
{
    associate();
    prompter.autoRegister = true;
    Value inner = withKeys(Value::object());
    inner.insert("origin", "https://www.example.com");
    Value publicKey = browser::test::parse(R"({"challenge":"dGhpcyBpcyBhIGNoYWxsZW5nZSE",
        "rp":{"id":"example.com","name":"Example"},
        "user":{"id":"dXNlci0xMjM","name":"alice","displayName":"Alice"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}]})");
    inner.insert("publicKey", publicKey);
    std::optional<Value> answer = call(actions::PasskeysRegister, inner);
    ASSERT_TRUE(answer) << last.serialize();
    const Value response = (*answer)["response"];
    ASSERT_TRUE(response["id"].isString()) << response.serialize();
    ASSERT_EQ(prompter.registrations.size(), 1u);
    EXPECT_EQ(prompter.registrations[0].rpId, "example.com");

    const model::Group* group = nullptr;
    for (const model::Group& child : store.data.root.groups) {
        if (child.name == "KeePassXC-Browser Passkeys")
            group = &child;
    }
    ASSERT_TRUE(group);
    ASSERT_EQ(group->entries.size(), 1u);
    EXPECT_EQ(group->iconId, 13);
    const model::Entry& stored = group->entries[0];
    EXPECT_EQ(passkeyCredentialId(stored), response["id"].toString());
    EXPECT_EQ(stored.value(passkey_fields::UserHandle), "dXNlci0xMjM");

    // Excluded: refused inside the response.
    Value excluded = publicKey;
    Value descriptor = Value::object();
    descriptor.insert("type", "public-key");
    descriptor.insert("id", response["id"].toString());
    excluded.insert("excludeCredentials", Value(Value::Array{descriptor}));
    inner.insert("publicKey", excluded);
    answer = call(actions::PasskeysRegister, inner);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["response"]["errorCode"].toInt(), int(Error::PasskeysCredentialIsExcluded));

    prompter.autoUse = true;
    Value get = withKeys(Value::object());
    get.insert("origin", "https://www.example.com");
    get.insert("publicKey", browser::test::parse(R"({"challenge":"YW5vdGhlciBjaGFsbGVuZ2U","rpId":"example.com"})"));
    answer = call(actions::PasskeysGet, get);
    ASSERT_TRUE(answer) << last.serialize();
    EXPECT_EQ((*answer)["response"]["id"].toString(), response["id"].toString());
    EXPECT_EQ((*answer)["response"]["response"]["userHandle"].toString(), "dXNlci0xMjM");

    prompter.autoUse = false;
    answer = call(actions::PasskeysGet, get);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["response"]["errorCode"].toInt(), int(Error::PasskeysRequestCanceled));

    get.insert("origin", "http://www.example.com");
    EXPECT_FALSE(call(actions::PasskeysGet, get));
    EXPECT_EQ(errorCode(last), int(Error::PasskeysInvalidUrlProvided));
    get.insert("origin", "https://www.example.com");
    get.insert("publicKey", Value::object());
    EXPECT_FALSE(call(actions::PasskeysGet, get));
    EXPECT_EQ(errorCode(last), int(Error::PasskeysEmptyPublicKey));

    get.insert("publicKey", browser::test::parse(R"({"challenge":"YW5vdGhlciBjaGFsbGVuZ2U","rpId":"other.com"})"));
    answer = call(actions::PasskeysGet, get);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["response"]["errorCode"].toInt(), int(Error::PasskeysDomainRpIdMismatch));
}

TEST_F(ClientTest, DeclinedPasskeyRegistrationStoresNothing)
{
    associate();
    prompter.autoRegister = false;
    Value inner = withKeys(Value::object());
    inner.insert("origin", "https://example.com");
    inner.insert("publicKey", browser::test::parse(R"({"challenge":"dGhpcyBpcyBhIGNoYWxsZW5nZSE",
        "rp":{"name":"Example"},"user":{"id":"dXNlci0xMjM","name":"alice"}})"));
    const std::optional<Value> answer = call(actions::PasskeysRegister, inner);
    ASSERT_TRUE(answer);
    EXPECT_EQ((*answer)["response"]["errorCode"].toInt(), int(Error::PasskeysRequestCanceled));
    EXPECT_TRUE(store.data.root.groups.empty());
    EXPECT_EQ(store.edits, 0);
}

// One process cannot take every question slot: its connections' clients
// share a limit of their own.
TEST_F(ClientTest, OneProcessGetsAShareOfTheQuestions)
{
    auto peer = std::make_shared<ConnectionPeer>();
    std::vector<std::unique_ptr<ClientSession>> sessions;
    std::vector<std::vector<Value>> sessionReplies(4);
    std::vector<TestClient> clients(4);
    for (size_t i = 0; i < 4; ++i) {
        std::vector<Value>* target = &sessionReplies[i];
        sessions.push_back(std::make_unique<ClientSession>(
                *context, [target](const Value& reply) { target->push_back(reply); }, peer));
        sessions.back()->handle(clients[i].changePublicKeys());
        ASSERT_TRUE(clients[i].acceptKeys(sessionReplies[i].back()));
        Value inner = Value::object();
        inner.insert("key", envelope::toBase64(clients[i].keys.publicKey));
        sessions.back()->handle(clients[i].request(actions::Associate, inner));
    }
    EXPECT_EQ(*peer->pendingPrompts, policy.maxPendingPromptsPerPeer);
    EXPECT_EQ(prompter.openQuestions(), policy.maxPendingPromptsPerPeer);
    EXPECT_EQ(errorCode(sessionReplies[2].back()), int(Error::ActionCancelledOrDenied));

    // Another process still gets one.
    exchangeKeys();
    Value inner = Value::object();
    inner.insert("key", envelope::toBase64(client.keys.publicKey));
    session->handle(client.request(actions::Associate, inner));
    EXPECT_TRUE(session->isWaiting());
    sessions.clear();
    EXPECT_EQ(*peer->pendingPrompts, 0u);
}

// The pairing question carries who is connected, as the server read it.
TEST_F(ClientTest, ThePairingQuestionNamesTheProgram)
{
    auto peer = std::make_shared<ConnectionPeer>();
    peer->executable = "/usr/lib/host-relay";
    peer->parentName = "browser";
    peer->isHostRelay = true;
    session = std::make_unique<ClientSession>(*context, [this](const Value& reply) { replies.push_back(reply); }, peer);
    associate();
    ASSERT_EQ(prompter.associations.size(), 1u);
    EXPECT_EQ(prompter.associations[0].program, "/usr/lib/host-relay");
    EXPECT_EQ(prompter.associations[0].parentName, "browser");
    EXPECT_TRUE(prompter.associations[0].isHostRelay);
}

// A credential the page excludes is told only once the user has seen the
// question, so a page cannot test unseen what the database holds.
TEST_F(ClientTest, AnExcludedPasskeyIsToldOnlyAfterTheQuestion)
{
    associate();
    prompter.autoRegister = true;
    Value inner = withKeys(Value::object());
    inner.insert("origin", "https://www.example.com");
    Value publicKey = browser::test::parse(R"({"challenge":"dGhpcyBpcyBhIGNoYWxsZW5nZSE",
        "rp":{"id":"example.com","name":"Example"},
        "user":{"id":"dXNlci0xMjM","name":"alice","displayName":"Alice"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}]})");
    inner.insert("publicKey", publicKey);
    const std::optional<Value> created = call(actions::PasskeysRegister, inner);
    ASSERT_TRUE(created) << last.serialize();
    prompter.autoRegister.reset();

    Value descriptor = Value::object();
    descriptor.insert("type", "public-key");
    descriptor.insert("id", (*created)["response"]["id"].toString());
    publicKey.insert("excludeCredentials", Value(Value::Array{descriptor}));
    inner.insert("publicKey", publicKey);
    const int edits = store.edits;
    for (const bool acknowledged : {false, true}) {
        const size_t before = replies.size();
        session->handle(client.request(actions::PasskeysRegister, inner));
        EXPECT_EQ(replies.size(), before);
        ASSERT_TRUE(session->isWaiting());
        EXPECT_TRUE(prompter.registrations.back().excluded);
        EXPECT_TRUE(prompter.registrations.back().sameUser.empty());
        ASSERT_TRUE(prompter.answer(Value(acknowledged)));
        ASSERT_EQ(replies.size(), before + 1);
        const std::optional<Value> answer = client.open(replies.back());
        ASSERT_TRUE(answer) << replies.back().serialize();
        EXPECT_EQ((*answer)["response"]["errorCode"].toInt(),
                  int(acknowledged ? Error::PasskeysCredentialIsExcluded : Error::PasskeysRequestCanceled));
    }
    EXPECT_EQ(store.edits, edits);
}
