// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/compat.h"
#include "secrets/mapping.h"
#include "secrets/server.h"

#include "support.h"

#include <gtest/gtest.h>

#include <algorithm>

using namespace passwords;
using namespace passwords::secrets;
using namespace passwords::secrets::test;
using namespace std::chrono_literals;

namespace {

const std::string kCollection = std::string(protocol::CollectionPrefix) + "login";
const std::string kDefault = std::string(protocol::AliasPrefix) + "default";

class ServerTest : public testing::Test
{
protected:
    void SetUp() override
    {
        const std::string problem = privateBusProblem();
        ASSERT_TRUE(problem.empty()) << problem;
        bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(bus);
        startServer();
    }

    void TearDown() override
    {
        server.reset();
    }

    void startServer()
    {
        ServerOptions options;
        options.lookupWait = 3s;
        options.quietAfterDismiss = 1s;
        fakeTime.use(options);
        options.saveWait = 2s;
        if (adjust)
            adjust(options);
        server = std::make_unique<Server>(store, prompter, bus.get(), options, &loop);
        ASSERT_TRUE(server->publish());
        ASSERT_EQ(server->claim(), Server::Claim::Owned);
        ASSERT_EQ(server->nameOwner(), bus->uniqueName());
    }

    // Creates an item through the default alias; its path, or the error.
    std::string create(Client& client, const std::string& session, const std::string& label,
                       const protocol::Attributes& attributes, const std::string& value, bool replace = true,
                       const std::string& contentType = "text/plain")
    {
        const dbus::VariantMap properties{{protocol::ItemLabelProperty, dbus::Variant(label)},
                                          {protocol::ItemAttributesProperty, dbus::Variant(attributes)}};
        const dbus::Reply reply = client.call(kDefault, protocol::CollectionInterface, "CreateItem", properties,
                                              client.secret(session, value, contentType), replace);
        dbus::ObjectPath item;
        dbus::ObjectPath prompt;
        if (!reply.read(item, prompt))
            return "error " + reply.error().name;
        EXPECT_EQ(prompt.path, "/");
        return item.path;
    }

    std::vector<std::string> search(Client& client, const protocol::Attributes& query)
    {
        const dbus::Reply reply = client.call(protocol::ServicePath, protocol::ServiceInterface, "SearchItems", query);
        protocol::Paths unlocked;
        protocol::Paths locked;
        EXPECT_TRUE(reply.read(unlocked, locked)) << reply.error().name;
        EXPECT_TRUE(locked.empty());
        std::vector<std::string> paths;
        for (const auto& path : unlocked)
            paths.push_back(path.path);
        return paths;
    }

    std::optional<std::string> secretOf(Client& client, const std::string& item, const std::string& session)
    {
        const dbus::Reply reply = client.call(item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session});
        protocol::Secret secret;
        if (!reply.read(secret))
            return std::nullopt;
        return client.reveal(secret);
    }

    // Completed signals of prompts, seen by `client`.
    dbus::Match watchCompleted(Client& client, std::vector<std::pair<bool, dbus::Variant>>& into)
    {
        dbus::MatchRule rule;
        rule.interface = protocol::PromptInterface;
        rule.member = "Completed";
        return client.connection()->subscribe(rule, [&into](const dbus::Message& message) {
            bool dismissed = false;
            dbus::Variant result;
            message.read(dismissed, result);
            into.emplace_back(dismissed, result);
        });
    }

    FakeTime fakeTime;
    cutefish::base::EventLoop loop;
    MemoryStore store;
    FakePrompter prompter{&store};
    std::unique_ptr<dbus::Connection> bus;
    std::function<void(ServerOptions&)> adjust;
    std::unique_ptr<Server> server;
};

TEST_F(ServerTest, OpensSessionsWithBothAlgorithms)
{
    Client client(loop);
    EXPECT_FALSE(client.openPlain().empty());
    EXPECT_FALSE(client.openEncrypted().empty());
    EXPECT_EQ(server->sessionCount(), 2u);

    const dbus::Reply unknown = client.call(protocol::ServicePath, protocol::ServiceInterface, "OpenSession",
                                            std::string("dh-ietf2048-sha256-aes256-cbc"), dbus::Variant(std::string()));
    EXPECT_EQ(unknown.error().name, protocol::errors::NotSupported);
    const dbus::Reply bad = client.call(protocol::ServicePath, protocol::ServiceInterface, "OpenSession",
                                        std::string(protocol::DhAlgorithm), dbus::Variant(std::vector<uint8_t>{1}));
    EXPECT_EQ(bad.error().name, protocol::errors::InvalidArgs);
    const dbus::Reply wrongType = client.call(protocol::ServicePath, protocol::ServiceInterface, "OpenSession",
                                              std::string(protocol::DhAlgorithm), dbus::Variant(std::string("x")));
    EXPECT_EQ(wrongType.error().name, protocol::errors::InvalidArgs);
}

TEST_F(ServerTest, StoresLooksUpAndClearsOverAPlainSession)
{
    Client client(loop);
    const std::string session = client.openPlain();
    const std::string item = create(client, session, "Mail", {{"user", "alice"}, {"server", "mail.example"}}, "hunter2");
    ASSERT_TRUE(item.starts_with(kCollection + "/")) << item;
    EXPECT_EQ(store.entries().size(), 1u);

    EXPECT_EQ(search(client, {{"user", "alice"}}), std::vector<std::string>{item});
    EXPECT_TRUE(search(client, {{"user", "bob"}}).empty());
    EXPECT_EQ(secretOf(client, item, session), "hunter2");

    const dbus::Reply all = client.call(protocol::ServicePath, protocol::ServiceInterface, "GetSecrets",
                                        protocol::Paths{dbus::ObjectPath{item}, dbus::ObjectPath{kCollection + "/00"}},
                                        dbus::ObjectPath{session});
    std::map<dbus::ObjectPath, protocol::Secret> secrets;
    ASSERT_TRUE(all.read(secrets)) << all.error().name;
    ASSERT_EQ(secrets.size(), 1u);
    EXPECT_EQ(client.reveal(secrets.begin()->second), "hunter2");
    EXPECT_EQ(std::get<3>(secrets.begin()->second), "text/plain");

    const dbus::Reply removed = client.call(item, protocol::ItemInterface, "Delete");
    dbus::ObjectPath prompt;
    ASSERT_TRUE(removed.read(prompt)) << removed.error().name;
    EXPECT_EQ(prompt.path, "/");
    EXPECT_TRUE(store.entries().empty());
    EXPECT_TRUE(search(client, {{"user", "alice"}}).empty());
}

TEST_F(ServerTest, EncryptedSessionCarriesSecretsBothWays)
{
    Client client(loop);
    const std::string session = client.openEncrypted();
    ASSERT_FALSE(session.empty());
    const std::string item = create(client, session, "Token", {{"app", "x"}}, "s3cr\xc3\xa9t");
    ASSERT_TRUE(item.starts_with("/")) << item;
    EXPECT_EQ(store.entries().front().entry->value(model::fields::Password), "s3cr\xc3\xa9t");
    EXPECT_EQ(secretOf(client, item, session), "s3cr\xc3\xa9t");

    const dbus::Reply set = client.call(item, protocol::ItemInterface, "SetSecret", client.secret(session, "rotated"));
    ASSERT_FALSE(set.isError()) << set.error().name;
    EXPECT_EQ(secretOf(client, item, session), "rotated");

    // A secret that does not decrypt with the session's key.
    protocol::Secret broken = client.secret(session, "x");
    std::get<2>(broken).pop_back();
    const dbus::Reply refused = client.call(item, protocol::ItemInterface, "SetSecret", broken);
    EXPECT_EQ(refused.error().name, protocol::errors::InvalidArgs);
}

TEST_F(ServerTest, BinarySecretsKeepTheirContentType)
{
    Client client(loop);
    const std::string session = client.openEncrypted();
    const std::string bytes("\x00\x01\x02\xff", 4);
    const std::string item = create(client, session, "Blob", {{"k", "v"}}, bytes, true, "application/x-thing");
    const dbus::Reply reply = client.call(item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session});
    protocol::Secret secret;
    ASSERT_TRUE(reply.read(secret));
    EXPECT_EQ(client.reveal(secret), bytes);
    EXPECT_EQ(std::get<3>(secret), "application/x-thing");
    EXPECT_EQ(store.entries().front().entry->attachments.front().name, compat::DataAttachment);
}

TEST_F(ServerTest, ReplaceUpdatesTheMatchingItem)
{
    Client client(loop);
    const std::string session = client.openPlain();
    const std::string first = create(client, session, "One", {{"id", "1"}}, "a");
    const std::string replaced = create(client, session, "One again", {{"id", "1"}}, "b");
    EXPECT_EQ(first, replaced);
    EXPECT_EQ(store.entries().size(), 1u);
    EXPECT_EQ(secretOf(client, first, session), "b");
    const std::string added = create(client, session, "Two", {{"id", "1"}}, "c", false);
    EXPECT_NE(added, first);
    EXPECT_EQ(store.entries().size(), 2u);
    // Without attributes nothing is replaced.
    create(client, session, "Three", {}, "d");
    EXPECT_EQ(store.entries().size(), 3u);
}

TEST_F(ServerTest, PropertiesOfServiceCollectionAndItem)
{
    Client client(loop);
    const std::string session = client.openPlain();
    const std::string item = create(client, session, "Label", {{"a", "1"}}, "x");

    EXPECT_EQ(client.property(protocol::ServicePath, protocol::ServiceInterface, "Collections")->get<protocol::Paths>(),
              protocol::Paths{dbus::ObjectPath{kCollection}});
    for (const std::string& path : {kCollection, kDefault}) {
        EXPECT_EQ(client.property(path, protocol::CollectionInterface, "Items")->get<protocol::Paths>(),
                  protocol::Paths{dbus::ObjectPath{item}});
        EXPECT_EQ(client.property(path, protocol::CollectionInterface, "Locked")->get<bool>(), false);
        EXPECT_EQ(client.property(path, protocol::CollectionInterface, "Label")->get<std::string>(), "Keyring");
    }
    EXPECT_EQ(client.property(kCollection, protocol::CollectionInterface, "Created")->get<uint64_t>(),
              uint64_t(store.now));

    EXPECT_EQ(client.property(item, protocol::ItemInterface, "Label")->get<std::string>(), "Label");
    EXPECT_EQ(client.property(item, protocol::ItemInterface, "Locked")->get<bool>(), false);
    const auto attributes = client.property(item, protocol::ItemInterface, "Attributes")->get<protocol::Attributes>();
    ASSERT_TRUE(attributes);
    EXPECT_EQ(attributes->at("a"), "1");
    EXPECT_EQ(attributes->at("Title"), "Label");
    EXPECT_EQ(attributes->at("Uuid"), item.substr(kCollection.size() + 1));
    EXPECT_EQ(attributes->at("Path"), "/Label");

    ASSERT_FALSE(client.setProperty(item, protocol::ItemInterface, "Label", dbus::Variant(std::string("Renamed"))).isError());
    EXPECT_EQ(store.entries().front().entry->value(model::fields::Title), "Renamed");
    ASSERT_FALSE(client.setProperty(item, protocol::ItemInterface, "Attributes",
                                    dbus::Variant(protocol::Attributes{{"b", "2"}}))
                     .isError());
    EXPECT_EQ(search(client, {{"a", "1"}, {"b", "2"}}), std::vector<std::string>{item});
    EXPECT_TRUE(client.setProperty(item, protocol::ItemInterface, "Attributes",
                                   dbus::Variant(protocol::Attributes{{"Password", "2"}}))
                    .isError());
    // The group's name is the user's: no client renames it.
    const dbus::Reply renamed =
        client.setProperty(kDefault, protocol::CollectionInterface, "Label", dbus::Variant(std::string("Secrets")));
    EXPECT_TRUE(renamed.isError());
    EXPECT_EQ(renamed.error().name, "org.freedesktop.DBus.Error.InvalidArgs");
    EXPECT_EQ(store.collection().label, "Keyring");
    EXPECT_EQ(client.property(kCollection, protocol::CollectionInterface, "Label")->get<std::string>(), "Keyring");
    // A rename by the user shows.
    store.renameExternally("Desktop secrets");
    EXPECT_TRUE(runUntil(loop, [&] {
        return client.property(kCollection, protocol::CollectionInterface, "Label")->get<std::string>()
            == "Desktop secrets";
    }));
}

TEST_F(ServerTest, AliasesAndCollections)
{
    Client client(loop);
    for (const char* alias : {"default", "login"}) {
        const dbus::Reply reply =
            client.call(protocol::ServicePath, protocol::ServiceInterface, "ReadAlias", std::string(alias));
        EXPECT_EQ(reply.value<dbus::ObjectPath>()->path, kCollection);
    }
    EXPECT_EQ(client.call(protocol::ServicePath, protocol::ServiceInterface, "ReadAlias", std::string("session"))
                  .value<dbus::ObjectPath>()
                  ->path,
              "/");
    EXPECT_FALSE(client.call(protocol::ServicePath, protocol::ServiceInterface, "SetAlias", std::string("default"),
                             dbus::ObjectPath{kCollection})
                     .isError());
    EXPECT_EQ(client.call(protocol::ServicePath, protocol::ServiceInterface, "SetAlias", std::string("work"),
                          dbus::ObjectPath{kCollection})
                  .error()
                  .name,
              protocol::errors::NotSupported);

    const dbus::Reply existing = client.call(protocol::ServicePath, protocol::ServiceInterface, "CreateCollection",
                                             dbus::VariantMap{}, std::string("default"));
    dbus::ObjectPath collection;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(existing.read(collection, prompt));
    EXPECT_EQ(collection.path, kCollection);
    EXPECT_EQ(client.call(protocol::ServicePath, protocol::ServiceInterface, "CreateCollection",
                          dbus::VariantMap{{protocol::CollectionLabelProperty, dbus::Variant(std::string("Other"))}},
                          std::string())
                  .error()
                  .name,
              protocol::errors::NotSupported);
    EXPECT_EQ(client.call(kCollection, protocol::CollectionInterface, "Delete").error().name,
              protocol::errors::AccessDenied);
}

TEST_F(ServerTest, SignalsForItemsMadeChangedAndRemoved)
{
    Client client(loop);
    client.listen();
    const std::string session = client.openPlain();
    const std::string item = create(client, session, "A", {{"a", "1"}}, "x");
    ASSERT_TRUE(runUntil(loop, [&] {
        return std::count(client.signals.begin(), client.signals.end(), "ItemCreated " + kCollection + " " + item);
    }));
    EXPECT_TRUE(std::count(client.signals.begin(), client.signals.end(), "PropertiesChanged " + kCollection + " Items"));

    client.signals.clear();
    client.call(item, protocol::ItemInterface, "SetSecret", client.secret(session, "y"));
    store.now += 10;
    const model::Entry edited = [&] {
        model::Entry entry = *store.entries().front().entry;
        entry.setValue("b", "2");
        return entry;
    }();
    store.updateEntry(edited.uuid, edited);
    ASSERT_TRUE(runUntil(loop, [&] {
        return std::count(client.signals.begin(), client.signals.end(), "ItemChanged " + kCollection + " " + item);
    }));
    EXPECT_TRUE(std::count(client.signals.begin(), client.signals.end(),
                           "PropertiesChanged " + item + " Attributes Created Label Modified"));

    client.signals.clear();
    const model::Uuid other = store.putExternally([] {
        model::Entry entry;
        entry.setValue("Title", "By the user");
        return entry;
    }());
    const std::string otherPath = kCollection + "/" + protocol::uuidToHex(other);
    store.removeExternally(other);
    ASSERT_TRUE(runUntil(loop, [&] {
        return std::count(client.signals.begin(), client.signals.end(), "ItemDeleted " + kCollection + " " + otherPath);
    }));
    EXPECT_TRUE(std::count(client.signals.begin(), client.signals.end(), "ItemCreated " + kCollection + " " + otherPath));
}

TEST_F(ServerTest, LockedSearchWaitsForOneSharedUnlock)
{
    Client first(loop);
    Client second(loop);
    const std::string session = first.openPlain();
    const std::string item = create(first, session, "A", {{"a", "1"}}, "x");
    store.setUnlocked(false);
    EXPECT_EQ(first.property(kCollection, protocol::CollectionInterface, "Locked")->get<bool>(), true);
    EXPECT_TRUE(first.property(kCollection, protocol::CollectionInterface, "Items")->get<protocol::Paths>()->empty());

    std::optional<dbus::Reply> a;
    std::optional<dbus::Reply> b;
    std::optional<dbus::Reply> c;
    dbus::PendingCall callA = first.start(a, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{{"a", "1"}});
    dbus::PendingCall callB = second.start(b, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                           protocol::Attributes{{"a", "1"}});
    dbus::PendingCall callC = second.start(c, kDefault, protocol::CollectionInterface, "SearchItems",
                                           protocol::Attributes{{"a", "1"}});
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen() && server->waitingCallCount() == 3; }));
    runFor(loop, 100ms);
    EXPECT_FALSE(a || b || c);
    EXPECT_EQ(prompter.asked, 1);
    ASSERT_EQ(prompter.callers.size(), 1u);
    EXPECT_EQ(prompter.callers[0].busName, first.name());
    EXPECT_EQ(prompter.callers[0].processId, uint32_t(::getpid()));
    EXPECT_FALSE(prompter.callers[0].executable.empty());

    prompter.answer(true);
    ASSERT_TRUE(runUntil(loop, [&] { return a && b && c; }));
    protocol::Paths unlocked;
    protocol::Paths locked;
    ASSERT_TRUE(a->read(unlocked, locked)) << a->error().name;
    EXPECT_EQ(unlocked, protocol::Paths{dbus::ObjectPath{item}});
    ASSERT_TRUE(b->read(unlocked, locked));
    EXPECT_EQ(unlocked, protocol::Paths{dbus::ObjectPath{item}});
    protocol::Paths results;
    ASSERT_TRUE(c->read(results));
    EXPECT_EQ(results, protocol::Paths{dbus::ObjectPath{item}});
    EXPECT_EQ(prompter.asked, 1);
}

TEST_F(ServerTest, DismissingAnswersIsLockedAndStaysQuiet)
{
    store.setUnlocked(false);
    Client client(loop);
    std::optional<dbus::Reply> a;
    dbus::PendingCall callA = client.start(a, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                           protocol::Attributes{{"a", "1"}});
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen(); }));
    prompter.answer(false);
    ASSERT_TRUE(runUntil(loop, [&] { return a.has_value(); }));
    EXPECT_EQ(a->error().name, protocol::errors::IsLocked);

    // Quiet: the next search fails at once without asking.
    const dbus::Reply again = client.call(protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{{"a", "1"}});
    EXPECT_EQ(again.error().name, protocol::errors::IsLocked);
    EXPECT_EQ(prompter.asked, 1);

    // Afterwards it asks again.
    fakeTime.pass(1200ms);
    std::optional<dbus::Reply> later;
    dbus::PendingCall callLater = client.start(later, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                               protocol::Attributes{{"a", "1"}});
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen(); }));
    EXPECT_EQ(prompter.asked, 2);
    prompter.answer(true);
    ASSERT_TRUE(runUntil(loop, [&] { return later.has_value(); }));
    EXPECT_FALSE(later->isError());
}

TEST_F(ServerTest, LockedSearchGivesUpAfterItsWait)
{
    adjust = [](ServerOptions& options) { options.lookupWait = 300ms; };
    server.reset();
    startServer();
    store.setUnlocked(false);
    Client client(loop);
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{});
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isOpen(); }));
    EXPECT_FALSE(reply.has_value());
    EXPECT_EQ(fakeTime.timers.fire(300ms), 1u);
    ASSERT_TRUE(runUntil(loop, [&] { return reply.has_value(); }));
    EXPECT_EQ(reply->error().name, protocol::errors::IsLocked);
    EXPECT_EQ(server->waitingCallCount(), 0u);
    // The card stays for the user, and its answer still counts.
    EXPECT_TRUE(prompter.isOpen());
    prompter.answer(true);
    EXPECT_TRUE(store.isUnlocked());
}

TEST_F(ServerTest, UnlockingByAnotherWayAnswersWaiters)
{
    store.setUnlocked(false);
    Client client(loop);
    std::optional<dbus::Reply> a;
    dbus::PendingCall call = client.start(a, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{});
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen(); }));
    store.setUnlocked(true);
    ASSERT_TRUE(runUntil(loop, [&] { return a.has_value(); }));
    EXPECT_FALSE(a->isError());
    EXPECT_EQ(prompter.withdrawn, 1);
    EXPECT_FALSE(server->isAskingToUnlock());
}

TEST_F(ServerTest, UnlockThroughAPrompt)
{
    Client client(loop);
    std::vector<std::pair<bool, dbus::Variant>> completed;
    dbus::Match watch = watchCompleted(client, completed);

    // Unlocked: nothing to prompt.
    dbus::Reply reply = client.call(protocol::ServicePath, protocol::ServiceInterface, "Unlock",
                                    protocol::Paths{dbus::ObjectPath{kCollection}});
    protocol::Paths unlocked;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(reply.read(unlocked, prompt));
    EXPECT_EQ(unlocked, protocol::Paths{dbus::ObjectPath{kCollection}});
    EXPECT_EQ(prompt.path, "/");

    store.setUnlocked(false);
    reply = client.call(protocol::ServicePath, protocol::ServiceInterface, "Unlock",
                        protocol::Paths{dbus::ObjectPath{kDefault}});
    ASSERT_TRUE(reply.read(unlocked, prompt)) << reply.error().name << " " << reply.error().message;
    EXPECT_TRUE(unlocked.empty());
    ASSERT_TRUE(prompt.path.starts_with(protocol::PromptPrefix));
    EXPECT_EQ(prompter.asked, 0) << "nothing is shown before Prompt()";

    ASSERT_FALSE(client.call(prompt.path, protocol::PromptInterface, "Prompt", std::string()).isError());
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen(); }));
    prompter.answer(true);
    ASSERT_TRUE(runUntil(loop, [&] { return !completed.empty(); }));
    EXPECT_FALSE(completed[0].first);
    EXPECT_EQ(completed[0].second.get<protocol::Paths>(), protocol::Paths{dbus::ObjectPath{kDefault}});
    EXPECT_EQ(server->promptCount(), 0u);
}

TEST_F(ServerTest, DismissedPromptsCompleteDismissed)
{
    store.setUnlocked(false);
    Client client(loop);
    std::vector<std::pair<bool, dbus::Variant>> completed;
    dbus::Match watch = watchCompleted(client, completed);
    auto newPrompt = [&] {
        protocol::Paths unlocked;
        dbus::ObjectPath prompt;
        client.call(protocol::ServicePath, protocol::ServiceInterface, "Unlock",
                    protocol::Paths{dbus::ObjectPath{kCollection}})
            .read(unlocked, prompt);
        return prompt.path;
    };

    // By the client.
    std::string prompt = newPrompt();
    client.call(prompt, protocol::PromptInterface, "Prompt", std::string("x11:42"));
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen(); }));
    ASSERT_FALSE(client.call(prompt, protocol::PromptInterface, "Dismiss").isError());
    ASSERT_TRUE(runUntil(loop, [&] { return completed.size() == 1; }));
    EXPECT_TRUE(completed[0].first);
    EXPECT_EQ(completed[0].second.get<protocol::Paths>(), protocol::Paths{});
    // Nobody waits any more, but the card is the user's to answer.
    EXPECT_TRUE(prompter.isOpen());

    // By the user.
    prompt = newPrompt();
    client.call(prompt, protocol::PromptInterface, "Prompt", std::string());
    runFor(loop, 50ms);
    EXPECT_EQ(prompter.asked, 1);
    prompter.answer(false);
    ASSERT_TRUE(runUntil(loop, [&] { return completed.size() == 2; }));
    EXPECT_TRUE(completed[1].first);

    // While quiet, a new prompt completes dismissed without asking.
    prompt = newPrompt();
    client.call(prompt, protocol::PromptInterface, "Prompt", std::string());
    ASSERT_TRUE(runUntil(loop, [&] { return completed.size() == 3; }));
    EXPECT_TRUE(completed[2].first);
    EXPECT_EQ(prompter.asked, 1);

    // A prompt of another client cannot be run.
    prompt = newPrompt();
    Client other(loop);
    EXPECT_EQ(other.call(prompt, protocol::PromptInterface, "Prompt", std::string()).error().name,
              protocol::errors::NoSuchObject);
}

TEST_F(ServerTest, CreateItemWhileLockedGoesThroughAPrompt)
{
    Client client(loop);
    std::vector<std::pair<bool, dbus::Variant>> completed;
    dbus::Match watch = watchCompleted(client, completed);
    const std::string session = client.openEncrypted();
    store.setUnlocked(false);

    const dbus::VariantMap properties{{protocol::ItemLabelProperty, dbus::Variant(std::string("Later"))},
                                      {protocol::ItemAttributesProperty, dbus::Variant(protocol::Attributes{{"k", "v"}})}};
    const dbus::Reply reply = client.call(kDefault, protocol::CollectionInterface, "CreateItem", properties,
                                          client.secret(session, "kept"), true);
    dbus::ObjectPath item;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(reply.read(item, prompt)) << reply.error().name;
    EXPECT_EQ(item.path, "/");
    ASSERT_NE(prompt.path, "/");
    prompter.mode = FakePrompter::Mode::Unlock;
    client.call(prompt.path, protocol::PromptInterface, "Prompt", std::string());
    ASSERT_TRUE(runUntil(loop, [&] { return !completed.empty(); }));
    EXPECT_FALSE(completed[0].first);
    const std::string path = completed[0].second.get<dbus::ObjectPath>()->path;
    ASSERT_TRUE(path.starts_with(kCollection));
    EXPECT_EQ(secretOf(client, path, session), "kept");
}

TEST_F(ServerTest, ADisconnectedClientLosesItsSessionsAndPrompts)
{
    auto client = std::make_unique<Client>(loop);
    client->openPlain();
    client->openEncrypted();
    store.setUnlocked(false);
    protocol::Paths unlocked;
    dbus::ObjectPath prompt;
    client->call(protocol::ServicePath, protocol::ServiceInterface, "Unlock",
                 protocol::Paths{dbus::ObjectPath{kCollection}})
        .read(unlocked, prompt);
    std::optional<dbus::Reply> held;
    dbus::PendingCall call = client->start(held, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                           protocol::Attributes{});
    ASSERT_TRUE(runUntil(loop, [&] { return server->waitingCallCount() == 1; }));
    EXPECT_EQ(server->sessionCount(), 2u);
    EXPECT_EQ(server->promptCount(), 1u);
    EXPECT_EQ(server->clientCount(), 1u);

    call.reset();
    client.reset();
    ASSERT_TRUE(runUntil(loop, [&] { return server->clientCount() == 0; }));
    EXPECT_EQ(server->sessionCount(), 0u);
    EXPECT_EQ(server->promptCount(), 0u);
    EXPECT_EQ(server->waitingCallCount(), 0u);
}

TEST_F(ServerTest, SessionsBelongToTheirClient)
{
    Client owner(loop);
    Client other(loop);
    const std::string session = owner.openPlain();
    const std::string item = create(owner, session, "A", {{"a", "1"}}, "x");
    EXPECT_EQ(other.call(item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session}).error().name,
              protocol::errors::NoSession);
    EXPECT_EQ(other.call(session, protocol::SessionInterface, "Close").error().name, protocol::errors::NoSession);
    EXPECT_EQ(create(other, session, "B", {{"b", "1"}}, "y"), std::string("error ") + protocol::errors::NoSession);

    ASSERT_FALSE(owner.call(session, protocol::SessionInterface, "Close").isError());
    EXPECT_EQ(server->sessionCount(), 0u);
    EXPECT_EQ(owner.call(item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session}).error().name,
              protocol::errors::NoSession);
}

TEST_F(ServerTest, WritesWaitForTheSave)
{
    Client client(loop);
    const std::string session = client.openPlain();
    store.stateAfterWrite = WriteState{WriteState::Kind::Pending, {}};

    const dbus::VariantMap properties{{protocol::ItemLabelProperty, dbus::Variant(std::string("A"))},
                                      {protocol::ItemAttributesProperty, dbus::Variant(protocol::Attributes{{"a", "1"}})}};
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, kDefault, protocol::CollectionInterface, "CreateItem", properties,
                                          client.secret(session, "x"), true);
    ASSERT_TRUE(runUntil(loop, [&] { return store.writes == 1; }));
    runFor(loop, 100ms);
    EXPECT_FALSE(reply.has_value());
    store.setWriteState(WriteState{});
    ASSERT_TRUE(runUntil(loop, [&] { return reply.has_value(); }));
    EXPECT_FALSE(reply->isError());

    // A failed save is an error, saying the change waits for the next save.
    std::optional<dbus::Reply> failed;
    const std::string item = store.entries().empty() ? "" : kCollection + "/" + protocol::uuidToHex(store.entries()[0].entry->uuid);
    dbus::PendingCall second = client.start(failed, item, protocol::ItemInterface, "SetSecret", client.secret(session, "y"));
    ASSERT_TRUE(runUntil(loop, [&] { return store.writes == 2; }));
    store.setWriteState(WriteState{WriteState::Kind::Failed, "the disk is full"});
    ASSERT_TRUE(runUntil(loop, [&] { return failed.has_value(); }));
    EXPECT_EQ(failed->error().name, protocol::errors::Failed);
    EXPECT_NE(failed->error().message.find("the disk is full"), std::string::npos);

    // No save in time is an error too; a failed state retries first.
    store.stateAfterWrite = WriteState{WriteState::Kind::Failed, "still full"};
    std::optional<dbus::Reply> slow;
    dbus::PendingCall third = client.start(slow, item, protocol::ItemInterface, "SetSecret", client.secret(session, "z"));
    ASSERT_TRUE(runUntil(loop, [&] { return store.writes == 3 && fakeTime.timers.running(2s) == 1; }));
    EXPECT_FALSE(slow.has_value());
    EXPECT_EQ(fakeTime.timers.fire(2s), 1u);
    ASSERT_TRUE(runUntil(loop, [&] { return slow.has_value(); }));
    EXPECT_EQ(slow->error().name, protocol::errors::Failed);
    EXPECT_EQ(store.retries, 1);
}

TEST_F(ServerTest, LockFromAClientLocksTheDatabase)
{
    Client client(loop);
    const std::string session = client.openPlain();
    const std::string item = create(client, session, "A", {{"a", "1"}}, "x");
    const dbus::Reply reply = client.call(protocol::ServicePath, protocol::ServiceInterface, "Lock",
                                          protocol::Paths{dbus::ObjectPath{kCollection}});
    protocol::Paths locked;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(reply.read(locked, prompt));
    EXPECT_EQ(locked, protocol::Paths{dbus::ObjectPath{kCollection}});
    EXPECT_FALSE(store.isUnlocked());
    EXPECT_EQ(client.call(protocol::ServicePath, protocol::ServiceInterface, "GetSecrets",
                          protocol::Paths{dbus::ObjectPath{item}}, dbus::ObjectPath{session})
                  .error()
                  .name,
              protocol::errors::IsLocked);
    EXPECT_TRUE(client.call(item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session}).isError());
}

TEST_F(ServerTest, LockCanBeRefused)
{
    adjust = [](ServerOptions& options) { options.allowLock = false; };
    server.reset();
    startServer();
    Client client(loop);
    const dbus::Reply reply = client.call(protocol::ServicePath, protocol::ServiceInterface, "Lock",
                                          protocol::Paths{dbus::ObjectPath{kCollection}});
    protocol::Paths locked;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(reply.read(locked, prompt));
    EXPECT_TRUE(locked.empty());
    EXPECT_TRUE(store.isUnlocked());
}

TEST_F(ServerTest, ItemsOfSubgroupsAndExternalEntries)
{
    model::Entry entry;
    entry.setValue("Title", "Nested");
    entry.setValue("Password", "deep", true);
    const model::Uuid uuid = store.putExternally(entry, "/Sub");
    Client client(loop);
    const std::string session = client.openPlain();
    const std::string path = kCollection + "/" + protocol::uuidToHex(uuid);
    EXPECT_EQ(search(client, {{"Path", "/Sub/Nested"}}), std::vector<std::string>{path});
    EXPECT_EQ(secretOf(client, path, session), "deep");
}

TEST_F(ServerTest, ClaimRefusedWhileAnotherOwnsTheName)
{
    MemoryStore otherStore;
    FakePrompter otherPrompter(&otherStore);
    auto otherBus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    Server other(otherStore, otherPrompter, otherBus.get(), {}, &loop);
    ASSERT_TRUE(other.publish());
    EXPECT_EQ(other.claim(), Server::Claim::Taken);
    EXPECT_EQ(other.nameOwner(), bus->uniqueName());
    server.reset();
    ASSERT_TRUE(runUntil(loop, [&] { return other.nameOwner().empty(); }));
    EXPECT_EQ(other.claim(), Server::Claim::Owned);
}

} // namespace

TEST_F(ServerTest, TheUnlockCardGoesWithTheLastProgramWaiting)
{
    store.setUnlocked(false);
    auto first = std::make_unique<Client>(loop);
    auto second = std::make_unique<Client>(loop);
    std::optional<dbus::Reply> a;
    std::optional<dbus::Reply> b;
    dbus::PendingCall callA = first->start(a, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                           protocol::Attributes{});
    dbus::PendingCall callB = second->start(b, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                            protocol::Attributes{});
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen() && server->waitingCallCount() == 2; }));

    // Another program still waits: the card stays.
    callA.reset();
    first.reset();
    ASSERT_TRUE(runUntil(loop, [&] { return server->clientCount() == 1; }));
    EXPECT_TRUE(prompter.isOpen());
    EXPECT_TRUE(server->isAskingToUnlock());

    // Nobody waits: the card goes, and the next program is asked at once,
    // as nobody dismissed it.
    callB.reset();
    second.reset();
    ASSERT_TRUE(runUntil(loop, [&] { return server->clientCount() == 0; }));
    EXPECT_FALSE(prompter.isOpen());
    EXPECT_FALSE(server->isAskingToUnlock());
    EXPECT_EQ(prompter.withdrawn, 1);
    Client third(loop);
    std::optional<dbus::Reply> c;
    dbus::PendingCall callC = third.start(c, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{});
    ASSERT_TRUE(runUntil(loop, [&] { return prompter.isOpen(); }));
    EXPECT_EQ(prompter.asked, 2);
}

TEST_F(ServerTest, WhatAClientStoresHasLimits)
{
    Client client(loop);
    const std::string session = client.openPlain();
    const std::string invalid = std::string("error ") + protocol::errors::InvalidArgs;
    EXPECT_EQ(create(client, session, "Big", {{"a", "1"}}, std::string(kMaxSecretSize + 1, 'x')), invalid);
    const std::string encrypted = client.openEncrypted();
    EXPECT_EQ(create(client, encrypted, "Big", {{"a", "1"}}, std::string(kMaxSecretSize + 64, 'x')), invalid);
    protocol::Attributes many;
    for (size_t i = 0; i <= kMaxAttributes; ++i)
        many["a" + std::to_string(i)] = "1";
    EXPECT_EQ(create(client, session, "Many", many, "x"), invalid);
    EXPECT_EQ(create(client, session, "Long", {{std::string(kMaxAttributeNameSize + 1, 'k'), "1"}}, "x"), invalid);
    EXPECT_EQ(create(client, session, "Long", {{"k", std::string(kMaxAttributeValueSize + 1, 'v')}}, "x"), invalid);
    EXPECT_EQ(create(client, session, std::string(kMaxLabelSize + 1, 'l'), {{"a", "1"}}, "x"), invalid);
    EXPECT_TRUE(store.entries().empty());

    // At the limits it is stored.
    const std::string item = create(client, session, "Fits", {{"a", "1"}}, std::string(kMaxSecretSize, 'x'));
    ASSERT_EQ(item.rfind("/org/", 0), 0u) << item;
    EXPECT_EQ(secretOf(client, item, session)->size(), kMaxSecretSize);
}

TEST_F(ServerTest, AClientCannotWritePasskeyFields)
{
    Client client(loop);
    const std::string session = client.openPlain();
    const std::string invalid = std::string("error ") + protocol::errors::InvalidArgs;
    const std::string relyingParty = std::string(compat::PasskeyFieldPrefixes[0]) + "_RELYING_PARTY";
    const std::string userName = std::string(compat::PasskeyFieldPrefixes[1]) + "_USERNAME";
    EXPECT_EQ(create(client, session, "Site", {{relyingParty, "example.org"}}, "x"), invalid);
    EXPECT_EQ(create(client, session, "Site", {{userName, "sam"}}, "x"), invalid);
    const std::string item = create(client, session, "Site", {{"a", "1"}}, "x");
    EXPECT_TRUE(client.setProperty(item, protocol::ItemInterface, "Attributes",
                                   dbus::Variant(protocol::Attributes{{relyingParty, "example.org"}}))
                    .isError());
    EXPECT_EQ(store.entries().front().entry->field(relyingParty), nullptr);
}
