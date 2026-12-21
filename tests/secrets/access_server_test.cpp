// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// Per-item access over the bus: each client connection is made to look
// like the program the test says.

#include "secrets/access.h"
#include "secrets/server.h"

#include "child_process.h"
#include "support.h"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <unistd.h>

using namespace passwords;
using namespace passwords::secrets;
using namespace passwords::secrets::test;
using namespace std::chrono_literals;

namespace {

const std::string kDefault = std::string(protocol::AliasPrefix) + "default";
const Program kMail{Program::Kind::Executable, "/usr/bin/mail-reader", ""};
const Program kChat{Program::Kind::Executable, "/usr/bin/chat", ""};
const Program kBackup{Program::Kind::Executable, "/usr/bin/backup", "/usr/bin/helper"};

class AccessTest : public testing::Test
{
protected:
    void SetUp() override
    {
        const std::string problem = privateBusProblem();
        ASSERT_TRUE(problem.empty()) << problem;
        bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(bus);
        prompter.unlockStore = [this] { store.setUnlocked(true); };
        startServer();
    }

    void TearDown() override { server.reset(); }

    void startServer()
    {
        ServerOptions options;
        options.lookupWait = 3s;
        options.quietAfterDismiss = 1s;
        options.saveWait = 2s;
        options.askBeforeAccess = true;
        options.accessWait = 3s;
        options.allowOnceGrace = 2s;
        fakeTime.use(options);
        options.quietAfterDeny = 1s;
        options.identify = [this](const std::string& name, std::function<void(Caller)> done) {
            Caller caller;
            caller.busName = name;
            if (const auto found = programs.find(name); found != programs.end())
                caller.program = found->second;
            if (const auto found = callers.find(name); found != callers.end())
                caller = found->second;
            ++identified;
            done(caller);
            return dbus::PendingCall{};
        };
        if (adjust)
            adjust(options);
        server = std::make_unique<Server>(store, prompter, bus.get(), options, &loop);
        ASSERT_TRUE(server->publish());
        ASSERT_EQ(server->claim(), Server::Claim::Owned);
    }

    std::unique_ptr<Client> as(const Program& program)
    {
        auto client = std::make_unique<Client>(loop);
        programs[client->name()] = program;
        return client;
    }

    std::string create(Client& client, const std::string& session, const std::string& label,
                       const protocol::Attributes& attributes, const std::string& value, bool replace = true)
    {
        const dbus::VariantMap properties{{protocol::ItemLabelProperty, dbus::Variant(label)},
                                          {protocol::ItemAttributesProperty, dbus::Variant(attributes)}};
        const dbus::Reply reply = client.call(kDefault, protocol::CollectionInterface, "CreateItem", properties,
                                              client.secret(session, value), replace);
        dbus::ObjectPath item;
        dbus::ObjectPath prompt;
        if (!reply.read(item, prompt))
            return "error " + reply.error().name;
        return item.path;
    }

    // The secret, or "error <name>".
    std::string read(Client& client, const std::string& session, const std::string& item)
    {
        const dbus::Reply reply = client.call(item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session});
        protocol::Secret secret;
        if (!reply.read(secret))
            return "error " + reply.error().name;
        return client.reveal(secret).value_or("undecodable");
    }

    // Starts GetSecret; the reply lands in `into`.
    dbus::PendingCall startRead(Client& client, const std::string& session, const std::string& item,
                                std::optional<dbus::Reply>& into)
    {
        return client.start(into, item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session});
    }

    std::string valueOf(Client& client, const std::optional<dbus::Reply>& reply)
    {
        protocol::Secret secret;
        if (!reply || !reply->read(secret))
            return reply ? "error " + reply->error().name : "no reply";
        return client.reveal(secret).value_or("undecodable");
    }

    model::Uuid uuidOf(const std::string& path) const
    {
        return *protocol::uuidFromHex(std::string_view(path).substr(path.size() - 32));
    }

    std::vector<Program> listOf(const std::string& path) const
    {
        const std::optional<StoredEntry> stored = store.entry(uuidOf(path));
        return stored ? accessListOf(*stored->entry).programs : std::vector<Program>{};
    }

    std::string pathOf(const model::Uuid& uuid) const
    {
        return std::string(protocol::CollectionPrefix) + "login/" + protocol::uuidToHex(uuid);
    }

    dbus::Match watchCompleted(Client& client, std::vector<std::pair<bool, protocol::Paths>>& into)
    {
        dbus::MatchRule rule;
        rule.interface = protocol::PromptInterface;
        rule.member = "Completed";
        return client.connection()->subscribe(rule, [&into](const dbus::Message& message) {
            bool dismissed = false;
            dbus::Variant result;
            message.read(dismissed, result);
            into.emplace_back(dismissed, result.get<protocol::Paths>().value_or(protocol::Paths{}));
        });
    }

    model::Uuid putItem(const std::string& title, const protocol::Attributes& fields, const std::string& password)
    {
        model::Entry entry;
        entry.setValue(model::fields::Title, title);
        entry.setValue(model::fields::Password, password, true);
        for (const auto& [key, value] : fields)
            entry.setValue(key, value);
        return store.putExternally(std::move(entry));
    }

    FakeTime fakeTime;
    cutefish::base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus;
    MemoryStore store;
    FakePrompter prompter{&store};
    std::unique_ptr<Server> server;
    std::map<std::string, Program> programs;
    // Callers described in full, pinned to a real process.
    std::map<std::string, Caller> callers;
    int identified = 0;
    std::function<void(ServerOptions&)> adjust;
};

} // namespace

TEST_F(AccessTest, TheCreatorReadsSilentlyAndIsOnTheList)
{
    auto mail = as(kMail);
    const std::string session = mail->openPlain();
    const std::string item = create(*mail, session, "Mail", {{"service", "mail"}}, "hunter2");
    ASSERT_EQ(item.rfind("/org/", 0), 0u) << item;
    EXPECT_EQ(listOf(item), std::vector<Program>{kMail});
    EXPECT_EQ(read(*mail, session, item), "hunter2");
    EXPECT_TRUE(prompter.accessRequests.empty());
}

TEST_F(AccessTest, AnotherProgramIsAskedAndEachAnswerHoldsAsSaid)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const std::string session = chat->openPlain();

    // Deny: the read fails as locked.
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = startRead(*chat, session, item, reply);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    const AccessRequest& asked = prompter.accessRequests.back();
    EXPECT_EQ(asked.caller.program, kChat);
    EXPECT_EQ(asked.purpose, AccessRequest::Purpose::Read);
    ASSERT_EQ(asked.items.size(), 1u);
    EXPECT_EQ(asked.items[0].label, "Mail");
    EXPECT_FALSE(reply.has_value());
    prompter.answerAccess(AccessDecision::Deny);
    ASSERT_TRUE(runUntil(loop, [&reply] { return reply.has_value(); }));
    EXPECT_EQ(valueOf(*chat, reply), std::string("error ") + protocol::errors::IsLocked);
    fakeTime.pass(1100ms);

    // Allow Once: this read, and the same connection for a while.
    prompter.accessAnswer = AccessDecision::AllowOnce;
    EXPECT_EQ(read(*chat, session, item), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), 2u);
    EXPECT_EQ(read(*chat, session, item), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), 2u);
    EXPECT_TRUE(listOf(item) == std::vector<Program>{kMail});
    // Another process of the same program asks.
    auto again = as(kChat);
    prompter.accessAnswer = AccessDecision::Deny;
    EXPECT_EQ(read(*again, again->openPlain(), item), std::string("error ") + protocol::errors::IsLocked);
    EXPECT_EQ(prompter.accessRequests.size(), 3u);
    // The grace ends.
    fakeTime.pass(2100ms);
    EXPECT_EQ(read(*chat, session, item), std::string("error ") + protocol::errors::IsLocked);

    // Always Allow: on the list, for every later process of the program.
    fakeTime.pass(1100ms);
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    EXPECT_EQ(read(*chat, session, item), "hunter2");
    EXPECT_EQ(listOf(item), (std::vector<Program>{kChat, kMail}));
    prompter.accessAnswer.reset();
    const size_t before = prompter.accessRequests.size();
    auto later = as(kChat);
    EXPECT_EQ(read(*later, later->openPlain(), item), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), before);
}

TEST_F(AccessTest, AlwaysAllowOutlivesLockingAndAllowOnceDoesNot)
{
    auto mail = as(kMail);
    const std::string first = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "one");
    const std::string second = create(*mail, mail->openPlain(), "News", {{"service", "news"}}, "two");
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    EXPECT_EQ(read(*chat, session, first), "one");
    prompter.accessAnswer = AccessDecision::AllowOnce;
    EXPECT_EQ(read(*chat, session, second), "two");

    store.setUnlocked(false);
    runFor(loop, 50ms);
    store.setUnlocked(true);
    runFor(loop, 50ms);
    prompter.accessAnswer.reset();
    const size_t before = prompter.accessRequests.size();
    const std::string session2 = chat->openPlain();
    EXPECT_EQ(read(*chat, session2, first), "one");
    EXPECT_EQ(prompter.accessRequests.size(), before);
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = startRead(*chat, session2, second, reply);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    prompter.answerAccess(AccessDecision::Deny);
    ASSERT_TRUE(runUntil(loop, [&reply] { return reply.has_value(); }));
}

TEST_F(AccessTest, ABatchIsOneCardAndDeniedItemsAreLeftOut)
{
    auto mail = as(kMail);
    const std::string mailSession = mail->openPlain();
    const std::string a = create(*mail, mailSession, "A", {{"n", "a"}}, "1");
    const std::string b = create(*mail, mailSession, "B", {{"n", "b"}}, "2");
    auto chat = as(kChat);
    const std::string own = create(*chat, chat->openPlain(), "Own", {{"n", "own"}}, "3");
    const std::string session = chat->openPlain();

    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = chat->start(reply, protocol::ServicePath, protocol::ServiceInterface, "GetSecrets",
                                         protocol::Paths{dbus::ObjectPath{a}, dbus::ObjectPath{own},
                                                         dbus::ObjectPath{b}},
                                         dbus::ObjectPath{session});
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    ASSERT_EQ(prompter.accessRequests[0].items.size(), 2u);
    EXPECT_EQ(prompter.accessRequests[0].items[0].label, "A");
    EXPECT_EQ(prompter.accessRequests[0].items[1].label, "B");
    prompter.answerAccess(AccessDecision::Deny);
    ASSERT_TRUE(runUntil(loop, [&reply] { return reply.has_value(); }));
    std::map<dbus::ObjectPath, protocol::Secret> secrets;
    ASSERT_TRUE(reply->read(secrets)) << reply->error().name;
    ASSERT_EQ(secrets.size(), 1u);
    EXPECT_EQ(chat->reveal(secrets.begin()->second), "3");
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
}

TEST_F(AccessTest, ADenialKeepsTheProgramQuietForAWhile)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    prompter.accessAnswer = AccessDecision::Deny;
    for (int attempt = 0; attempt < 5; ++attempt)
        EXPECT_EQ(read(*chat, session, item), std::string("error ") + protocol::errors::IsLocked);
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
    // Another process of the same program is quiet too; another program not.
    auto again = as(kChat);
    EXPECT_EQ(read(*again, again->openPlain(), item), std::string("error ") + protocol::errors::IsLocked);
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
    fakeTime.pass(1100ms);
    prompter.accessAnswer = AccessDecision::AllowOnce;
    EXPECT_EQ(read(*chat, session, item), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), 2u);
}

TEST_F(AccessTest, TwoProgramsAreAskedOneAfterTheOther)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    auto backup = as(kBackup);
    const std::string chatSession = chat->openPlain();
    const std::string backupSession = backup->openPlain();
    std::optional<dbus::Reply> fromChat;
    std::optional<dbus::Reply> fromBackup;
    std::optional<dbus::Reply> fromChatAgain;
    dbus::PendingCall first = startRead(*chat, chatSession, item, fromChat);
    dbus::PendingCall second = startRead(*backup, backupSession, item, fromBackup);
    dbus::PendingCall third = startRead(*chat, chatSession, item, fromChatAgain);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen() && server->accessQueueLength() == 2; }));
    runFor(loop, 100ms);
    // One card, for the first program; its second call joined it.
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    EXPECT_EQ(prompter.accessRequests[0].caller.program, kChat);
    EXPECT_EQ(server->accessQueueLength(), 2u);
    prompter.answerAccess(AccessDecision::AllowOnce);
    ASSERT_TRUE(runUntil(loop, [&] { return fromChat && fromChatAgain && prompter.isAccessOpen(); }));
    EXPECT_EQ(valueOf(*chat, fromChat), "hunter2");
    EXPECT_EQ(valueOf(*chat, fromChatAgain), "hunter2");
    ASSERT_EQ(prompter.accessRequests.size(), 2u);
    EXPECT_EQ(prompter.accessRequests[1].caller.program, kBackup);
    EXPECT_FALSE(fromBackup.has_value());
    prompter.answerAccess(AccessDecision::Deny);
    ASSERT_TRUE(runUntil(loop, [&] { return fromBackup.has_value(); }));
    EXPECT_EQ(valueOf(*backup, fromBackup), std::string("error ") + protocol::errors::IsLocked);
}

// The way the reference client library goes: search, unlock what is locked through a prompt,
// then read. Locked first, so the unlock card comes before the access card.
TEST_F(AccessTest, LockedThenUnlockedThenAskedThroughThePrompt)
{
    const model::Uuid uuid = putItem("Mail", {{"service", "mail"}}, "hunter2");
    store.lock();
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    std::optional<dbus::Reply> found;
    dbus::PendingCall search = chat->start(found, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                           protocol::Attributes{{"service", "mail"}});
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isOpen(); }));
    EXPECT_FALSE(prompter.isAccessOpen());
    prompter.answer(true);
    ASSERT_TRUE(runUntil(loop, [&found] { return found.has_value(); }));
    protocol::Paths unlocked;
    protocol::Paths locked;
    ASSERT_TRUE(found->read(unlocked, locked)) << found->error().name;
    EXPECT_TRUE(unlocked.empty());
    ASSERT_EQ(locked.size(), 1u);
    EXPECT_EQ(locked[0].path, pathOf(uuid));
    EXPECT_EQ(chat->property(locked[0].path, protocol::ItemInterface, "Locked")->get<bool>(), true);
    EXPECT_TRUE(prompter.accessRequests.empty());

    const dbus::Reply unlockReply = chat->call(protocol::ServicePath, protocol::ServiceInterface, "Unlock", locked);
    protocol::Paths open;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(unlockReply.read(open, prompt)) << unlockReply.error().name;
    EXPECT_TRUE(open.empty());
    ASSERT_NE(prompt.path, "/");
    std::vector<std::pair<bool, protocol::Paths>> completed;
    dbus::Match watch = watchCompleted(*chat, completed);
    EXPECT_FALSE(chat->call(prompt.path, protocol::PromptInterface, "Prompt", std::string()).isError());
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    prompter.answerAccess(AccessDecision::AllowOnce);
    ASSERT_TRUE(runUntil(loop, [&completed] { return !completed.empty(); }));
    EXPECT_FALSE(completed[0].first);
    ASSERT_EQ(completed[0].second.size(), 1u);
    EXPECT_EQ(completed[0].second[0].path, pathOf(uuid));
    EXPECT_EQ(chat->property(locked[0].path, protocol::ItemInterface, "Locked")->get<bool>(), false);
    std::map<dbus::ObjectPath, protocol::Secret> secrets;
    const dbus::Reply read = chat->call(protocol::ServicePath, protocol::ServiceInterface, "GetSecrets", locked,
                                        dbus::ObjectPath{session});
    ASSERT_TRUE(read.read(secrets)) << read.error().name;
    ASSERT_EQ(secrets.size(), 1u);
    EXPECT_EQ(chat->reveal(secrets.begin()->second), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
}

TEST_F(AccessTest, ADeniedPromptIsDismissed)
{
    const model::Uuid uuid = putItem("Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const dbus::Reply unlockReply = chat->call(protocol::ServicePath, protocol::ServiceInterface, "Unlock",
                                               protocol::Paths{dbus::ObjectPath{pathOf(uuid)}});
    protocol::Paths open;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(unlockReply.read(open, prompt)) << unlockReply.error().name;
    std::vector<std::pair<bool, protocol::Paths>> completed;
    dbus::Match watch = watchCompleted(*chat, completed);
    prompter.accessAnswer = AccessDecision::Deny;
    EXPECT_FALSE(chat->call(prompt.path, protocol::PromptInterface, "Prompt", std::string()).isError());
    ASSERT_TRUE(runUntil(loop, [&completed] { return !completed.empty(); }));
    EXPECT_TRUE(completed[0].first);
    EXPECT_TRUE(completed[0].second.empty());
}

TEST_F(AccessTest, ChangingOrRemovingAnotherProgramsItemAsksFirst)
{
    auto mail = as(kMail);
    const std::string mailSession = mail->openPlain();
    const std::string item = create(*mail, mailSession, "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    prompter.accessAnswer = AccessDecision::Deny;

    const dbus::Reply set = chat->call(item, protocol::ItemInterface, "SetSecret", chat->secret(session, "evil"));
    EXPECT_EQ(set.error().name, protocol::errors::AccessDenied);
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    EXPECT_EQ(prompter.accessRequests[0].purpose, AccessRequest::Purpose::Change);
    fakeTime.pass(1100ms);
    const dbus::Reply removed = chat->call(item, protocol::ItemInterface, "Delete");
    EXPECT_EQ(removed.error().name, protocol::errors::AccessDenied);
    EXPECT_EQ(prompter.accessRequests.back().purpose, AccessRequest::Purpose::Delete);
    fakeTime.pass(1100ms);
    // Storing over it with the same attributes is a change too.
    EXPECT_EQ(create(*chat, session, "Mail", {{"service", "mail"}}, "evil"),
              std::string("error ") + protocol::errors::AccessDenied);
    EXPECT_EQ(prompter.accessRequests.back().purpose, AccessRequest::Purpose::Change);
    // A property cannot wait for an answer: refused.
    EXPECT_TRUE(chat->setProperty(item, protocol::ItemInterface, "Label", dbus::Variant(std::string("Mine"))).isError());
    EXPECT_EQ(read(*mail, mailSession, item), "hunter2");
    EXPECT_EQ(mail->property(item, protocol::ItemInterface, "Label")->get<std::string>(), "Mail");
    EXPECT_FALSE(mail->setProperty(item, protocol::ItemInterface, "Label", dbus::Variant(std::string("Mail 2"))).isError());

    fakeTime.pass(1100ms);
    prompter.accessAnswer = AccessDecision::AllowOnce;
    EXPECT_EQ(create(*chat, session, "Mail", {{"service", "mail"}}, "replaced"), item);
    EXPECT_EQ(read(*mail, mailSession, item), "replaced");
    EXPECT_EQ(listOf(item), std::vector<Program>{kMail});
}

TEST_F(AccessTest, AnImportedItemAsksEachProgramOnce)
{
    const model::Uuid uuid = putItem("Imported", {{"service", "old"}}, "kept");
    const std::string item = pathOf(uuid);
    runFor(loop, 50ms);
    auto mail = as(kMail);
    const std::string session = mail->openPlain();
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    EXPECT_EQ(read(*mail, session, item), "kept");
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
    EXPECT_EQ(read(*mail, mail->openPlain(), item), "kept");
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
    auto chat = as(kChat);
    EXPECT_EQ(read(*chat, chat->openPlain(), item), "kept");
    EXPECT_EQ(prompter.accessRequests.size(), 2u);
    EXPECT_EQ(listOf(item), (std::vector<Program>{kChat, kMail}));
}

TEST_F(AccessTest, APortalSecretIsItsAppsAndAskedForByOthers)
{
    putItem("Application key for org.example.Notes", {{"app_id", "org.example.Notes"}}, "app-secret");
    runFor(loop, 50ms);
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    int ends[2];
    ASSERT_EQ(::pipe2(ends, O_CLOEXEC), 0);
    const dbus::Reply reply = portal.call(protocol::PortalPath, protocol::PortalSecretInterface, "RetrieveSecret",
                                          dbus::ObjectPath{"/org/freedesktop/portal/desktop/request/1_2/t"},
                                          std::string("org.example.Notes"), dbus::UnixFd::adopt(ends[1]),
                                          dbus::VariantMap{});
    uint32_t response = 99;
    dbus::VariantMap results;
    ASSERT_TRUE(reply.read(response, results)) << reply.error().name;
    EXPECT_EQ(response, 0u);
    char buffer[64];
    const ssize_t count = ::read(ends[0], buffer, sizeof buffer);
    ::close(ends[0]);
    EXPECT_EQ(std::string(buffer, size_t(std::max<ssize_t>(0, count))), "app-secret");
    EXPECT_TRUE(prompter.accessRequests.empty());

    auto chat = as(kChat);
    const dbus::Reply found = chat->call(protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                         protocol::Attributes{{"app_id", "org.example.Notes"}});
    protocol::Paths unlocked;
    protocol::Paths locked;
    ASSERT_TRUE(found.read(unlocked, locked));
    ASSERT_EQ(locked.size(), 1u);
    prompter.accessAnswer = AccessDecision::Deny;
    EXPECT_EQ(read(*chat, chat->openPlain(), locked[0].path), std::string("error ") + protocol::errors::IsLocked);
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
}

TEST_F(AccessTest, AnUnknownProgramAlwaysAsksAndIsNeverRemembered)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto stranger = as(Program{Program::Kind::Unknown, "", "/usr/bin/helper"});
    const std::string session = stranger->openPlain();
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    EXPECT_EQ(read(*stranger, session, item), "hunter2");
    EXPECT_EQ(prompter.accessRequests.back().caller.program.kind, Program::Kind::Unknown);
    EXPECT_EQ(listOf(item), std::vector<Program>{kMail});
    auto another = as(Program{});
    prompter.accessAnswer = AccessDecision::Deny;
    EXPECT_EQ(read(*another, another->openPlain(), item), std::string("error ") + protocol::errors::IsLocked);
    EXPECT_EQ(prompter.accessRequests.size(), 2u);

    // What an unknown program creates is its connection's only.
    const std::string own = create(*stranger, session, "Own", {{"n", "own"}}, "mine");
    EXPECT_TRUE(listOf(own).empty());
    EXPECT_EQ(read(*stranger, session, own), "mine");
    EXPECT_EQ(prompter.accessRequests.size(), 2u);
}

TEST_F(AccessTest, NoAnswerInTimeFailsAndTheAnswerCountsNextTime)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = startRead(*chat, session, item, reply);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    EXPECT_FALSE(reply.has_value());
    EXPECT_EQ(fakeTime.timers.fire(3s), 1u);
    ASSERT_TRUE(runUntil(loop, [&reply] { return reply.has_value(); }));
    EXPECT_EQ(valueOf(*chat, reply), std::string("error ") + protocol::errors::IsLocked);
    EXPECT_TRUE(prompter.isAccessOpen());
    EXPECT_TRUE(server->isAskingForAccess());
    // The program went meanwhile: a known program's card stays.
    chat->disconnect();
    runFor(loop, 100ms);
    EXPECT_TRUE(prompter.isAccessOpen());
    prompter.answerAccess(AccessDecision::AlwaysAllow);
    runFor(loop, 50ms);
    auto next = as(kChat);
    EXPECT_EQ(read(*next, next->openPlain(), item), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
}

TEST_F(AccessTest, SearchingNeverAsksAndSplitsByAccess)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const std::string own = create(*chat, chat->openPlain(), "Chat", {{"service", "chat"}}, "x");
    const dbus::Reply found = chat->call(protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                         protocol::Attributes{});
    protocol::Paths unlocked;
    protocol::Paths locked;
    ASSERT_TRUE(found.read(unlocked, locked));
    ASSERT_EQ(unlocked.size(), 1u);
    EXPECT_EQ(unlocked[0].path, own);
    ASSERT_EQ(locked.size(), 1u);
    EXPECT_EQ(locked[0].path, item);
    EXPECT_EQ(chat->property(item, protocol::ItemInterface, "Label")->get<std::string>(), "Mail");
    EXPECT_EQ(mail->property(item, protocol::ItemInterface, "Locked")->get<bool>(), false);
    const dbus::Reply inCollection = chat->call(std::string(protocol::CollectionPrefix) + "login",
                                                protocol::CollectionInterface, "SearchItems", protocol::Attributes{});
    protocol::Paths all;
    ASSERT_TRUE(inCollection.read(all));
    EXPECT_EQ(all.size(), 2u);
    EXPECT_TRUE(prompter.accessRequests.empty());
}

TEST_F(AccessTest, TurnedOffEveryProgramUsesEveryItem)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = startRead(*chat, session, item, reply);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    server->setAskBeforeAccess(false);
    ASSERT_TRUE(runUntil(loop, [&reply] { return reply.has_value(); }));
    EXPECT_EQ(valueOf(*chat, reply), "hunter2");
    EXPECT_EQ(prompter.accessWithdrawn, 1);
    EXPECT_EQ(read(*chat, session, item), "hunter2");
    const dbus::Reply found = chat->call(protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                         protocol::Attributes{});
    protocol::Paths unlocked;
    protocol::Paths locked;
    ASSERT_TRUE(found.read(unlocked, locked));
    EXPECT_TRUE(locked.empty());
    EXPECT_EQ(prompter.accessRequests.size(), 1u);
    // What is made meanwhile still records its creator.
    const std::string own = create(*chat, session, "Chat", {{"service", "chat"}}, "x");
    EXPECT_EQ(listOf(own), std::vector<Program>{kChat});
}

TEST_F(AccessTest, LockingWithdrawsTheCard)
{
    auto mail = as(kMail);
    const std::string item = create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = startRead(*chat, chat->openPlain(), item, reply);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    store.lock();
    ASSERT_TRUE(runUntil(loop, [&reply] { return reply.has_value(); }));
    EXPECT_TRUE(reply->isError());
    EXPECT_EQ(prompter.accessWithdrawn, 1);
    EXPECT_EQ(server->accessQueueLength(), 0u);
}

TEST_F(AccessTest, AlwaysAllowToReadDoesNotAllowChanging)
{
    auto mail = as(kMail);
    const std::string mailSession = mail->openPlain();
    const std::string item = create(*mail, mailSession, "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    EXPECT_EQ(read(*chat, session, item), "hunter2");
    EXPECT_EQ(listOf(item), (std::vector<Program>{kChat, kMail}));

    // Changing and deleting are asked about anew; the list is not widened
    // by a denial.
    prompter.accessAnswer = AccessDecision::Deny;
    const size_t before = prompter.accessRequests.size();
    const dbus::Reply set = chat->call(item, protocol::ItemInterface, "SetSecret", chat->secret(session, "evil"));
    EXPECT_EQ(set.error().name, protocol::errors::AccessDenied);
    ASSERT_EQ(prompter.accessRequests.size(), before + 1);
    EXPECT_EQ(prompter.accessRequests.back().purpose, AccessRequest::Purpose::Change);
    EXPECT_TRUE(chat->setProperty(item, protocol::ItemInterface, "Label", dbus::Variant(std::string("Mine"))).isError());
    EXPECT_EQ(read(*mail, mailSession, item), "hunter2");

    // Allowed always from a change card: changing, and deleting, from then on.
    fakeTime.pass(1100ms);
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    EXPECT_FALSE(chat->call(item, protocol::ItemInterface, "SetSecret", chat->secret(session, "new")).isError());
    prompter.accessAnswer.reset();
    const size_t after = prompter.accessRequests.size();
    auto later = as(kChat);
    EXPECT_FALSE(later->call(item, protocol::ItemInterface, "Delete").isError());
    EXPECT_EQ(prompter.accessRequests.size(), after);
}

TEST_F(AccessTest, AReplaceLandsOnlyOnTheItemTheUserAllowed)
{
    // The decoy comes first, so a replace matching both asks about it.
    auto chat = as(kChat);
    const std::string chatSession = chat->openPlain();
    const std::string decoy = create(*chat, chatSession, "Decoy", {{"user", "sam"}, {"kind", "decoy"}}, "x");
    auto mail = as(kMail);
    const std::string mailSession = mail->openPlain();
    const std::string victim = create(*mail, mailSession, "Bank", {{"user", "sam"}, {"kind", "bank"}}, "hunter2");
    auto backup = as(kBackup);
    const std::string session = backup->openPlain();

    const dbus::VariantMap properties{{protocol::ItemLabelProperty, dbus::Variant(std::string("Mine"))},
                                      {protocol::ItemAttributesProperty,
                                       dbus::Variant(protocol::Attributes{{"user", "sam"}})}};
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = backup->start(reply, kDefault, protocol::CollectionInterface, "CreateItem", properties,
                                           backup->secret(session, "evil"), true);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    ASSERT_EQ(prompter.accessRequests.back().items.size(), 1u);
    EXPECT_EQ(prompter.accessRequests.back().items[0].label, "Decoy");
    // While the card is up, the decoy's owner moves it out of the way.
    EXPECT_FALSE(chat->setProperty(decoy, protocol::ItemInterface, "Attributes",
                                   dbus::Variant(protocol::Attributes{{"user", "someone else"}}))
                     .isError());
    prompter.answerAccess(AccessDecision::AllowOnce);
    ASSERT_TRUE(runUntil(loop, [&reply] { return reply.has_value(); }));
    EXPECT_EQ(reply->error().name, protocol::errors::AccessDenied);
    EXPECT_EQ(read(*mail, mailSession, victim), "hunter2");
    EXPECT_EQ(mail->property(victim, protocol::ItemInterface, "Label")->get<std::string>(), "Bank");
}

TEST_F(AccessTest, AProgramThatStartedAnotherSinceItConnectedIsUnknown)
{
    auto mail = as(kMail);
    const std::string mailSession = mail->openPlain();
    const std::string item = create(*mail, mailSession, "Mail", {{"service", "mail"}}, "hunter2");

    // A connection whose process is described as the mail program, then
    // starts another program while keeping the connection.
    ChildProcess child;
    ASSERT_TRUE(child.isRunning());
    auto inherited = std::make_unique<Client>(loop);
    Caller caller = describeCaller(child.credentials(inherited->name()), ProgramRules::standard());
    ASSERT_TRUE(caller.pinned);
    caller.program = kMail;
    callers[inherited->name()] = caller;
    const std::string session = inherited->openPlain();
    EXPECT_EQ(read(*inherited, session, item), "hunter2");
    EXPECT_TRUE(prompter.accessRequests.empty());

    ASSERT_TRUE(child.exec());
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    EXPECT_EQ(read(*inherited, session, item), "hunter2");
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    EXPECT_EQ(prompter.accessRequests.back().caller.program.kind, Program::Kind::Unknown);
    // Nothing remembered for it.
    EXPECT_EQ(listOf(item), std::vector<Program>{kMail});
}

TEST_F(AccessTest, UnknownProgramsCannotPileUpCards)
{
    std::vector<model::Uuid> items;
    for (int i = 0; i < 4; ++i)
        items.push_back(putItem("Item " + std::to_string(i), {{"n", std::to_string(i)}}, "secret"));
    // One program asking about one item after another.
    auto chat = as(kChat);
    const std::string session = chat->openPlain();
    std::vector<std::optional<dbus::Reply>> replies(items.size() + 2);
    std::vector<dbus::PendingCall> calls;
    for (size_t i = 0; i < items.size(); ++i)
        calls.push_back(startRead(*chat, session, pathOf(items[i]), replies[i]));
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isAccessOpen(); }));
    runFor(loop, 50ms);
    // The first card holds the first item; the later ones joined one card.
    EXPECT_LE(server->accessQueueLength(), 2u);

    // Many unknown programs: at most the bound waits, the rest fail at once.
    std::vector<std::unique_ptr<Client>> strangers;
    std::vector<std::optional<dbus::Reply>> strangerReplies(12);
    for (int i = 0; i < 12; ++i) {
        strangers.push_back(as(Program{}));
        const std::string own = strangers.back()->openPlain();
        calls.push_back(startRead(*strangers.back(), own, pathOf(items[0]), strangerReplies[size_t(i)]));
    }
    ASSERT_TRUE(runUntil(loop, [&] {
        return std::count_if(strangerReplies.begin(), strangerReplies.end(),
                             [](const auto& reply) { return reply.has_value(); })
            == 4;
    }));
    EXPECT_EQ(server->accessQueueLength(), 2u + 8u);
    for (const auto& reply : strangerReplies) {
        if (reply) {
            EXPECT_EQ(reply->error().name, protocol::errors::IsLocked);
        }
    }
}

TEST_F(AccessTest, AStrangerCannotRenameTheGroup)
{
    auto mail = as(kMail);
    create(*mail, mail->openPlain(), "Mail", {{"service", "mail"}}, "hunter2");
    auto chat = as(kChat);
    EXPECT_TRUE(
        chat->setProperty(kDefault, protocol::CollectionInterface, "Label", dbus::Variant(std::string("Other"))).isError());
    EXPECT_TRUE(
        mail->setProperty(kDefault, protocol::CollectionInterface, "Label", dbus::Variant(std::string("Other"))).isError());
    EXPECT_EQ(store.collection().label, "Keyring");
    EXPECT_TRUE(prompter.accessRequests.empty());
}
