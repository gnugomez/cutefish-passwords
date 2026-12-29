// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The provider driven by the desktop's own command-line client of the
// Secret Service, as programs use it through its library: session
// negotiation, the default alias, CreateItem with replace, the
// "xdg:schema" attribute, SearchItems, prompts.

#include "secrets/access.h"
#include "secrets/server.h"

#include "support.h"

#include "base/process.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>

using namespace passwords;
using namespace passwords::secrets;
using namespace passwords::secrets::test;
using namespace std::chrono_literals;

namespace {

#ifdef PASSWORDS_TEST_SECRET_CLIENT
constexpr const char* kClient = PASSWORDS_TEST_SECRET_CLIENT;
#else
// Every test here is skipped without the client.
constexpr const char* kClient = "";
#endif

struct ClientRun
{
    bool finished = false;
    int exitCode = -1;
    std::string output;
    std::string error;
};

class ClientTest : public testing::Test
{
protected:
    void SetUp() override
    {
#ifndef PASSWORDS_TEST_SECRET_CLIENT
        GTEST_SKIP() << "the command-line client is not installed";
#else
        const std::string problem = privateBusProblem();
        ASSERT_TRUE(problem.empty()) << problem;
        bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(bus);
        ServerOptions options;
        options.lookupWait = 5s;
        options.quietAfterDismiss = 1s;
        fakeTime.use(options);
        server = std::make_unique<Server>(store, prompter, bus.get(), options, &loop);
        ASSERT_TRUE(server->publish());
        ASSERT_EQ(server->claim(), Server::Claim::Owned);
#endif
    }

    // Starts the client with an environment of its own: the private bus
    // and a scratch home, nothing else of the user's.
    std::unique_ptr<cutefish::base::Process> start(ClientRun& run, const std::vector<std::string>& arguments,
                                                   const std::string& input = {}, const std::string& program = {})
    {
#ifdef PASSWORDS_TEST_SECRET_CLIENT
        auto process = std::make_unique<cutefish::base::Process>(&loop);
        process->setEnvironment({
            "DBUS_SESSION_BUS_ADDRESS=" + std::string(std::getenv("DBUS_SESSION_BUS_ADDRESS")),
            "HOME=" + scratch.path(),
            "XDG_RUNTIME_DIR=" + scratch.path(),
            "XDG_DATA_HOME=" + scratch.file("data"),
            "XDG_CONFIG_HOME=" + scratch.file("config"),
            "PATH=/usr/bin:/bin",
            "LANG=C",
        });
        if (!input.empty())
            process->setStandardInput(input);
        process->onFinished = [&run, raw = process.get()](int exitCode, bool) {
            run.finished = true;
            run.exitCode = exitCode;
            run.output = raw->standardOutput();
            run.error = raw->standardError();
        };
        EXPECT_TRUE(process->start(program.empty() ? std::string(PASSWORDS_TEST_SECRET_CLIENT) : program, arguments));
        return process;
#else
        (void)run;
        (void)arguments;
        (void)input;
        (void)program;
        return nullptr;
#endif
    }

    ClientRun run(const std::vector<std::string>& arguments, const std::string& input = {},
                  const std::string& program = {})
    {
        ClientRun result;
        auto process = start(result, arguments, input, program);
        EXPECT_TRUE(runUntil(loop, [&result] { return result.finished; }, 30s)) << arguments.front();
        return result;
    }

    // The client run by `program` through a shell, as a program's
    // credential command runs it.
    ClientRun runThrough(const std::string& program, const std::string& command, const std::string& input = {})
    {
#ifdef PASSWORDS_TEST_SECRET_CLIENT
        return run({"/bin/sh", "-c", std::string(PASSWORDS_TEST_SECRET_CLIENT) + " " + command}, input, program);
#else
        (void)program;
        (void)command;
        (void)input;
        return {};
#endif
    }

    // A copy of the launcher under another name: another program.
    std::string program(const std::string& name)
    {
        const std::string path = scratch.file(name);
        std::filesystem::copy_file(PASSWORDS_TEST_LAUNCHER, path);
        std::filesystem::permissions(path, std::filesystem::perms::owner_all);
        return path;
    }

    void askBeforeAccess()
    {
        server.reset();
        ServerOptions options;
        options.lookupWait = 5s;
        options.quietAfterDismiss = 1s;
        options.askBeforeAccess = true;
        options.quietAfterDeny = 1s;
        options.allowOnceGrace = 1s;
        fakeTime.use(options);
        server = std::make_unique<Server>(store, prompter, bus.get(), options, &loop);
        ASSERT_TRUE(server->publish());
        ASSERT_EQ(server->claim(), Server::Claim::Owned);
    }

    FakeTime fakeTime;
    cutefish::base::EventLoop loop;
    ScratchDir scratch;
    MemoryStore store;
    FakePrompter prompter{&store};
    std::unique_ptr<dbus::Connection> bus;
    std::unique_ptr<Server> server;
};

TEST_F(ClientTest, StoreLookupSearchAndClear)
{
    ClientRun stored = run({"store", "--label=Mail account", "service", "mail", "user", "alice"}, "hunter2");
    ASSERT_EQ(stored.exitCode, 0) << stored.error;
    ASSERT_EQ(store.entries().size(), 1u);
    const model::Entry& entry = *store.entries().front().entry;
    EXPECT_EQ(entry.value(model::fields::Title), "Mail account");
    EXPECT_EQ(entry.value(model::fields::Password), "hunter2");
    EXPECT_EQ(entry.value("service"), "mail");
    EXPECT_EQ(entry.value("user"), "alice");
    EXPECT_EQ(server->sessionsOpened(true), 1u) << "the client negotiates the encrypted algorithm first";
    EXPECT_EQ(server->sessionsOpened(false), 0u);

    ClientRun found = run({"lookup", "service", "mail", "user", "alice"});
    ASSERT_EQ(found.exitCode, 0) << found.error;
    EXPECT_EQ(found.output.substr(0, 7), "hunter2");

    // Storing again replaces.
    ASSERT_EQ(run({"store", "--label=Mail account", "service", "mail", "user", "alice"}, "rotated").exitCode, 0);
    EXPECT_EQ(store.entries().size(), 1u);
    EXPECT_EQ(run({"lookup", "service", "mail", "user", "alice"}).output.substr(0, 7), "rotated");

    ASSERT_EQ(run({"store", "--label=Other", "service", "mail", "user", "bob"}, "pw2").exitCode, 0);
    ClientRun searched = run({"search", "--all", "service", "mail"});
    ASSERT_EQ(searched.exitCode, 0) << searched.error;
    EXPECT_NE(searched.output.find("label = Mail account"), std::string::npos) << searched.output;
    EXPECT_NE(searched.output.find("label = Other"), std::string::npos);
    EXPECT_NE(searched.output.find("secret = pw2"), std::string::npos);
    EXPECT_NE(searched.error.find("attribute.user = bob"), std::string::npos) << searched.error;

    ClientRun missing = run({"lookup", "service", "mail", "user", "carol"});
    EXPECT_NE(missing.exitCode, 0);
    EXPECT_TRUE(missing.output.empty());

    ASSERT_EQ(run({"clear", "service", "mail", "user", "alice"}).exitCode, 0);
    EXPECT_EQ(store.entries().size(), 1u);
    EXPECT_NE(run({"lookup", "service", "mail", "user", "alice"}).exitCode, 0);

    // Every client's session went with its connection.
    ASSERT_TRUE(runUntil(loop, [this] { return server->sessionCount() == 0 && server->clientCount() == 0; }));
}

TEST_F(ClientTest, LookupWhileLockedAsksOnceAndAnswersAfterTheUnlock)
{
    ASSERT_EQ(run({"store", "--label=Key", "app", "browser"}, "storage key").exitCode, 0);
    store.setUnlocked(false);

    ClientRun first;
    ClientRun second;
    auto a = start(first, {"lookup", "app", "browser"});
    auto b = start(second, {"lookup", "app", "browser"});
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isOpen() && server->waitingCallCount() == 2; }, 20s));
    runFor(loop, 100ms);
    EXPECT_EQ(prompter.asked, 1);
    EXPECT_FALSE(first.finished || second.finished);
    char* resolved = ::realpath(kClient, nullptr);
    ASSERT_TRUE(resolved);
    EXPECT_EQ(prompter.callers.front().executable, resolved);
    std::free(resolved);
    EXPECT_TRUE(prompter.callers.front().pinned || !prompter.callers.front().processId);

    prompter.answer(true);
    ASSERT_TRUE(runUntil(loop, [&] { return first.finished && second.finished; }, 20s));
    EXPECT_EQ(first.exitCode, 0) << first.error;
    EXPECT_EQ(first.output.substr(0, 11), "storage key");
    EXPECT_EQ(second.output.substr(0, 11), "storage key");
}

TEST_F(ClientTest, DismissedLookupIsAnErrorNotAMiss)
{
    ASSERT_EQ(run({"store", "--label=Key", "app", "browser"}, "storage key").exitCode, 0);
    store.setUnlocked(false);
    prompter.mode = FakePrompter::Mode::Dismiss;
    ClientRun looked = run({"lookup", "app", "browser"});
    EXPECT_NE(looked.exitCode, 0);
    EXPECT_TRUE(looked.output.empty());
    EXPECT_NE(looked.error.find("locked"), std::string::npos) << looked.error;
    EXPECT_EQ(prompter.asked, 1);
}

TEST_F(ClientTest, StoreWhileLockedGoesThroughThePrompt)
{
    store.setUnlocked(false);
    prompter.mode = FakePrompter::Mode::Unlock;
    ClientRun stored = run({"store", "--label=Later", "k", "v"}, "value");
    ASSERT_EQ(stored.exitCode, 0) << stored.error;
    EXPECT_EQ(prompter.asked, 1);
    ASSERT_EQ(store.entries().size(), 1u);
    EXPECT_EQ(store.entries().front().entry->value(model::fields::Password), "value");
}

TEST_F(ClientTest, SearchWithUnlockWhileLocked)
{
    ASSERT_EQ(run({"store", "--label=One", "group", "g"}, "1").exitCode, 0);
    ASSERT_EQ(run({"store", "--label=Two", "group", "g", "n", "2"}, "2").exitCode, 0);
    store.setUnlocked(false);
    prompter.mode = FakePrompter::Mode::Unlock;
    ClientRun searched = run({"search", "--all", "--unlock", "group", "g"});
    ASSERT_EQ(searched.exitCode, 0) << searched.error;
    EXPECT_NE(searched.output.find("secret = 1"), std::string::npos) << searched.output;
    EXPECT_NE(searched.output.find("secret = 2"), std::string::npos);
    EXPECT_EQ(prompter.asked, 1);
}

TEST_F(ClientTest, LockFromTheClient)
{
    ASSERT_EQ(run({"store", "--label=One", "group", "g"}, "1").exitCode, 0);
    // Versions of the client disagree on how to name a collection.
    ClientRun locked = run({"lock"});
    EXPECT_EQ(locked.exitCode, 0) << locked.error;
    EXPECT_FALSE(store.isUnlocked());
}

// Two programs on the private bus are two copies of the launcher under
// other names, each running the client through a shell.
TEST_F(ClientTest, EachProgramThroughTheClientHasItsOwnAccess)
{
    askBeforeAccess();
    const std::string mail = program("mail-reader");
    const std::string chat = program("chat-client");
    char* resolved = ::realpath(kClient, nullptr);
    ASSERT_TRUE(resolved);
    const std::string helper = resolved;
    std::free(resolved);
    const Program mailProgram{Program::Kind::Executable, mail, helper};
    const Program chatProgram{Program::Kind::Executable, chat, helper};

    ClientRun stored = runThrough(mail, "store --label=Mail service mail", "hunter2");
    ASSERT_EQ(stored.exitCode, 0) << stored.error;
    ASSERT_EQ(store.entries().size(), 1u);
    EXPECT_EQ(accessListOf(*store.entries().front().entry).programs, std::vector<Program>{mailProgram});
    ClientRun own = runThrough(mail, "lookup service mail");
    ASSERT_EQ(own.exitCode, 0) << own.error;
    EXPECT_EQ(own.output.substr(0, 7), "hunter2");
    EXPECT_TRUE(prompter.accessRequests.empty());

    // Another program through the same client is asked about.
    prompter.accessAnswer = AccessDecision::Deny;
    ClientRun denied = runThrough(chat, "lookup service mail");
    EXPECT_NE(denied.exitCode, 0);
    EXPECT_TRUE(denied.output.empty());
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    EXPECT_EQ(prompter.accessRequests[0].caller.program, chatProgram);
    ASSERT_EQ(prompter.accessRequests[0].items.size(), 1u);
    EXPECT_EQ(prompter.accessRequests[0].items[0].label, "Mail");
    // Quiet for a while after the denial.
    EXPECT_NE(runThrough(chat, "lookup service mail").exitCode, 0);
    EXPECT_EQ(prompter.accessRequests.size(), 1u);

    fakeTime.pass(1100ms);
    prompter.accessAnswer = AccessDecision::AlwaysAllow;
    ClientRun allowed = runThrough(chat, "lookup service mail");
    ASSERT_EQ(allowed.exitCode, 0) << allowed.error;
    EXPECT_EQ(allowed.output.substr(0, 7), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), 2u);
    prompter.accessAnswer.reset();
    EXPECT_EQ(runThrough(chat, "lookup service mail").output.substr(0, 7), "hunter2");
    EXPECT_EQ(prompter.accessRequests.size(), 2u);

    // Run by this test itself, the client is this program's: asked again.
    prompter.accessAnswer = AccessDecision::AllowOnce;
    ClientRun direct = run({"lookup", "service", "mail"});
    ASSERT_EQ(direct.exitCode, 0) << direct.error;
    ASSERT_EQ(prompter.accessRequests.size(), 3u);
    EXPECT_EQ(prompter.accessRequests[2].caller.program.kind, Program::Kind::Executable);
    EXPECT_EQ(prompter.accessRequests[2].caller.program.helper, helper);
    EXPECT_EQ(prompter.accessRequests[2].caller.program.path, std::filesystem::read_symlink("/proc/self/exe").string());

    // Storing over another program's item asks too.
    prompter.accessAnswer = AccessDecision::Deny;
    fakeTime.pass(1100ms);
    EXPECT_NE(run({"store", "--label=Mail", "service", "mail"}, "evil").exitCode, 0);
    EXPECT_EQ(store.entries().front().entry->value(model::fields::Password), "hunter2");
}

TEST_F(ClientTest, AnotherProgramsSearchAsksOnceForAllItems)
{
    askBeforeAccess();
    const std::string mail = program("mail-reader");
    const std::string chat = program("chat-client");
    ASSERT_EQ(runThrough(mail, "store --label=One group g", "1").exitCode, 0);
    ASSERT_EQ(runThrough(mail, "store --label=Two group g n 2", "2").exitCode, 0);
    prompter.accessAnswer = AccessDecision::AllowOnce;
    ClientRun searched = runThrough(chat, "search --all --unlock group g");
    ASSERT_EQ(searched.exitCode, 0) << searched.error;
    EXPECT_NE(searched.output.find("secret = 1"), std::string::npos) << searched.output;
    EXPECT_NE(searched.output.find("secret = 2"), std::string::npos) << searched.output;
    ASSERT_EQ(prompter.accessRequests.size(), 1u);
    EXPECT_EQ(prompter.accessRequests[0].items.size(), 2u);
}

} // namespace
