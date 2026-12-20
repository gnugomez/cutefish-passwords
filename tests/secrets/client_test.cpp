// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The provider driven by the desktop's own command-line client of the
// Secret Service, as programs use it through its library: session
// negotiation, the default alias, CreateItem with replace, the
// "xdg:schema" attribute, SearchItems, prompts.

#include "secrets/server.h"

#include "support.h"

#include "base/process.h"

#include <gtest/gtest.h>

#include <cstdlib>

using namespace passwords;
using namespace passwords::secrets;
using namespace passwords::secrets::test;
using namespace std::chrono_literals;

namespace {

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
        server = std::make_unique<Server>(store, prompter, bus.get(), options, &loop);
        ASSERT_TRUE(server->publish());
        ASSERT_EQ(server->claim(), Server::Claim::Owned);
#endif
    }

    // Starts the client with an environment of its own: the private bus
    // and a scratch home, nothing else of the user's.
    std::unique_ptr<cutefish::base::Process> start(ClientRun& run, const std::vector<std::string>& arguments,
                                                   const std::string& input = {})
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
        EXPECT_TRUE(process->start(PASSWORDS_TEST_SECRET_CLIENT, arguments));
        return process;
#else
        (void)run;
        (void)arguments;
        (void)input;
        return nullptr;
#endif
    }

    ClientRun run(const std::vector<std::string>& arguments, const std::string& input = {})
    {
        ClientRun result;
        auto process = start(result, arguments, input);
        EXPECT_TRUE(runUntil(loop, [&result] { return result.finished; }, 30s)) << arguments.front();
        return result;
    }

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
    char* resolved = ::realpath(PASSWORDS_TEST_SECRET_CLIENT, nullptr);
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
    ClientRun locked = run({"lock", "--collection=/org/freedesktop/secrets/collection/login"});
    EXPECT_EQ(locked.exitCode, 0) << locked.error;
    EXPECT_FALSE(store.isUnlocked());
}

} // namespace
