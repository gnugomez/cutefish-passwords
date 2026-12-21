// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/mapping.h"
#include "secrets/server.h"

#include "support.h"

#include <gtest/gtest.h>

#include <csignal>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace passwords;
using namespace passwords::secrets;
using namespace passwords::secrets::test;
using namespace std::chrono_literals;

namespace {

const char* kRequest = "/org/freedesktop/portal/desktop/request/1_7/t";

class PortalTest : public testing::Test
{
protected:
    void SetUp() override
    {
        const std::string problem = privateBusProblem();
        ASSERT_TRUE(problem.empty()) << problem;
        bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(bus);
        ServerOptions options;
        options.quietAfterDismiss = 1s;
        fakeTime.use(options);
        options.saveWait = 2s;
        server = std::make_unique<Server>(store, prompter, bus.get(), options, &loop);
        ASSERT_TRUE(server->publish());
        ASSERT_EQ(server->claim(), Server::Claim::Owned);
    }

    struct Answer
    {
        uint32_t response = 99;
        std::string bytes;
    };

    // Calls RetrieveSecret as the desktop portal does, and reads what was
    // written to the descriptor once the call is answered.
    std::optional<dbus::Reply> start(Client& client, const std::string& appId, int& readEnd)
    {
        int ends[2];
        EXPECT_EQ(::pipe2(ends, O_CLOEXEC), 0);
        readEnd = ends[0];
        pending = client.start(reply, protocol::PortalPath, protocol::PortalSecretInterface, "RetrieveSecret",
                               dbus::ObjectPath{kRequest}, appId, dbus::UnixFd::adopt(ends[1]), dbus::VariantMap{});
        return std::nullopt;
    }

    Answer finish(int readEnd)
    {
        EXPECT_TRUE(runUntil(loop, [this] { return reply.has_value(); }));
        Answer answer;
        uint32_t response = 99;
        dbus::VariantMap results;
        if (reply && reply->read(response, results))
            answer.response = response;
        reply.reset();
        pending.reset();
        char buffer[256];
        ssize_t count = 0;
        while ((count = ::read(readEnd, buffer, sizeof buffer)) > 0)
            answer.bytes.append(buffer, size_t(count));
        ::close(readEnd);
        return answer;
    }

    // Hands `fd` (taken) to RetrieveSecret; the response, 99 without one.
    uint32_t retrieveInto(Client& client, const std::string& appId, int fd)
    {
        pending = client.start(reply, protocol::PortalPath, protocol::PortalSecretInterface, "RetrieveSecret",
                               dbus::ObjectPath{kRequest}, appId, dbus::UnixFd::adopt(fd), dbus::VariantMap{});
        EXPECT_TRUE(runUntil(loop, [this] { return reply.has_value(); }));
        uint32_t response = 99;
        dbus::VariantMap results;
        if (reply)
            reply->read(response, results);
        reply.reset();
        pending.reset();
        return response;
    }

    Answer retrieve(Client& client, const std::string& appId)
    {
        int readEnd = -1;
        start(client, appId, readEnd);
        return finish(readEnd);
    }

    FakeTime fakeTime;
    cutefish::base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus;
    MemoryStore store;
    FakePrompter prompter{&store};
    std::unique_ptr<Server> server;
    std::optional<dbus::Reply> reply;
    dbus::PendingCall pending;
};

TEST_F(PortalTest, ANewAppGetsASecretThatStaysTheSame)
{
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    const Answer first = retrieve(portal, "org.example.Notes");
    EXPECT_EQ(first.response, 0u);
    EXPECT_EQ(first.bytes.size(), 64u);

    ASSERT_EQ(store.entries().size(), 1u);
    const model::Entry& entry = *store.entries()[0].entry;
    EXPECT_EQ(entry.value("app_id"), "org.example.Notes");
    EXPECT_EQ(entry.value("xdg:schema"), "org.freedesktop.portal.Secret");
    EXPECT_EQ(secretOf(entry).value, first.bytes);

    const Answer again = retrieve(portal, "org.example.Notes");
    EXPECT_EQ(again.response, 0u);
    EXPECT_EQ(again.bytes, first.bytes);
    EXPECT_EQ(store.entries().size(), 1u);

    const Answer other = retrieve(portal, "org.example.Other");
    EXPECT_EQ(other.response, 0u);
    EXPECT_NE(other.bytes, first.bytes);
    EXPECT_EQ(store.entries().size(), 2u);
}

TEST_F(PortalTest, AnImportedSecretIsHandedOutAsItIs)
{
    model::Entry imported;
    imported.setValue(model::fields::Title, "Application key for org.example.Notes");
    imported.setValue("app_id", "org.example.Notes");
    ItemChange change;
    change.secret = SecretValue{std::string("\x01\x02\xff\x00\x10", 5), "text/plain"};
    ASSERT_FALSE(applyChange(imported, change));
    store.putExternally(imported);

    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    const Answer answer = retrieve(portal, "org.example.Notes");
    EXPECT_EQ(answer.response, 0u);
    EXPECT_EQ(answer.bytes, std::string("\x01\x02\xff\x00\x10", 5));
    EXPECT_EQ(store.entries().size(), 1u);
}

TEST_F(PortalTest, LockedWaitsForTheUnlockAndNamesTheApp)
{
    store.setUnlocked(false);
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    int readEnd = -1;
    start(portal, "org.example.Notes", readEnd);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isOpen(); }));
    EXPECT_EQ(server->portalRequestCount(), 1u);
    runFor(loop, 100ms);
    EXPECT_FALSE(reply.has_value());
    ASSERT_TRUE(prompter.answer(true));
    const Answer answer = finish(readEnd);
    EXPECT_EQ(answer.response, 0u);
    EXPECT_EQ(answer.bytes.size(), 64u);
    EXPECT_EQ(server->portalRequestCount(), 0u);
}

TEST_F(PortalTest, DismissedOrClosedIsCancelled)
{
    store.setUnlocked(false);
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    int readEnd = -1;
    start(portal, "org.example.Notes", readEnd);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isOpen(); }));
    ASSERT_TRUE(prompter.answer(false));
    Answer answer = finish(readEnd);
    EXPECT_EQ(answer.response, 1u);
    EXPECT_TRUE(answer.bytes.empty());
    EXPECT_TRUE(store.entries().empty());

    // After the quiet time: the portal closes the request itself.
    fakeTime.pass(1100ms);
    start(portal, "org.example.Notes", readEnd);
    ASSERT_TRUE(runUntil(loop, [this] { return prompter.isOpen(); }));
    EXPECT_TRUE(portal.call(kRequest, protocol::PortalRequestInterface, "Close"));
    answer = finish(readEnd);
    EXPECT_EQ(answer.response, 1u);
}

TEST_F(PortalTest, AnAppWithoutAnIdIsRefused)
{
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    const Answer answer = retrieve(portal, "");
    EXPECT_EQ(answer.response, 2u);
    EXPECT_TRUE(store.entries().empty());
}

TEST_F(PortalTest, AFailedSaveHandsNothingOut)
{
    store.stateAfterWrite = WriteState{WriteState::Kind::Failed, "disk full"};
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    int readEnd = -1;
    start(portal, "org.example.Notes", readEnd);
    // The save fails, is tried again, and is waited for no longer.
    ASSERT_TRUE(runUntil(loop, [this] { return fakeTime.timers.running(2s) == 1; }));
    EXPECT_FALSE(reply.has_value());
    EXPECT_EQ(fakeTime.timers.fire(2s), 1u);
    const Answer answer = finish(readEnd);
    EXPECT_EQ(answer.response, 2u);
    EXPECT_TRUE(answer.bytes.empty());
}

TEST_F(PortalTest, AnyoneButThePortalIsRefusedWithoutACard)
{
    Client other(loop);
    int readEnd = -1;
    start(other, "org.example.Notes", readEnd);
    ASSERT_TRUE(runUntil(loop, [this] { return reply.has_value(); }));
    EXPECT_EQ(reply->error().name, protocol::errors::AccessDenied);
    reply.reset();
    pending.reset();
    ::close(readEnd);
    EXPECT_TRUE(store.entries().empty());

    // Locked, nothing asks either.
    store.setUnlocked(false);
    start(other, "org.example.Notes", readEnd);
    ASSERT_TRUE(runUntil(loop, [this] { return reply.has_value(); }));
    EXPECT_EQ(reply->error().name, protocol::errors::AccessDenied);
    ::close(readEnd);
    EXPECT_EQ(prompter.asked, 0);
    EXPECT_EQ(server->portalRequestCount(), 0u);
}

TEST_F(PortalTest, OnlyThePortalsCurrentOwnerIsAnswered)
{
    Client first(loop);
    ASSERT_TRUE(first.own(protocol::PortalFrontendName));
    EXPECT_EQ(retrieve(first, "org.example.Notes").response, 0u);

    // The portal restarts under another connection.
    first.release(protocol::PortalFrontendName);
    Client second(loop);
    ASSERT_TRUE(second.own(protocol::PortalFrontendName));
    int readEnd = -1;
    start(first, "org.example.Notes", readEnd);
    ASSERT_TRUE(runUntil(loop, [this] { return reply.has_value(); }));
    EXPECT_EQ(reply->error().name, protocol::errors::AccessDenied);
    reply.reset();
    pending.reset();
    ::close(readEnd);
    const Answer answer = retrieve(second, "org.example.Notes");
    EXPECT_EQ(answer.response, 0u);
    EXPECT_EQ(answer.bytes.size(), 64u);
}

} // namespace

TEST_F(PortalTest, ADescriptorWhoseReaderWentFailsThatRequestOnly)
{
    // The test runner ignores the signal a write to such a descriptor
    // raises; the provider must not depend on that.
    struct DefaultBrokenPipe
    {
        DefaultBrokenPipe() { previous = std::signal(SIGPIPE, SIG_DFL); }
        ~DefaultBrokenPipe() { std::signal(SIGPIPE, previous); }
        void (*previous)(int) = nullptr;
    } brokenPipe;
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    // A pipe whose read end the app closed: no signal ends the provider.
    int ends[2];
    ASSERT_EQ(::pipe2(ends, O_CLOEXEC), 0);
    ::close(ends[0]);
    EXPECT_EQ(retrieveInto(portal, "org.example.Notes", ends[1]), 2u);
    // The same with a socket, for a secret that exists already.
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair), 0);
    ::close(pair[0]);
    EXPECT_EQ(retrieveInto(portal, "org.example.Notes", pair[1]), 2u);

    const Answer answer = retrieve(portal, "org.example.Notes");
    EXPECT_EQ(answer.response, 0u);
    EXPECT_EQ(answer.bytes.size(), 64u);
}

TEST_F(PortalTest, AFullDescriptorFailsWithoutWaiting)
{
    Client portal(loop);
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    EXPECT_EQ(retrieve(portal, "org.example.Notes").response, 0u);

    // A pipe the app filled and never reads, handed over blocking.
    int ends[2];
    ASSERT_EQ(::pipe2(ends, O_CLOEXEC | O_NONBLOCK), 0);
    const std::string chunk(4096, 'f');
    while (::write(ends[1], chunk.data(), chunk.size()) > 0) {
    }
    ASSERT_EQ(::fcntl(ends[1], F_SETFL, 0), 0);
    EXPECT_EQ(retrieveInto(portal, "org.example.Notes", ends[1]), 2u);
    ::close(ends[0]);

    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair), 0);
    while (::send(pair[1], chunk.data(), chunk.size(), MSG_DONTWAIT) > 0) {
    }
    EXPECT_EQ(retrieveInto(portal, "org.example.Notes", pair[1]), 2u);
    ::close(pair[0]);

    EXPECT_EQ(retrieve(portal, "org.example.Notes").response, 0u);
}
