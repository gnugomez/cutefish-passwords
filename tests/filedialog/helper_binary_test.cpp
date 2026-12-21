// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_portal.h"

#include "filedialog/protocol.h"
#include "hardening.h"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <spawn.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace passwords::filedialog;
using passwords::filedialog::test::FakePortal;
using passwords::filedialog::test::runUntil;

namespace {

// The installed helper, started as the application starts it, against the
// fake portal on the private bus.
class HelperBinaryTest : public testing::Test
{
protected:
    void TearDown() override
    {
        if (helper > 0) {
            ::kill(helper, SIGKILL);
            ::waitpid(helper, nullptr, 0);
        }
        if (output >= 0)
            ::close(output);
    }

    void start(Request request)
    {
        int pipe[2];
        ASSERT_EQ(::pipe2(pipe, O_CLOEXEC), 0);
        std::vector<std::string> arguments = toArguments(request);
        arguments.insert(arguments.begin(), PASSWORDS_TEST_FILE_DIALOG_BINARY);
        std::vector<char*> argv;
        for (std::string& argument : arguments)
            argv.push_back(argument.data());
        argv.push_back(nullptr);
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, pipe[1], STDOUT_FILENO);
        ASSERT_EQ(::posix_spawn(&helper, argv.front(), &actions, nullptr, argv.data(), environ), 0);
        posix_spawn_file_actions_destroy(&actions);
        ::close(pipe[1]);
        output = pipe[0];
    }

    // Everything it wrote, once it ended, and how it ended.
    std::string finish(int* status = nullptr)
    {
        std::string received;
        char buffer[4096];
        ssize_t n = 0;
        while ((n = ::read(output, buffer, sizeof buffer)) > 0 || (n < 0 && errno == EINTR))
            received.append(buffer, size_t(std::max<ssize_t>(n, 0)));
        int ended = 0;
        ::waitpid(helper, &ended, 0);
        helper = 0;
        if (status)
            *status = ended;
        return received;
    }

    cutefish::base::EventLoop loop;
    FakePortal portal{loop};
    pid_t helper = 0;
    int output = -1;
};

} // namespace

TEST_F(HelperBinaryTest, AsksThePortalForTheWindowAndPrintsThePaths)
{
    Request request;
    request.mode = Mode::SaveFile;
    request.title = "Save Attachment";
    request.currentName = "Passwords backup.kdbx";
    request.parentWindow = "wayland:4f1c2a";
    start(request);
    ASSERT_TRUE(portal.waitForCall());
    EXPECT_EQ(portal.calls.front().method, "SaveFile");
    EXPECT_EQ(portal.calls.front().parentWindow, "wayland:4f1c2a");
    EXPECT_EQ(portal.calls.front().title, "Save Attachment");
    EXPECT_EQ(portal.calls.front().options["current_name"].value<std::string>(), "Passwords backup.kdbx");
    portal.answer(0, {"file:///home/sam/line%0Abreak%20%22quoted%22.kdbx"});
    int status = 0;
    EXPECT_EQ(decodeAnswer(finish(&status)),
              (Answer{Answer::Kind::Chosen, {"/home/sam/line\nbreak \"quoted\".kdbx"}, {}}));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

TEST_F(HelperBinaryTest, ANonDumpableParentsHelperIsOneThePortalAccepts)
{
    // The application is not dumpable; the helper it starts must be, for
    // the portal opens its /proc entries. Restored for the tests after.
    ASSERT_TRUE(passwords::hardening::refuseTracing());
    Request request;
    request.parentProcess = int(::getpid());
    start(request);
    ::prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    ASSERT_TRUE(portal.waitForCall());
    EXPECT_TRUE(portal.calls.front().callerRootReadable);
    portal.answer(1);
    EXPECT_EQ(decodeAnswer(finish()), Answer{});
}

TEST_F(HelperBinaryTest, TerminatedItClosesTheDialogAndSaysCancelled)
{
    start(Request{});
    ASSERT_TRUE(portal.waitForCall());
    ::kill(helper, SIGTERM);
    EXPECT_TRUE(runUntil(loop, [this] { return portal.closes == 1; }));
    int status = 0;
    EXPECT_EQ(decodeAnswer(finish(&status)), Answer{});
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

TEST_F(HelperBinaryTest, ItEndsWithTheProcessThatStartedIt)
{
    // A go-between starts the helper as its parent and then ends.
    int pipe[2];
    ASSERT_EQ(::pipe2(pipe, O_CLOEXEC), 0);
    const pid_t between = ::fork();
    if (between == 0) {
        ::dup2(pipe[1], STDOUT_FILENO);
        Request request;
        request.parentProcess = int(::getpid());
        std::vector<std::string> arguments = toArguments(request);
        arguments.insert(arguments.begin(), PASSWORDS_TEST_FILE_DIALOG_BINARY);
        std::vector<char*> argv;
        for (std::string& argument : arguments)
            argv.push_back(argument.data());
        argv.push_back(nullptr);
        pid_t started = 0;
        if (::posix_spawn(&started, argv.front(), nullptr, nullptr, argv.data(), environ) != 0)
            ::_exit(1);
        // Ended by the test once the helper has asked.
        ::pause();
        ::_exit(0);
    }
    ::close(pipe[1]);
    output = pipe[0];
    ASSERT_TRUE(portal.waitForCall());
    ::kill(between, SIGKILL);
    ::waitpid(between, nullptr, 0);
    EXPECT_TRUE(runUntil(loop, [this] { return portal.closes == 1; }));
    std::string received;
    char buffer[256];
    ssize_t n = 0;
    while ((n = ::read(output, buffer, sizeof buffer)) > 0)
        received.append(buffer, size_t(n));
    // The output's end: the helper is gone.
    EXPECT_EQ(decodeAnswer(received), Answer{});
}

TEST_F(HelperBinaryTest, AParentAlreadyGoneEndsItAtOnce)
{
    // Not this process's parent: as if the application ended before the
    // helper looked.
    Request request;
    request.parentProcess = int(::getpid()) == 1 ? 2 : 1;
    start(request);
    int status = 0;
    const std::optional<Answer> answer = decodeAnswer(finish(&status));
    ASSERT_TRUE(answer);
    EXPECT_EQ(answer->kind, Answer::Kind::Failed);
    EXPECT_TRUE(portal.calls.empty());
}

TEST_F(HelperBinaryTest, UnusableArgumentsAreAFailure)
{
    int pipe[2];
    ASSERT_EQ(::pipe2(pipe, O_CLOEXEC), 0);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipe[1], STDOUT_FILENO);
    char program[] = PASSWORDS_TEST_FILE_DIALOG_BINARY;
    char option[] = "--unknown";
    char* argv[] = {program, option, nullptr};
    ASSERT_EQ(::posix_spawn(&helper, program, &actions, nullptr, argv, environ), 0);
    posix_spawn_file_actions_destroy(&actions);
    ::close(pipe[1]);
    output = pipe[0];
    int status = 0;
    const std::optional<Answer> answer = decodeAnswer(finish(&status));
    ASSERT_TRUE(answer);
    EXPECT_EQ(answer->kind, Answer::Kind::Failed);
    EXPECT_FALSE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
