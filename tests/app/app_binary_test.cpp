// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>

#include <chrono>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

// The application refuses tracing before anything else runs. Started with
// --help into a pipe that is already full, it stops in its first write,
// before any window or session, and is looked at from outside: its
// environment, readable in any process of the user's that is dumpable, is
// not.
TEST(AppBinaryTest, IsNotDumpableFromItsStart)
{
    int pipe[2];
    ASSERT_EQ(::pipe2(pipe, O_CLOEXEC | O_NONBLOCK), 0);
    ::fcntl(pipe[1], F_SETPIPE_SZ, 4096);
    const std::string filler(4096, 'x');
    while (::write(pipe[1], filler.data(), filler.size()) > 0 || ::write(pipe[1], "x", 1) > 0) {
    }
    // The flag belongs to the open pipe, which the application shares.
    ::fcntl(pipe[1], F_SETFL, 0);

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&actions, pipe[1], STDOUT_FILENO);
    char program[] = PASSWORDS_TEST_APP_BINARY;
    char help[] = "--help";
    char* argv[] = {program, help, nullptr};
    pid_t app = 0;
    ASSERT_EQ(::posix_spawn(&app, program, &actions, nullptr, argv, environ), 0);
    posix_spawn_file_actions_destroy(&actions);
    ::close(pipe[1]);

    const std::string process = "/proc/" + std::to_string(app);
    bool refused = false;
    int status = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!refused && std::chrono::steady_clock::now() < deadline && ::waitpid(app, &status, WNOHANG) == 0) {
        // posix_spawn returns once the program runs; until its first line
        // both are readable.
        std::error_code error;
        const bool exeHidden = std::filesystem::read_symlink(process + "/exe", error).empty();
        refused = exeHidden && !std::ifstream(process + "/environ");
        if (!refused)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_TRUE(refused);

    // Its help read, it ends as usual.
    ::fcntl(pipe[0], F_SETFL, 0);
    char buffer[4096];
    while (::read(pipe[0], buffer, sizeof buffer) > 0) {
    }
    ::close(pipe[0]);
    if (::waitpid(app, &status, 0) == app) {
        EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
}
