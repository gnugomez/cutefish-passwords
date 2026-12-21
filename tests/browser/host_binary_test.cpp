// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/framing.h"

#include "common/scratch_dir.h"

#include <gtest/gtest.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <optional>
#include <poll.h>
#include <spawn.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace passwords::browser;

using passwords::test::ScratchDir;

namespace {

bool writeAll(int fd, const std::string& bytes)
{
    size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + written, bytes.size() - written);
        if (n <= 0)
            return false;
        written += size_t(n);
    }
    return true;
}

// The next framed message on the descriptor, waiting a few seconds at most.
std::optional<std::string> readMessage(int fd, FrameReader& reader)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        if (std::optional<std::string> message = reader.next())
            return message;
        pollfd wait{fd, POLLIN, 0};
        if (::poll(&wait, 1, 100) <= 0)
            continue;
        char buffer[4096];
        const ssize_t n = ::read(fd, buffer, sizeof buffer);
        if (n <= 0)
            return std::nullopt;
        reader.append(std::string_view(buffer, size_t(n)));
    }
    return std::nullopt;
}

} // namespace

// The installed relay, as a browser starts it: a message on its standard
// input reaches the application's socket, and the answer comes back out.
TEST(HostBinaryTest, RelaysOneMessageEachWay)
{
    ScratchDir runtime("passwords-host");
    ASSERT_FALSE(runtime.path().empty());
    const std::string socketPath = runtime.path() + "/browser.socket";

    const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(listener, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
    ASSERT_EQ(::bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)), 0);
    ASSERT_EQ(::listen(listener, 1), 0);

    int input[2];
    int output[2];
    ASSERT_EQ(::pipe2(input, O_CLOEXEC), 0);
    ASSERT_EQ(::pipe2(output, O_CLOEXEC), 0);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, input[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO);
    const std::string host = PASSWORDS_TEST_HOST_BINARY;
    std::string socketFlag = "--socket";
    std::string socketArgument = socketPath;
    // A browser passes arguments of its own too, which the host ignores.
    std::string browserArgument = "chrome-extension://abcdefghijklmnop/";
    std::string program = host;
    char* argv[] = {program.data(), browserArgument.data(), socketFlag.data(), socketArgument.data(), nullptr};
    char* environment[] = {nullptr};
    pid_t child = 0;
    ASSERT_EQ(::posix_spawn(&child, host.c_str(), &actions, nullptr, argv, environment), 0);
    posix_spawn_file_actions_destroy(&actions);
    ::close(input[0]);
    ::close(output[1]);

    const std::string request = R"({"action":"change-public-keys","clientID":"smoke"})";
    ASSERT_TRUE(writeAll(input[1], frame(request)));

    pollfd wait{listener, POLLIN, 0};
    ASSERT_EQ(::poll(&wait, 1, 5000), 1);
    const int application = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    ASSERT_GE(application, 0);
    FrameReader fromHost;
    EXPECT_EQ(readMessage(application, fromHost), request);

    // Running, it writes no core file and lets no other process read it.
    std::ifstream limits("/proc/" + std::to_string(child) + "/limits");
    std::string line;
    bool noCore = false;
    while (std::getline(limits, line)) {
        if (line.starts_with("Max core file size")) {
            std::istringstream words(line.substr(std::string_view("Max core file size").size()));
            std::string soft;
            std::string hard;
            words >> soft >> hard;
            noCore = soft == "0" && hard == "0";
        }
    }
    EXPECT_TRUE(noCore);
    // Until the application answers, it can name the host by its
    // executable; from the answer on no other process can read it.
    const std::string exe = "/proc/" + std::to_string(child) + "/exe";
    char target[4096];
    const ssize_t length = ::readlink(exe.c_str(), target, sizeof target);
    ASSERT_GT(length, 0);
    EXPECT_EQ(std::string(target, size_t(length)), std::filesystem::canonical(host).string());

    const std::string answer = R"({"action":"change-public-keys","success":"true"})";
    ASSERT_TRUE(writeAll(application, frame(answer)));
    FrameReader fromStdout;
    EXPECT_EQ(readMessage(output[0], fromStdout), answer);
    errno = 0;
    EXPECT_LT(::readlink(exe.c_str(), target, sizeof target), 0);
    EXPECT_EQ(errno, EACCES);

    // The browser closing the pipe ends the host.
    ::close(input[1]);
    int status = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    pid_t ended = 0;
    while ((ended = ::waitpid(child, &status, WNOHANG)) == 0 && std::chrono::steady_clock::now() < deadline)
        ::usleep(10000);
    if (ended == 0) {
        ::kill(child, SIGKILL);
        ::waitpid(child, &status, 0);
        ADD_FAILURE() << "the host did not end when its input closed";
    }
    ::close(application);
    ::close(output[0]);
    ::close(listener);
}
