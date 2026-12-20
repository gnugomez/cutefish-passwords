// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/framing.h"
#include "browser/host.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <future>
#include <optional>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

using namespace passwords::browser;
using namespace std::chrono_literals;

namespace {

class ScratchRuntime
{
public:
    ScratchRuntime()
    {
        std::string pattern = (std::filesystem::temp_directory_path() / "passwords-host-XXXXXX").string();
        if (::mkdtemp(pattern.data()))
            path = pattern;
    }
    ~ScratchRuntime()
    {
        std::error_code error;
        if (!path.empty())
            std::filesystem::remove_all(path, error);
    }

    std::string path;
};

int listenAt(const std::string& path)
{
    const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    if (listener < 0 || ::bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0
        || ::listen(listener, 4) != 0) {
        if (listener >= 0)
            ::close(listener);
        return -1;
    }
    return listener;
}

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

std::optional<std::string> readMessage(int fd, FrameReader& reader, std::chrono::milliseconds timeout = 5s)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (std::optional<std::string> message = reader.next())
            return message;
        pollfd wait{fd, POLLIN, 0};
        if (::poll(&wait, 1, 20) <= 0)
            continue;
        char buffer[4096];
        const ssize_t n = ::read(fd, buffer, sizeof buffer);
        if (n <= 0)
            return std::nullopt;
        reader.append(std::string_view(buffer, size_t(n)));
    }
    return std::nullopt;
}

// The browser's end of the host: its standard input and output as pipes,
// the host running on a thread of its own.
class HostRun
{
public:
    HostRun(const std::string& socket, HostOptions options)
    {
        if (::pipe2(m_input, O_CLOEXEC) != 0 || ::pipe2(m_output, O_CLOEXEC) != 0)
            return;
        status = std::async(std::launch::async, [this, socket, options] {
            const int result = runHost(m_input[0], m_output[1], socket, options);
            ::close(m_output[1]);
            return result;
        });
    }
    ~HostRun()
    {
        closeInput();
        if (status.valid())
            status.wait();
        ::close(m_input[0]);
        ::close(m_output[0]);
    }

    bool send(const std::string& message) { return writeAll(m_input[1], frame(message)); }
    std::optional<std::string> receive() { return readMessage(m_output[0], m_reader); }
    void closeInput()
    {
        if (m_input[1] >= 0)
            ::close(m_input[1]);
        m_input[1] = -1;
    }
    // The exit status once the host ended within the time, else nullopt.
    std::optional<int> result(std::chrono::milliseconds within = 5s)
    {
        if (status.wait_for(within) != std::future_status::ready)
            return std::nullopt;
        return status.get();
    }

    std::future<int> status;

private:
    int m_input[2] = {-1, -1};
    int m_output[2] = {-1, -1};
    FrameReader m_reader;
};

int acceptWithin(int listener, std::chrono::milliseconds timeout)
{
    pollfd wait{listener, POLLIN, 0};
    if (::poll(&wait, 1, int(timeout.count())) != 1)
        return -1;
    return ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
}

} // namespace

// The application is not running: the host has it started, keeps what the
// browser sends meanwhile, and relays it once the socket answers.
TEST(HostTest, StartsTheApplicationAndRelaysWhatWaited)
{
    ScratchRuntime runtime;
    ASSERT_FALSE(runtime.path.empty());
    const std::string socket = runtime.path + "/browser.socket";
    std::atomic<int> starts = 0;
    std::atomic<int> listener = -1;
    std::thread application;
    std::promise<void> started;

    HostOptions options;
    options.retryInterval = 10ms;
    options.startApplication = [&] {
        ++starts;
        // It takes a moment to come up, as a real start does.
        application = std::thread([&] {
            std::this_thread::sleep_for(150ms);
            listener = listenAt(socket);
        });
        started.set_value();
        return true;
    };
    HostRun host(socket, options);
    const std::string first = R"({"action":"change-public-keys","clientID":"a"})";
    const std::string second = R"({"action":"get-databasehash","clientID":"a"})";
    ASSERT_TRUE(host.send(first));
    ASSERT_TRUE(host.send(second));

    ASSERT_EQ(started.get_future().wait_for(5s), std::future_status::ready);
    application.join();
    ASSERT_GE(listener.load(), 0);
    const int connection = acceptWithin(listener, 5s);
    ASSERT_GE(connection, 0);
    FrameReader fromHost;
    EXPECT_EQ(readMessage(connection, fromHost), first);
    EXPECT_EQ(readMessage(connection, fromHost), second);
    ASSERT_TRUE(writeAll(connection, frame(R"({"action":"change-public-keys","success":"true"})")));
    EXPECT_EQ(host.receive(), R"({"action":"change-public-keys","success":"true"})");
    EXPECT_EQ(starts.load(), 1);

    host.closeInput();
    EXPECT_EQ(host.result(), 0);
    ::close(connection);
    ::close(listener);
}

// A running application is never started again.
TEST(HostTest, ARunningApplicationIsNotStarted)
{
    ScratchRuntime runtime;
    const std::string socket = runtime.path + "/browser.socket";
    const int listener = listenAt(socket);
    ASSERT_GE(listener, 0);
    int starts = 0;
    HostOptions options;
    options.startApplication = [&starts] {
        ++starts;
        return true;
    };
    HostRun host(socket, options);
    ASSERT_TRUE(host.send(R"({"action":"x"})"));
    const int connection = acceptWithin(listener, 5s);
    ASSERT_GE(connection, 0);
    FrameReader fromHost;
    EXPECT_EQ(readMessage(connection, fromHost), R"({"action":"x"})");
    host.closeInput();
    EXPECT_EQ(host.result(), 0);
    EXPECT_EQ(starts, 0);
    ::close(connection);
    ::close(listener);
}

// Started but never listening: the host gives up after the time it was
// given and ends, which the browser sees as the program not running.
TEST(HostTest, GivesUpWhenTheApplicationNeverListens)
{
    ScratchRuntime runtime;
    const std::string socket = runtime.path + "/browser.socket";
    HostOptions options;
    options.startTimeout = 200ms;
    options.retryInterval = 10ms;
    options.startApplication = [] { return true; };
    const auto began = std::chrono::steady_clock::now();
    HostRun host(socket, options);
    ASSERT_TRUE(host.send(R"({"action":"change-public-keys"})"));
    EXPECT_EQ(host.result(), 1);
    EXPECT_GE(std::chrono::steady_clock::now() - began, 200ms);
    EXPECT_EQ(host.receive(), std::nullopt);
}

TEST(HostTest, EndsAtOnceWhenTheApplicationCannotBeStarted)
{
    ScratchRuntime runtime;
    HostOptions options;
    options.startTimeout = 5s;
    options.startApplication = [] { return false; };
    HostRun host(runtime.path + "/browser.socket", options);
    EXPECT_EQ(host.result(1s), 1);
}

// The browser going away while the application starts ends the host cleanly.
TEST(HostTest, TheBrowserLeavingWhileItStartsEndsTheHost)
{
    ScratchRuntime runtime;
    HostOptions options;
    options.startTimeout = 5s;
    options.retryInterval = 10ms;
    options.startApplication = [] { return true; };
    HostRun host(runtime.path + "/browser.socket", options);
    host.closeInput();
    EXPECT_EQ(host.result(2s), 0);
}

// Without a way to start it (a socket given explicitly), nothing is
// started and the host waits for the browser as before.
TEST(HostTest, WithoutAStarterNothingIsStarted)
{
    ScratchRuntime runtime;
    const std::string socket = runtime.path + "/browser.socket";
    HostRun host(socket, HostOptions{});
    ASSERT_TRUE(host.send(R"({"action":"dropped"})"));
    EXPECT_EQ(host.result(300ms), std::nullopt);
    // Once the application listens, the next message reaches it.
    const int listener = listenAt(socket);
    ASSERT_GE(listener, 0);
    ASSERT_TRUE(host.send(R"({"action":"relayed"})"));
    const int connection = acceptWithin(listener, 5s);
    ASSERT_GE(connection, 0);
    FrameReader fromHost;
    EXPECT_EQ(readMessage(connection, fromHost), R"({"action":"relayed"})");
    host.closeInput();
    EXPECT_EQ(host.result(), 0);
    ::close(connection);
    ::close(listener);
}
