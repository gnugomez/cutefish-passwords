// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/commands.h"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

namespace passwords::app {

namespace {

using Clock = std::chrono::steady_clock;

// How long a command stopped with SIGTERM gets before SIGKILL.
constexpr std::chrono::milliseconds kTerminateGrace{2000};
// How often the cancel flag is looked at while nothing happens.
constexpr std::chrono::milliseconds kPollInterval{50};
// What is kept of a command's output while it runs.
constexpr size_t kOutputBytes = 64 * 1024;

class Spawn
{
public:
    Spawn()
    {
        posix_spawn_file_actions_init(&actions);
        posix_spawnattr_init(&attributes);
    }
    ~Spawn()
    {
        posix_spawn_file_actions_destroy(&actions);
        posix_spawnattr_destroy(&attributes);
    }

    Spawn(const Spawn&) = delete;
    Spawn& operator=(const Spawn&) = delete;

    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
};

void append(std::string& output, const char* data, size_t size)
{
    output.append(data, size);
    if (output.size() > 2 * kOutputBytes)
        output.erase(0, output.size() - kOutputBytes);
}

// Reads what is there without waiting; false at the end of the stream.
bool drain(int fd, std::string& output)
{
    char buffer[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buffer, sizeof buffer);
        if (n > 0) {
            append(output, buffer, size_t(n));
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return !(n == 0 || (n < 0 && errno != EAGAIN));
    }
}

bool reap(pid_t pid, int& status, bool wait)
{
    for (;;) {
        const pid_t done = ::waitpid(pid, &status, wait ? 0 : WNOHANG);
        if (done == pid)
            return true;
        if (done < 0 && errno == EINTR)
            continue;
        // ECHILD: someone else reaped it. How it ended is lost, which must
        // not pass for success.
        if (done < 0) {
            status = 255 << 8;
            return true;
        }
        return false;
    }
}

// Terminates the command's process group, and the command once it ended.
void terminate(pid_t pid, int& status)
{
    ::kill(-pid, SIGTERM);
    const Clock::time_point deadline = Clock::now() + kTerminateGrace;
    while (Clock::now() < deadline) {
        if (reap(pid, status, false)) {
            // What it started may still run in its group.
            ::kill(-pid, SIGKILL);
            return;
        }
        ::usleep(20'000);
    }
    ::kill(-pid, SIGKILL);
    reap(pid, status, true);
}

class SystemCommandRunner final : public CommandRunner
{
public:
    CommandOutcome run(const std::vector<std::string>& arguments, std::chrono::milliseconds timeout,
                       const CommandCancel& cancel) override
    {
        CommandOutcome outcome;
        if (arguments.empty() || arguments.front().empty()) {
            outcome.detail = "No program";
            return outcome;
        }
        int pipe[2];
        if (::pipe2(pipe, O_CLOEXEC) != 0) {
            outcome.detail = std::strerror(errno);
            return outcome;
        }
        ::fcntl(pipe[0], F_SETFL, O_NONBLOCK);

        Spawn spawn;
        posix_spawn_file_actions_addopen(&spawn.actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
        posix_spawn_file_actions_adddup2(&spawn.actions, pipe[1], STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&spawn.actions, pipe[1], STDERR_FILENO);
        posix_spawn_file_actions_addclosefrom_np(&spawn.actions, STDERR_FILENO + 1);
        // The application blocks its termination signals in every thread
        // and may ignore others: the command starts with neither.
        sigset_t none;
        sigemptyset(&none);
        sigset_t all;
        sigfillset(&all);
        posix_spawnattr_setsigmask(&spawn.attributes, &none);
        posix_spawnattr_setsigdefault(&spawn.attributes, &all);
        posix_spawnattr_setpgroup(&spawn.attributes, 0);
        posix_spawnattr_setflags(&spawn.attributes,
                                 POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);

        std::vector<char*> argv;
        argv.reserve(arguments.size() + 1);
        for (const std::string& argument : arguments)
            argv.push_back(const_cast<char*>(argument.c_str()));
        argv.push_back(nullptr);
        pid_t pid = 0;
        const int spawned = ::posix_spawnp(&pid, argv.front(), &spawn.actions, &spawn.attributes, argv.data(), environ);
        ::close(pipe[1]);
        if (spawned != 0) {
            ::close(pipe[0]);
            outcome.detail = arguments.front() + ": " + std::strerror(spawned);
            return outcome;
        }

        std::string output;
        int status = 0;
        bool open = true;
        bool ended = false;
        const Clock::time_point deadline = Clock::now() + timeout;
        while (!ended) {
            if (cancel && cancel->load()) {
                terminate(pid, status);
                outcome.kind = CommandOutcome::Kind::Cancelled;
                break;
            }
            const Clock::time_point now = Clock::now();
            if (now >= deadline) {
                terminate(pid, status);
                outcome.kind = CommandOutcome::Kind::TimedOut;
                break;
            }
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            const int wait = int(std::min(left, kPollInterval).count()) + 1;
            if (open) {
                pollfd watched{pipe[0], POLLIN, 0};
                if (::poll(&watched, 1, wait) > 0)
                    open = drain(pipe[0], output);
            } else {
                ::usleep(useconds_t(std::min(wait, 20)) * 1000);
            }
            ended = reap(pid, status, false);
        }
        // What it wrote last, without waiting on anything it left running
        // that holds the pipe.
        drain(pipe[0], output);
        ::close(pipe[0]);

        if (ended) {
            if (WIFSIGNALED(status)) {
                outcome.kind = CommandOutcome::Kind::Killed;
                outcome.exitCode = WTERMSIG(status);
            } else {
                outcome.kind = CommandOutcome::Kind::Exited;
                outcome.exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : 0;
            }
        }
        outcome.output = lastLines(output, kCommandOutputLines);
        return outcome;
    }
};

} // namespace

std::shared_ptr<CommandRunner> systemCommandRunner()
{
    return std::make_shared<SystemCommandRunner>();
}

} // namespace passwords::app
