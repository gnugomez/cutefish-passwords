// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/caller.h"
#include "secrets/program.h"

#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <string>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace passwords::secrets::test {

// A child of the test that waits until told to start another program, as
// a process that connected and then ran something else would.
class ChildProcess
{
public:
    ChildProcess()
    {
        int ends[2];
        if (::pipe2(ends, O_CLOEXEC) != 0)
            return;
        m_pid = ::fork();
        if (m_pid == 0) {
            ::close(ends[1]);
            char byte = 0;
            // Only what is safe after fork() in a process with threads.
            if (::read(ends[0], &byte, 1) == 1)
                ::execlp("sleep", "sleep", "30", static_cast<char*>(nullptr));
            ::_exit(0);
        }
        ::close(ends[0]);
        m_signal = ends[1];
        if (m_pid > 0)
            m_pidfd = int(::syscall(SYS_pidfd_open, m_pid, 0));
    }

    ~ChildProcess()
    {
        if (m_signal >= 0)
            ::close(m_signal);
        if (m_pidfd >= 0)
            ::close(m_pidfd);
        if (m_pid > 0) {
            ::kill(m_pid, SIGKILL);
            ::waitpid(m_pid, nullptr, 0);
        }
    }

    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    bool isRunning() const { return m_pid > 0 && m_pidfd >= 0; }
    uint32_t pid() const { return uint32_t(m_pid); }

    // What the bus would tell of it.
    Credentials credentials(const std::string& busName) const
    {
        Credentials credentials;
        credentials.busName = busName;
        credentials.processId = pid();
        credentials.userId = uint32_t(::getuid());
        credentials.processFd = cutefish::base::dbus::UnixFd::duplicate(m_pidfd);
        return credentials;
    }

    // Starts another program in its place and waits until it runs.
    bool exec()
    {
        const std::string before = executableLink(pid());
        const char byte = 1;
        if (::write(m_signal, &byte, 1) != 1)
            return false;
        for (int attempt = 0; attempt < 5000; ++attempt) {
            const std::string now = executableLink(pid());
            if (!now.empty() && now != before)
                return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    }

private:
    pid_t m_pid = -1;
    int m_pidfd = -1;
    int m_signal = -1;
};

} // namespace passwords::secrets::test
