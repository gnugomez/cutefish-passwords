// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "filedialog/portal.h"
#include "filedialog/protocol.h"

#include "base/dbus.h"
#include "base/event_loop.h"

#include <csignal>
#include <cerrno>
#include <string>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <unistd.h>
#include <vector>

using namespace passwords::filedialog;

namespace {

void writeAll(const std::string& output)
{
    size_t written = 0;
    while (written < output.size()) {
        const ssize_t n = ::write(STDOUT_FILENO, output.data() + written, output.size() - written);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return;
        written += size_t(n);
    }
}

int fail(const std::string& detail)
{
    Answer answer;
    answer.kind = Answer::Kind::Failed;
    answer.detail = detail;
    writeAll(encodeAnswer(answer));
    return 1;
}

} // namespace

// Shows one file dialog through the desktop portal for the application,
// which is not dumpable and so cannot ask the portal itself, and writes the
// answer to standard output (filedialog/protocol.h). It ends with the
// answer, with SIGTERM, or with the process named by --parent-process.
// Nothing secret passes through it.
int main(int argc, char** argv)
{
    const std::optional<Request> request = fromArguments(std::vector<std::string>(argv + 1, argv + argc));
    if (!request)
        return fail("unusable arguments");

    sigset_t terminate;
    sigemptyset(&terminate);
    sigaddset(&terminate, SIGTERM);
    sigaddset(&terminate, SIGINT);
    sigaddset(&terminate, SIGHUP);
    sigprocmask(SIG_BLOCK, &terminate, nullptr);
    const int cancel = signalfd(-1, &terminate, SFD_CLOEXEC | SFD_NONBLOCK);
    if (cancel < 0)
        return fail("no signal descriptor");
    // Set before looking at the parent: one that ends in between is seen
    // here, one that ends later sends the signal.
    if (request->parentProcess > 0) {
        ::prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
        if (::getppid() != request->parentProcess)
            return fail("the application is gone");
    }

    cutefish::base::EventLoop loop;
    cutefish::base::dbus::Connection* bus = cutefish::base::dbus::Connection::session(&loop);
    if (!bus)
        return fail("no session bus");
    std::unique_ptr<Portal> portal = busPortal(bus);
    runDialog(*request, *portal, loop, cancel, writeAll);
    // The connection, closed with the loop, flushes the request's Close.
    portal.reset();
    ::close(cancel);
    return 0;
}
