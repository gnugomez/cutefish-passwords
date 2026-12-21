// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// Stands in for the file dialog helper. The request's title says what it
// does, as a test wants it; it never opens a dialog.

#include "filedialog/protocol.h"

#include <cerrno>
#include <csignal>
#include <fstream>
#include <string>
#include <sys/prctl.h>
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

void choose(std::vector<std::string> paths)
{
    Answer answer;
    answer.kind = Answer::Kind::Chosen;
    answer.paths = std::move(paths);
    writeAll(encodeAnswer(answer));
}

} // namespace

int main(int argc, char** argv)
{
    const std::vector<std::string> arguments(argv + 1, argv + argc);
    const std::optional<Request> request = fromArguments(arguments);
    if (!request)
        return 2;
    const std::string& what = request->title;
    if (what == "one") {
        choose({"/home/sam/Passwords.kdbx"});
    } else if (what == "several") {
        choose({"/a/one.csv", "/b/two.csv", "/c/three.csv"});
    } else if (what == "odd") {
        choose({std::string("/tmp/line\nbreak\t\x01\xff \"quoted\" chosen"), "/tmp/\xc3\xa9t\xc3\xa9"});
    } else if (what == "cancel") {
        writeAll(encodeAnswer(Answer{}));
    } else if (what == "fail") {
        writeAll(encodeAnswer(Answer{Answer::Kind::Failed, {}, "no portal"}));
    } else if (what == "garbage") {
        writeAll("chosen\nnot/a/path\n");
    } else if (what == "half") {
        writeAll(std::string("chosen\0/half", 12));
    } else if (what == "die") {
        writeAll(std::string("chosen\0/written/before", 22));
        ::raise(SIGKILL);
    } else if (what == "large") {
        // Far more than a pipe holds before it is read.
        std::vector<std::string> paths;
        for (int i = 0; i < 4000; ++i)
            paths.push_back("/large/" + std::string(100, char('a' + i % 26)) + std::to_string(i));
        choose(paths);
    } else if (what == "too-large") {
        std::vector<std::string> paths;
        for (int i = 0; i < 6000; ++i)
            paths.push_back("/" + std::string(1000, 'x'));
        choose(paths);
    } else if (what == "never") {
        for (;;)
            ::pause();
    } else if (what == "stubborn") {
        std::signal(SIGTERM, SIG_IGN);
        // Tells the test that SIGTERM no longer ends it.
        std::ofstream(request->currentFolder + "/ready") << "ready";
        for (;;)
            ::pause();
    } else if (what == "echo") {
        // Each argument as a path, and whether this process is dumpable.
        std::vector<std::string> paths;
        for (const std::string& argument : arguments)
            paths.push_back("/" + argument);
        paths.push_back("/dumpable=" + std::to_string(::prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)));
        paths.push_back("/parent=" + std::to_string(::getppid()));
        choose(paths);
    }
    return 0;
}
