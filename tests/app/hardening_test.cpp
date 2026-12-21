// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardening.h"

#include "common/scratch_dir.h"

#include <gtest/gtest.h>

#include <fstream>
#include <functional>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

// Runs `check` in a child, so this process keeps its own limits; its exit
// code is the number of failed conditions.
int inChild(const std::function<int()>& check)
{
    const pid_t child = ::fork();
    if (child == 0)
        ::_exit(check());
    int status = 0;
    if (child < 0 || ::waitpid(child, &status, 0) != child || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

} // namespace

TEST(Hardening, NoCoreFile)
{
    EXPECT_EQ(inChild([] {
        int failed = !passwords::hardening::disableCoreDumps();
        rlimit limit{};
        failed += ::getrlimit(RLIMIT_CORE, &limit) != 0 || limit.rlim_cur != 0 || limit.rlim_max != 0;
        // A limit of zero cannot be raised again by the process.
        const rlimit more{RLIM_INFINITY, RLIM_INFINITY};
        failed += ::setrlimit(RLIMIT_CORE, &more) == 0;
        return failed;
    }), 0);
}

TEST(Hardening, NotDumpable)
{
    EXPECT_EQ(inChild([] {
        int failed = !passwords::hardening::refuseTracing();
        failed += ::prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0;
        return failed;
    }), 0);
}

TEST(Hardening, TracingByOthersFollowsYama)
{
    passwords::test::ScratchDir scratch;
    const auto scope = [&scratch](const std::string& value) {
        const std::string path = scratch.file("ptrace_scope-" + value);
        std::ofstream(path) << value << "\n";
        return path;
    };
    EXPECT_TRUE(passwords::hardening::othersMayTrace(scope("0")));
    EXPECT_FALSE(passwords::hardening::othersMayTrace(scope("1")));
    EXPECT_FALSE(passwords::hardening::othersMayTrace(scope("2")));
    EXPECT_FALSE(passwords::hardening::othersMayTrace(scope("3")));
    // No Yama: nothing restricts it.
    EXPECT_TRUE(passwords::hardening::othersMayTrace(scratch.file("missing")));
}
