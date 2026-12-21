// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardening.h"

#include "app/kept_key.h"

#include <gtest/gtest.h>

#include <csignal>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

std::string contents(const std::string& path)
{
    std::ifstream file(path);
    if (!file)
        return {};
    std::stringstream read;
    read << file.rdbuf();
    return read.str();
}

// Field 22 of a stat file, as the authorization service and this
// application read it; empty when unreadable.
std::string startTime(const std::string& stat)
{
    const size_t end = stat.rfind(')');
    if (end == std::string::npos)
        return {};
    std::istringstream fields(stat.substr(end + 1));
    std::string field;
    for (int i = 3; i <= 22; ++i) {
        if (!(fields >> field))
            return {};
    }
    return field;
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

// What the application reads of itself still reads once it is not
// dumpable: the kept key's kernel keyring, its start time and its own
// process descriptors' fdinfo (the authorization subject, the callers it
// identifies), and its executable.
TEST(Hardening, WhatTheApplicationReadsOfItselfStillWorks)
{
    EXPECT_EQ(inChild([] {
        const std::string before = startTime(contents("/proc/self/stat"));
        int failed = !passwords::hardening::refuseTracing();
        failed += before.empty() || startTime(contents("/proc/self/stat")) != before;
        failed += contents("/proc/self/status").find("Uid:") == std::string::npos;
        const int self = int(::syscall(SYS_pidfd_open, ::getpid(), 0));
        failed += self < 0
                  || contents("/proc/self/fdinfo/" + std::to_string(self)).find("Pid:\t" + std::to_string(::getpid()))
                         == std::string::npos;
        std::error_code error;
        failed += std::filesystem::read_symlink("/proc/self/exe", error).empty();
        std::unique_ptr<passwords::app::KeptKeyStore> store = passwords::app::kernelKeyringStore();
        if (store->isAvailable())
            failed += !store->keep("kept") || store->read() != "kept";
        return failed;
    }), 0);
}

// What other processes of the user read of it: the authorization service
// its start time (stat), owner (status) and session (cgroup), the desktop
// the owner of its /proc directory and its command line; and what they no
// longer can: its memory, environment and executable.
TEST(Hardening, OthersReadOnlyWhatIsPublic)
{
    int ready[2];
    ASSERT_EQ(::pipe(ready), 0);
    const pid_t child = ::fork();
    if (child == 0) {
        passwords::hardening::refuseTracing();
        if (::write(ready[1], "x", 1) != 1)
            ::_exit(1);
        ::pause();
        ::_exit(0);
    }
    char byte = 0;
    ASSERT_EQ(::read(ready[0], &byte, 1), 1);
    const std::string process = "/proc/" + std::to_string(child);
    EXPECT_FALSE(startTime(contents(process + "/stat")).empty());
    EXPECT_NE(contents(process + "/status").find("Uid:\t" + std::to_string(::getuid())), std::string::npos);
    EXPECT_FALSE(contents(process + "/cgroup").empty());
    EXPECT_FALSE(contents(process + "/cmdline").empty());
    struct stat directory {};
    EXPECT_EQ(::stat(process.c_str(), &directory), 0);
    EXPECT_EQ(directory.st_uid, ::getuid());

    EXPECT_FALSE(std::ifstream(process + "/mem"));
    EXPECT_FALSE(std::ifstream(process + "/environ"));
    std::error_code error;
    EXPECT_TRUE(std::filesystem::read_symlink(process + "/exe", error).empty());
    EXPECT_TRUE(std::filesystem::read_symlink(process + "/root", error).empty());
    ::kill(child, SIGKILL);
    ::waitpid(child, nullptr, 0);
    ::close(ready[0]);
    ::close(ready[1]);
}
