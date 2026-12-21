// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/caller.h"

#include "child_process.h"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <filesystem>

using namespace passwords::secrets;
using namespace passwords::secrets::test;

TEST(CallerTest, AProcessIsDescribedThroughItsDescriptor)
{
    ChildProcess child;
    ASSERT_TRUE(child.isRunning());
    const Caller caller = describeCaller(child.credentials(":1.7"), ProgramRules::standard());
    EXPECT_EQ(caller.busName, ":1.7");
    EXPECT_TRUE(caller.pinned);
    EXPECT_GT(caller.startTime, 0u);
    const std::string self = std::filesystem::read_symlink("/proc/self/exe").string();
    EXPECT_EQ(caller.executable, self);
    EXPECT_EQ(caller.program, (Program{Program::Kind::Executable, self, ""}));
    EXPECT_TRUE(stillRuns(caller));
}

TEST(CallerTest, AProcessThatStartsAnotherProgramIsNoLongerThatProgram)
{
    ChildProcess child;
    ASSERT_TRUE(child.isRunning());
    const Caller caller = describeCaller(child.credentials(":1.7"), ProgramRules::standard());
    ASSERT_TRUE(stillRuns(caller));
    ASSERT_TRUE(child.exec());
    EXPECT_FALSE(stillRuns(caller));
}

TEST(CallerTest, AProcessThatExitedIsNoLongerThatProgram)
{
    Caller caller;
    {
        ChildProcess child;
        ASSERT_TRUE(child.isRunning());
        caller = describeCaller(child.credentials(":1.7"), ProgramRules::standard());
        ASSERT_TRUE(stillRuns(caller));
    }
    EXPECT_FALSE(stillRuns(caller));
}

TEST(CallerTest, NothingToCheckWithoutADescriptor)
{
    Caller caller;
    caller.processId = 1;
    EXPECT_TRUE(stillRuns(caller));
}
