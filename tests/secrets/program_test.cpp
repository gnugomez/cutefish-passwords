// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/program.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <unistd.h>

using namespace passwords::secrets;

namespace {

const std::string kHelper = "/usr/bin/secret-tool";
const std::string kShell = "/usr/bin/bash";
const std::string kMail = "/usr/bin/mail-reader";
const std::string kTerminal = "/usr/bin/terminal";
const std::string kManager = "/usr/lib/systemd/systemd";

// A process tree in memory.
class Tree
{
public:
    ProcessInfo& add(uint32_t pid, uint32_t parent, uint32_t session, std::string executable,
                     std::vector<std::string> arguments = {})
    {
        ProcessInfo& process = m_processes[pid];
        process.pid = pid;
        process.parent = parent;
        process.sessionId = session;
        process.executable = std::move(executable);
        process.arguments = std::move(arguments);
        if (process.arguments.empty())
            process.arguments.push_back(process.executable);
        return process;
    }

    ProcessReader reader()
    {
        return [this](uint32_t pid, const ProcessInfo* child) -> std::optional<ProcessInfo> {
            const auto found = m_processes.find(pid);
            if (found == m_processes.end() || (child && child->parent != pid))
                return std::nullopt;
            return found->second;
        };
    }

    Program identify(uint32_t pid) { return identifyProgram(m_processes.at(pid), reader(), rules); }

    ProgramRules rules = ProgramRules::standard();

private:
    std::map<uint32_t, ProcessInfo> m_processes;
};

class ProgramTest : public testing::Test
{
protected:
    void SetUp() override { tree.rules.shellsFile.clear(); }

    // The user's manager and a terminal with a shell in it (session 300).
    void desktop()
    {
        tree.add(1, 0, 1, "/usr/lib/systemd/systemd");
        tree.add(100, 1, 100, kManager).unit = "init.scope";
        tree.add(200, 100, 200, kTerminal).unit = "terminal.service";
        ProcessInfo& shell = tree.add(300, 200, 300, kShell);
        shell.hasTerminal = true;
    }

    Tree tree;
};

} // namespace

TEST_F(ProgramTest, AProgramIsItsExecutable)
{
    desktop();
    tree.add(400, 300, 300, kMail);
    EXPECT_EQ(tree.identify(400), (Program{Program::Kind::Executable, kMail, ""}));
}

TEST_F(ProgramTest, AHelperRunThroughAShellIsTheProgramThatRanIt)
{
    desktop();
    tree.add(400, 300, 300, kMail).hasTerminal = true;
    tree.add(401, 400, 300, kShell, {"sh", "-c", "secret-tool lookup service mail"}).hasTerminal = true;
    tree.add(402, 401, 300, kHelper).hasTerminal = true;
    EXPECT_EQ(tree.identify(402), (Program{Program::Kind::Executable, kMail, kHelper}));
    // A launcher between them changes nothing.
    tree.add(403, 400, 300, "/usr/bin/env");
    tree.add(404, 403, 300, kHelper);
    EXPECT_EQ(tree.identify(404), (Program{Program::Kind::Executable, kMail, kHelper}));
}

TEST_F(ProgramTest, AHelperTypedInATerminalIsTheHelperFromThatTerminal)
{
    desktop();
    tree.add(400, 300, 300, kHelper).hasTerminal = true;
    EXPECT_EQ(tree.identify(400), (Program{Program::Kind::Terminal, kTerminal, kHelper}));
    // Through a subshell typed there too.
    tree.add(401, 300, 300, kShell, {"bash", "-c", "secret-tool lookup a b"}).hasTerminal = true;
    tree.add(402, 401, 300, kHelper).hasTerminal = true;
    EXPECT_EQ(tree.identify(402), (Program{Program::Kind::Terminal, kTerminal, kHelper}));
}

TEST_F(ProgramTest, AChainEndingAtTheServiceManagerIsAUnitOrUnknown)
{
    desktop();
    // A unit's process leads its own session.
    tree.add(500, 100, 500, kShell, {"sh", "-c", "secret-tool lookup a b"}).unit = "sync.service";
    tree.add(501, 500, 500, kHelper).unit = "sync.service";
    EXPECT_EQ(tree.identify(501), (Program{Program::Kind::Service, "sync.service", kHelper}));
    tree.add(502, 100, 502, kHelper).unit = "direct.service";
    EXPECT_EQ(tree.identify(502), (Program{Program::Kind::Service, "direct.service", kHelper}));
    // Called by the manager itself, or by process 1: nobody to remember.
    tree.add(503, 1, 503, kHelper).unit = "init.scope";
    EXPECT_EQ(tree.identify(503).kind, Program::Kind::Unknown);
}

TEST_F(ProgramTest, AHelperWhoseParentExitedIsUnknown)
{
    desktop();
    // The mail reader in session 300 went: its shell was handed to the
    // manager, keeping the session it had.
    tree.add(401, 100, 300, kShell, {"sh", "-c", "secret-tool lookup a b"}).unit = "terminal.service";
    tree.add(402, 401, 300, kHelper);
    const Program orphan = tree.identify(402);
    EXPECT_EQ(orphan.kind, Program::Kind::Unknown);
    EXPECT_EQ(orphan.helper, kHelper);
    // Handed to another program that keeps its descendants.
    tree.add(600, 100, 600, "/usr/bin/session-keeper");
    tree.add(601, 600, 300, kHelper);
    EXPECT_EQ(tree.identify(601).kind, Program::Kind::Unknown);
    // A parent that cannot be read.
    tree.add(602, 9999, 300, kHelper);
    EXPECT_EQ(tree.identify(602).kind, Program::Kind::Unknown);
}

TEST_F(ProgramTest, AnInterpreterIsItsScriptOrWhoRanIt)
{
    desktop();
    const std::string directory = ::testing::TempDir() + "program-test-" + std::to_string(::getpid());
    std::filesystem::create_directories(directory);
    const std::string script = directory + "/tool.py";
    { std::ofstream(script) << "print('x')\n"; }

    ProcessInfo& byPath = tree.add(400, 300, 300, "/usr/bin/python3.12", {"python3", "-u", script});
    byPath.workingDirectory = "/";
    EXPECT_EQ(tree.identify(400), (Program{Program::Kind::Script, script, "/usr/bin/python3.12"}));
    ProcessInfo& relative = tree.add(401, 300, 300, "/usr/bin/python3.12", {"python3", "tool.py"});
    relative.workingDirectory = directory;
    EXPECT_EQ(tree.identify(401), (Program{Program::Kind::Script, script, "/usr/bin/python3.12"}));

    // Inline code is no script: whoever ran it.
    tree.add(402, 300, 300, kMail);
    tree.add(403, 402, 300, "/usr/bin/python3.12", {"python3", "-c", "import x"});
    EXPECT_EQ(tree.identify(403), (Program{Program::Kind::Executable, kMail, "/usr/bin/python3.12"}));
    // A script that runs the helper.
    tree.add(404, 400, 300, kHelper);
    EXPECT_EQ(tree.identify(404), (Program{Program::Kind::Script, script, kHelper}));
    std::filesystem::remove_all(directory);
}

TEST_F(ProgramTest, ShellsComeFromTheShellsFile)
{
    const std::string directory = ::testing::TempDir() + "program-shells-" + std::to_string(::getpid());
    std::filesystem::create_directories(directory);
    { std::ofstream(directory + "/shells") << "# comment\n/opt/bin/oddshell\n"; }
    tree.rules.shellsFile = directory + "/shells";
    tree.add(400, 0, 400, kMail);
    tree.add(401, 400, 400, "/opt/bin/oddshell");
    tree.add(402, 401, 400, kHelper);
    EXPECT_EQ(tree.identify(402), (Program{Program::Kind::Executable, kMail, kHelper}));
    // Without it, that shell is a program like any other.
    tree.rules.shellsFile.clear();
    EXPECT_EQ(tree.identify(402), (Program{Program::Kind::Executable, "/opt/bin/oddshell", kHelper}));
    std::filesystem::remove_all(directory);
}

TEST_F(ProgramTest, NoExecutableIsUnknown)
{
    ProcessInfo nothing;
    nothing.pid = 5;
    EXPECT_EQ(identifyProgram(nothing, tree.reader(), tree.rules).kind, Program::Kind::Unknown);
}

TEST(SystemProcessesTest, ReadsThisProcessAndItsParent)
{
    const std::optional<ProcessInfo> self = readProcess(uint32_t(::getpid()), -1);
    ASSERT_TRUE(self);
    EXPECT_EQ(self->executable, std::filesystem::read_symlink("/proc/self/exe").string());
    EXPECT_EQ(self->parent, uint32_t(::getppid()));
    EXPECT_FALSE(self->arguments.empty());
    const std::optional<ProcessInfo> parent = systemProcesses()(self->parent, &*self);
    ASSERT_TRUE(parent);
    EXPECT_EQ(parent->pid, self->parent);
    // Not the parent of this process: refused.
    if (self->parent != 1) {
        EXPECT_FALSE(systemProcesses()(1, &*self));
    }
}
