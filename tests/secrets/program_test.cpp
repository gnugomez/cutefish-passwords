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

    ProcessInfo& byPath = tree.add(400, 300, 300, "/usr/bin/python3.12", {"python3", script});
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

    // An option before the script can make the interpreter run other code
    // than that file: unknown, never "the next file", never its parent.
    ProcessInfo& optioned = tree.add(405, 402, 300, "/usr/bin/python3.12", {"python3", "-u", script});
    optioned.workingDirectory = "/";
    EXPECT_EQ(tree.identify(405), (Program{Program::Kind::Unknown, {}, "/usr/bin/python3.12"}));
    ProcessInfo& included = tree.add(406, 402, 300, "/usr/bin/perl", {"perl", "-I", script, "-e", "1"});
    included.workingDirectory = "/";
    EXPECT_EQ(tree.identify(406).kind, Program::Kind::Unknown);
    tree.add(407, 405, 300, kHelper);
    EXPECT_EQ(tree.identify(407), (Program{Program::Kind::Unknown, {}, kHelper}));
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

TEST_F(ProgramTest, ASandboxedProcessIsItsAppUnverified)
{
    desktop();
    // The app itself, or the bus proxy started for it: the same file says.
    ProcessInfo& app = tree.add(400, 300, 300, "/usr/bin/xdg-dbus-proxy");
    app.sandboxed = true;
    app.appId = "org.example.Notes";
    EXPECT_EQ(tree.identify(400), (Program{Program::Kind::Sandboxed, "org.example.Notes", ""}));
    EXPECT_NE(programKey(tree.identify(400)), programKey(Program{Program::Kind::App, "org.example.Notes", ""}));
    // A sandbox that names no app: unknown, never one shared program.
    ProcessInfo& nameless = tree.add(401, 300, 300, "/app/bin/notes");
    nameless.sandboxed = true;
    EXPECT_EQ(tree.identify(401), (Program{Program::Kind::Unknown, {}, "/app/bin/notes"}));
    // A helper whose parent is in a sandbox: nothing is taken from there.
    tree.add(402, 400, 300, kHelper);
    EXPECT_EQ(tree.identify(402).kind, Program::Kind::Unknown);
}

TEST_F(ProgramTest, ARuntimeThatRunsAnyAppIsUnknown)
{
    desktop();
    for (const std::string runtime : {"/usr/bin/java", "/usr/lib/electron/electron", "/usr/bin/wine64",
                                      "/usr/bin/bwrap", "/usr/bin/xdg-dbus-proxy"}) {
        tree.add(400, 300, 300, runtime, {runtime, "/home/sam/app"});
        EXPECT_EQ(tree.identify(400), (Program{Program::Kind::Unknown, {}, runtime})) << runtime;
        tree.add(401, 400, 300, kHelper);
        EXPECT_EQ(tree.identify(401), (Program{Program::Kind::Unknown, {}, kHelper})) << runtime;
    }
}

TEST_F(ProgramTest, AnExecutableThatIsNotTheFileAtItsPathIsUnknown)
{
    desktop();
    // In another mount namespace, or no longer the file at that path.
    ProcessInfo& moved = tree.add(400, 300, 300, kMail);
    moved.verified = false;
    EXPECT_EQ(tree.identify(400).kind, Program::Kind::Unknown);
    tree.add(401, 400, 300, kHelper);
    EXPECT_EQ(tree.identify(401), (Program{Program::Kind::Unknown, {}, kHelper}));
    ProcessInfo& helper = tree.add(402, 300, 300, kHelper);
    helper.verified = false;
    EXPECT_EQ(tree.identify(402), (Program{Program::Kind::Unknown, {}, kHelper}));
}

TEST_F(ProgramTest, AServiceIsShownButNeverRemembered)
{
    tree.add(1, 0, 1, "/usr/lib/systemd/systemd");
    tree.add(100, 1, 100, kManager);
    tree.add(400, 100, 400, kHelper).unit = "backup.service";
    const Program service = tree.identify(400);
    EXPECT_EQ(service, (Program{Program::Kind::Service, "backup.service", kHelper}));
    // Any program of the user can start a unit of that name.
    EXPECT_EQ(programKey(service), "");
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
    EXPECT_GT(self->startTime, 0u);
    EXPECT_EQ(processStartTime(uint32_t(::getpid())), self->startTime);
    EXPECT_EQ(executableLink(uint32_t(::getpid())), self->executable);
    // Its executable is the file at its path, in this mount namespace.
    EXPECT_TRUE(self->verified);
    EXPECT_FALSE(self->sandboxed);
    const std::optional<ProcessInfo> parent = systemProcesses()(self->parent, &*self);
    ASSERT_TRUE(parent);
    EXPECT_EQ(parent->pid, self->parent);
    // Not the parent of this process: refused.
    if (self->parent != 1) {
        EXPECT_FALSE(systemProcesses()(1, &*self));
    }
}
