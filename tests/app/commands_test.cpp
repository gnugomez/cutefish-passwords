// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/commands.h"

#include "support.h"

#include <gtest/gtest.h>

#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <thread>

using namespace passwords::app;
using namespace passwords::app::test;

namespace {

using Words = std::vector<std::string>;

Words wordsOf(std::string_view line)
{
    return splitCommand(line).words;
}

CommandOutcome runFor(const Words& arguments, std::chrono::milliseconds timeout = std::chrono::seconds(10),
                      const CommandCancel& cancel = makeCommandCancel())
{
    return systemCommandRunner()->run(arguments, timeout, cancel);
}

// A process that ended and was not reaped yet counts as gone.
bool running(pid_t pid)
{
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string text((std::istreambuf_iterator<char>(stat)), std::istreambuf_iterator<char>());
    const size_t close = text.rfind(')');
    return close != std::string::npos && close + 2 < text.size() && text[close + 2] != 'Z';
}

} // namespace

TEST(CommandsTest, SplitsWordsAtSpacesAndTabs)
{
    EXPECT_EQ(wordsOf("transfer-tool copy remote:Passwords.kdbx {file}"),
              (Words{"transfer-tool", "copy", "remote:Passwords.kdbx", "{file}"}));
    EXPECT_EQ(wordsOf("  tool \t a   b  "), (Words{"tool", "a", "b"}));
}

TEST(CommandsTest, QuotesAndBackslashesKeepCharacters)
{
    EXPECT_EQ(wordsOf("tool 'a b' \"c d\" e\\ f"), (Words{"tool", "a b", "c d", "e f"}));
    // Single quotes keep everything, backslashes too.
    EXPECT_EQ(wordsOf("tool 'a\\b \"c\"'"), (Words{"tool", "a\\b \"c\""}));
    // In double quotes a backslash escapes only a double quote or itself.
    EXPECT_EQ(wordsOf("tool \"a\\\"b\\\\c\\d 'e'\""), (Words{"tool", "a\"b\\c\\d 'e'"}));
    // Pieces that touch make one word; empty quotes make an empty word.
    EXPECT_EQ(wordsOf("tool remote:'My Files'/db.kdbx \"\" x"), (Words{"tool", "remote:My Files/db.kdbx", "", "x"}));
    EXPECT_EQ(wordsOf("tool \\'quoted\\'"), (Words{"tool", "'quoted'"}));
}

TEST(CommandsTest, RefusesWhatIsNotOneCommand)
{
    EXPECT_EQ(splitCommand("").problem, CommandProblem::Empty);
    EXPECT_EQ(splitCommand("   ").problem, CommandProblem::Empty);
    EXPECT_EQ(splitCommand("tool 'open").problem, CommandProblem::OpenQuote);
    EXPECT_EQ(splitCommand("tool \"open\\\"").problem, CommandProblem::OpenQuote);
    EXPECT_EQ(splitCommand("tool end\\").problem, CommandProblem::TrailingBackslash);
    EXPECT_EQ(splitCommand("tool one\ntool two").problem, CommandProblem::SeveralLines);
    EXPECT_TRUE(splitCommand("tool 'open").words.empty());
}

TEST(CommandsTest, ACommandNeedsTheFilePlaceholder)
{
    EXPECT_EQ(checkCommand("transfer-tool copy remote:db.kdbx {file}"), CommandProblem::None);
    EXPECT_EQ(checkCommand("transfer-tool copy --to={file}"), CommandProblem::None);
    EXPECT_EQ(checkCommand("transfer-tool copy remote:db.kdbx '{file}'"), CommandProblem::None);
    EXPECT_EQ(checkCommand("transfer-tool copy remote:db.kdbx local.kdbx"), CommandProblem::NoFile);
    EXPECT_EQ(checkCommand("transfer-tool {fi le}"), CommandProblem::NoFile);
    EXPECT_EQ(checkCommand(""), CommandProblem::Empty);
    EXPECT_EQ(checkCommand("tool '{file}"), CommandProblem::OpenQuote);
}

TEST(CommandsTest, TheFileReplacesEachPlaceholder)
{
    const Words words = wordsOf("tool --to={file} {file}.part keep");
    EXPECT_EQ(withFile(words, "/run/a b/db.kdbx"),
              (Words{"tool", "--to=/run/a b/db.kdbx", "/run/a b/db.kdbx.part", "keep"}));
}

TEST(CommandsTest, KeepsTheLastLines)
{
    EXPECT_EQ(lastLines("one\ntwo\nthree\n", 2), "two\nthree");
    EXPECT_EQ(lastLines("one\ntwo", 5), "one\ntwo");
    EXPECT_EQ(lastLines("", 3), "");
    EXPECT_EQ(lastLines("only\n\n", 1), "only");
}

TEST(CommandRunnerTest, RunsAProgramFoundOnThePath)
{
    ScratchDir scratch;
    const std::string source = scratch.file("source.kdbx");
    const std::string target = scratch.file("target.kdbx");
    writeRaw(source, "the bytes");
    const CommandOutcome outcome = runFor({"cp", source, target});
    EXPECT_TRUE(outcome.succeeded());
    EXPECT_EQ(contents(target), "the bytes");
}

TEST(CommandRunnerTest, TellsAFailureWithWhatItWrote)
{
    const CommandOutcome outcome = runFor({"sh", "-c", "echo first; echo second >&2; exit 3"});
    EXPECT_FALSE(outcome.succeeded());
    EXPECT_EQ(outcome.kind, CommandOutcome::Kind::Exited);
    EXPECT_EQ(outcome.exitCode, 3);
    EXPECT_EQ(outcome.output, "first\nsecond");

    const CommandOutcome failed = runFor({"false"});
    EXPECT_EQ(failed.kind, CommandOutcome::Kind::Exited);
    EXPECT_EQ(failed.exitCode, 1);
}

TEST(CommandRunnerTest, KeepsOnlyTheLastLines)
{
    const CommandOutcome outcome = runFor({"seq", "1", "100"});
    EXPECT_TRUE(outcome.succeeded());
    std::string expected;
    for (int i = 100 - int(kCommandOutputLines) + 1; i <= 100; ++i)
        expected += (expected.empty() ? "" : "\n") + std::to_string(i);
    EXPECT_EQ(outcome.output, expected);
}

TEST(CommandRunnerTest, AMissingProgramDoesNotStart)
{
    const CommandOutcome outcome = runFor({"no-such-program-for-a-test", "x"});
    EXPECT_EQ(outcome.kind, CommandOutcome::Kind::NotStarted);
    EXPECT_FALSE(outcome.detail.empty());
    EXPECT_EQ(runFor({}).kind, CommandOutcome::Kind::NotStarted);
}

TEST(CommandRunnerTest, NoShellReadsTheWords)
{
    ScratchDir scratch;
    const std::string target = scratch.file("out");
    // A shell would expand the variable and run the second command.
    const CommandOutcome outcome = runFor({"echo", "$HOME;", "touch", target});
    EXPECT_TRUE(outcome.succeeded());
    EXPECT_EQ(outcome.output, "$HOME; touch " + target);
    EXPECT_FALSE(std::filesystem::exists(target));
}

TEST(CommandRunnerTest, TheProgramGetsNoInput)
{
    // cat would wait for input that never comes if it had a terminal.
    const CommandOutcome outcome = runFor({"cat"}, std::chrono::seconds(5));
    EXPECT_TRUE(outcome.succeeded());
    EXPECT_EQ(outcome.output, "");
}

TEST(CommandRunnerTest, AProgramPastItsTimeIsTerminatedWithItsGroup)
{
    ScratchDir scratch;
    const std::string pidFile = scratch.file("child.pid");
    const auto started = std::chrono::steady_clock::now();
    // What the program starts in the background is in its group too.
    const CommandOutcome outcome =
        runFor({"sh", "-c", "sleep 30 & echo $! > \"$0\"; sleep 30", pidFile}, std::chrono::milliseconds(300));
    const auto took = std::chrono::steady_clock::now() - started;
    EXPECT_EQ(outcome.kind, CommandOutcome::Kind::TimedOut);
    EXPECT_FALSE(outcome.succeeded());
    EXPECT_LT(took, std::chrono::seconds(5));
    const std::string pid = contents(pidFile);
    ASSERT_FALSE(pid.empty());
    const pid_t child = pid_t(std::stoi(pid));
    for (int i = 0; i < 100 && running(child); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_FALSE(running(child));
}

TEST(CommandRunnerTest, TheCancelFlagStopsIt)
{
    const CommandCancel cancel = makeCommandCancel();
    std::thread canceller([cancel] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        cancel->store(true);
    });
    const auto started = std::chrono::steady_clock::now();
    const CommandOutcome outcome = runFor({"sleep", "30"}, std::chrono::seconds(30), cancel);
    canceller.join();
    EXPECT_EQ(outcome.kind, CommandOutcome::Kind::Cancelled);
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(5));
}

TEST(CommandRunnerTest, ProgramsStartWithTermSignalsUnblocked)
{
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGTERM);
    sigset_t before;
    pthread_sigmask(SIG_BLOCK, &blocked, &before);
    // The program reports its own blocked signals.
    const CommandOutcome outcome = runFor({"grep", "^SigBlk:", "/proc/self/status"});
    pthread_sigmask(SIG_SETMASK, &before, nullptr);
    EXPECT_TRUE(outcome.succeeded());
    EXPECT_EQ(outcome.output.find_first_not_of("SigBlk:\t0"), std::string::npos) << outcome.output;
}
