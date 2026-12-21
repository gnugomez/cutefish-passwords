// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// The commands that carry the database to and from its other copy: a line
// the user typed, split into words as a shell would quote them, and run as
// a program with no shell in between.
namespace passwords::app {

// Stands for the file in a command: the download command writes the other
// copy there, the upload command reads the database from there.
inline constexpr std::string_view kFilePlaceholder = "{file}";

enum class CommandProblem {
    None,
    Empty,
    // A line break in it: a command is one line.
    SeveralLines,
    // A single or double quote that is not closed.
    OpenQuote,
    // A backslash with nothing after it.
    TrailingBackslash,
    // No word holds {file}.
    NoFile,
};

struct SplitCommand
{
    std::vector<std::string> words;
    // None, Empty, SeveralLines, OpenQuote or TrailingBackslash; never
    // NoFile, which only checkCommand() asks about.
    CommandProblem problem = CommandProblem::None;
};

// Words apart at spaces and tabs. Within single quotes every character
// stands for itself; within double quotes too, but for a backslash before
// a double quote or a backslash, which stands for that character; outside
// quotes a backslash makes the next character stand for itself. Quotes
// join with what touches them into one word, and "" is an empty word.
SplitCommand splitCommand(std::string_view line);

// Whether the line is a command a sync can run: it splits into words and
// one of them holds {file}.
CommandProblem checkCommand(std::string_view line);

// The words with every {file} in them replaced by `file`.
std::vector<std::string> withFile(const std::vector<std::string>& words, const std::string& file);

// Set from any thread to stop a command: it is terminated.
using CommandCancel = std::shared_ptr<std::atomic<bool>>;

inline CommandCancel makeCommandCancel()
{
    return std::make_shared<std::atomic<bool>>(false);
}

struct CommandOutcome
{
    enum class Kind {
        // It ended by itself; `exitCode` says how.
        Exited,
        // Ended by a signal it did not ask for; `exitCode` is the signal.
        Killed,
        // The program was not found or could not be started.
        NotStarted,
        // It ran past its time and was terminated.
        TimedOut,
        // Stopped through the cancel flag and terminated.
        Cancelled,
    };

    bool succeeded() const { return kind == Kind::Exited && exitCode == 0; }

    Kind kind = Kind::NotStarted;
    int exitCode = 0;
    // The last lines it wrote, its output and errors as they came.
    std::string output;
    // Why it did not start, for a log, in English.
    std::string detail;
};

// How many lines of what a command wrote are kept.
inline constexpr size_t kCommandOutputLines = 12;

// Runs commands, behind an interface so that a test gives the sync a fake.
class CommandRunner
{
public:
    virtual ~CommandRunner() = default;

    // Runs `arguments` (the program first) and waits for it to end, for
    // `timeout` to pass or for `cancel` to be set; blocks, so it is called
    // off the loop. The program gets no input.
    virtual CommandOutcome run(const std::vector<std::string>& arguments, std::chrono::milliseconds timeout,
                               const CommandCancel& cancel) = 0;
};

// Programs found on the executable search path, started directly with this
// process's environment, input from /dev/null and output and errors
// collected together. Each runs in a process group of its own: when it
// must be stopped, the group is sent SIGTERM, then SIGKILL two seconds
// later, and nothing else is.
std::shared_ptr<CommandRunner> systemCommandRunner();

// The last `count` lines of `text`, without a final line break.
std::string lastLines(std::string_view text, size_t count);

} // namespace passwords::app
