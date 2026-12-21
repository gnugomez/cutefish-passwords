// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "hardening.h"
#include "shell/filedialogs.h"

#include "base/event_loop.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/prctl.h>
#include <unistd.h>

using namespace passwords;
using namespace passwords::shell;
using filedialog::Answer;
using passwords::test::FakeTimers;
using passwords::test::ScratchDir;

namespace {

// The application's side of the file dialogs, over a fake helper whose
// request's title says how it answers (fake_file_dialog.cpp).
class FileDialogsTest : public testing::Test
{
protected:
    HelperFileDialogs::Options options()
    {
        HelperFileDialogs::Options made;
        made.helperPath = PASSWORDS_TEST_FAKE_FILE_DIALOG;
        made.timers = timers.factory();
        made.exportWindow = [this](cutefish::ui::Window*, std::function<void(const std::string&)> done) {
            ++exports;
            exported = std::move(done);
        };
        return made;
    }

    // Asks with that title, without a window, and waits for the answer.
    std::optional<Answer> ask(const std::string& what, filedialog::Request request = {})
    {
        request.title = what;
        std::optional<Answer> answer;
        dialogs.ask(request, nullptr, [&answer](Answer given) { answer = std::move(given); });
        EXPECT_TRUE(app::test::runUntil(loop, [&] { return answer.has_value(); })) << what;
        EXPECT_TRUE(app::test::runUntil(loop, [&] { return dialogs.helpersRunning() == 0; }));
        return answer;
    }

    static Answer chosen(std::vector<std::string> paths)
    {
        Answer answer;
        answer.kind = Answer::Kind::Chosen;
        answer.paths = std::move(paths);
        return answer;
    }

    cutefish::base::EventLoop loop;
    FakeTimers timers;
    int exports = 0;
    std::function<void(const std::string&)> exported;
    HelperFileDialogs dialogs{options()};
};

// A child of this process running the program of that name; 0 for none.
pid_t childRunning(const std::string& name)
{
    for (const auto& entry : std::filesystem::directory_iterator("/proc")) {
        const std::string id = entry.path().filename().string();
        if (id.find_first_not_of("0123456789") != std::string::npos)
            continue;
        std::ifstream stat(entry.path() / "stat");
        std::string line;
        std::getline(stat, line);
        const size_t end = line.rfind(')');
        if (end == std::string::npos)
            continue;
        std::istringstream fields(line.substr(end + 1));
        std::string state;
        pid_t parent = 0;
        fields >> state >> parent;
        std::error_code error;
        if (parent == ::getpid() && std::filesystem::read_symlink(entry.path() / "exe", error).filename() == name)
            return pid_t(std::stoi(id));
    }
    return 0;
}

} // namespace

TEST_F(FileDialogsTest, APathChosenComesBack)
{
    EXPECT_EQ(ask("one"), chosen({"/home/sam/Passwords.kdbx"}));
}

TEST_F(FileDialogsTest, EveryPathChosenComesBack)
{
    EXPECT_EQ(ask("several"), chosen({"/a/one.csv", "/b/two.csv", "/c/three.csv"}));
}

TEST_F(FileDialogsTest, APathWithANewlineAndOddBytesComesBackWhole)
{
    EXPECT_EQ(ask("odd"), chosen({std::string("/tmp/line\nbreak\t\x01\xff \"quoted\" chosen"),
                                  "/tmp/\xc3\xa9t\xc3\xa9"}));
}

TEST_F(FileDialogsTest, CancelledIsCancelled)
{
    EXPECT_EQ(ask("cancel"), Answer{});
}

TEST_F(FileDialogsTest, OutputLargerThanAPipeHoldsComesBackWhole)
{
    const std::optional<Answer> answer = ask("large");
    ASSERT_TRUE(answer);
    ASSERT_EQ(answer->kind, Answer::Kind::Chosen);
    ASSERT_EQ(answer->paths.size(), 4000u);
    EXPECT_EQ(answer->paths.back(), "/large/" + std::string(100, char('a' + 3999 % 26)) + "3999");
}

TEST_F(FileDialogsTest, AHelperThatWritesTooMuchIsEnded)
{
    const std::optional<Answer> answer = ask("too-large");
    ASSERT_TRUE(answer);
    EXPECT_EQ(answer->kind, Answer::Kind::Failed);
}

TEST_F(FileDialogsTest, AHelperThatDiesAnswersNothingChosen)
{
    // What it wrote before is not taken for an answer.
    const std::optional<Answer> answer = ask("die");
    ASSERT_TRUE(answer);
    EXPECT_EQ(answer->kind, Answer::Kind::Failed);
}

TEST_F(FileDialogsTest, AnythingButTheEncodingIsAFailure)
{
    for (const char* what : {"garbage", "half", "fail"}) {
        const std::optional<Answer> answer = ask(what);
        ASSERT_TRUE(answer) << what;
        EXPECT_EQ(answer->kind, Answer::Kind::Failed) << what;
    }
}

TEST_F(FileDialogsTest, AMissingHelperIsAFailure)
{
    HelperFileDialogs::Options missing = options();
    missing.helperPath = "/nonexistent/cutefish-passwords-file-dialog";
    HelperFileDialogs broken(std::move(missing));
    std::optional<Answer> answer;
    broken.ask({}, nullptr, [&answer](Answer given) { answer = std::move(given); });
    ASSERT_TRUE(answer);
    EXPECT_EQ(answer->kind, Answer::Kind::Failed);
    EXPECT_EQ(broken.helpersRunning(), 0u);
}

TEST_F(FileDialogsTest, ChooseGivesTheFirstPathOrNothing)
{
    // Nothing tells the helper "one" apart from the purposes, so the real
    // mapping is checked here and the fake is driven by ask().
    const filedialog::Request save = helperRequest({FileDialogs::Purpose::SaveCopy, "Copy.kdbx", nullptr});
    EXPECT_EQ(save.mode, filedialog::Mode::SaveFile);
    EXPECT_EQ(save.title, "Save a Copy");
    EXPECT_EQ(save.currentName, "Copy.kdbx");
    ASSERT_EQ(save.filters.size(), 2u);
    EXPECT_EQ(save.filters[0].patterns, std::vector<std::string>{"*.kdbx"});
    EXPECT_EQ(helperRequest({FileDialogs::Purpose::BackupFolder, {}, nullptr}).mode, filedialog::Mode::OpenFolder);
    EXPECT_EQ(helperRequest({FileDialogs::Purpose::KeyFile, {}, nullptr}).filters.size(), 0u);
    EXPECT_EQ(helperRequest({FileDialogs::Purpose::ImportFile, {}, nullptr}).filters[0].patterns,
              (std::vector<std::string>{"*.csv", "*.kdbx"}));

    // An unknown title makes the fake exit without a word: nothing chosen.
    std::optional<std::optional<std::string>> path;
    dialogs.choose({FileDialogs::Purpose::OpenDatabase, {}, nullptr},
                   [&path](std::optional<std::string> given) { path = std::move(given); });
    ASSERT_TRUE(app::test::runUntil(loop, [&] { return path.has_value(); }));
    EXPECT_EQ(*path, std::nullopt);
}

TEST_F(FileDialogsTest, TheHelperGetsTheRequestTheWindowAndThisProcess)
{
    filedialog::Request request;
    request.mode = filedialog::Mode::SaveFile;
    request.title = "echo";
    request.acceptLabel = "--mode";
    request.currentName = "Passwords backup.kdbx";
    request.filters = {{"Password databases", {"*.kdbx"}}};
    std::optional<Answer> answer;
    cutefish::ui::Window* window = reinterpret_cast<cutefish::ui::Window*>(&request);
    dialogs.ask(request, window, [&answer](Answer given) { answer = std::move(given); });
    // Nothing starts before the window's handle is known.
    EXPECT_EQ(exports, 1);
    EXPECT_EQ(dialogs.helpersRunning(), 0u);
    exported("wayland:exported-handle");
    ASSERT_TRUE(app::test::runUntil(loop, [&] { return answer.has_value(); }));
    ASSERT_EQ(answer->kind, Answer::Kind::Chosen);

    request.parentWindow = "wayland:exported-handle";
    request.parentProcess = int(::getpid());
    std::vector<std::string> expected;
    for (const std::string& argument : filedialog::toArguments(request))
        expected.push_back("/" + argument);
    expected.push_back("/dumpable=1");
    expected.push_back("/parent=" + std::to_string(::getpid()));
    EXPECT_EQ(answer->paths, expected);
}

TEST_F(FileDialogsTest, AHandleArrivingAfterACancelStartsNothing)
{
    bool answered = false;
    filedialog::Request request;
    request.title = "one";
    cutefish::ui::Window* window = reinterpret_cast<cutefish::ui::Window*>(&request);
    dialogs.ask(request, window, [&answered](Answer) { answered = true; });
    dialogs.cancel();
    exported("wayland:late");
    EXPECT_EQ(dialogs.helpersRunning(), 0u);
    EXPECT_FALSE(answered);
}

TEST_F(FileDialogsTest, ANonDumpableApplicationsHelperIsDumpable)
{
    // As the application is from its first line; restored for the tests
    // after this one.
    ASSERT_TRUE(hardening::refuseTracing());
    std::optional<Answer> answer = ask("echo");
    ::prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    ASSERT_TRUE(answer);
    ASSERT_EQ(answer->kind, Answer::Kind::Chosen);
    EXPECT_NE(std::find(answer->paths.begin(), answer->paths.end(), "/dumpable=1"), answer->paths.end());
}

TEST_F(FileDialogsTest, CancelEndsAHelperThatNeverAnswers)
{
    bool answered = false;
    filedialog::Request request;
    request.title = "never";
    dialogs.ask(request, nullptr, [&answered](Answer) { answered = true; });
    ASSERT_EQ(dialogs.helpersRunning(), 1u);
    // As the shell does when the database locks.
    dialogs.cancel();
    EXPECT_TRUE(app::test::runUntil(loop, [&] { return dialogs.helpersRunning() == 0; }));
    EXPECT_FALSE(answered);
}

TEST_F(FileDialogsTest, ANewRequestEndsTheOneBefore)
{
    std::vector<std::string> answers;
    filedialog::Request never;
    never.title = "never";
    dialogs.ask(never, nullptr, [&answers](Answer) { answers.push_back("never"); });
    filedialog::Request one;
    one.title = "one";
    dialogs.ask(one, nullptr, [&answers](Answer) { answers.push_back("one"); });
    EXPECT_TRUE(app::test::runUntil(loop, [&] { return dialogs.helpersRunning() == 0; }));
    EXPECT_EQ(answers, std::vector<std::string>{"one"});
}

TEST_F(FileDialogsTest, AHelperIgnoringTheEndIsKilledAfterTheGrace)
{
    ScratchDir scratch("passwords-dialog");
    filedialog::Request request;
    request.title = "stubborn";
    request.currentFolder = scratch.path();
    dialogs.ask(request, nullptr, [](Answer) {});
    ASSERT_TRUE(app::test::runUntil(loop, [&] { return std::filesystem::exists(scratch.file("ready")); }));
    dialogs.cancel();
    EXPECT_EQ(dialogs.helpersRunning(), 1u);
    EXPECT_EQ(timers.fire(std::chrono::milliseconds(2000)), 1u);
    EXPECT_TRUE(app::test::runUntil(loop, [&] { return dialogs.helpersRunning() == 0; }));
}

TEST_F(FileDialogsTest, GoingAwayEndsAndCollectsItsHelpers)
{
    pid_t pid = 0;
    {
        HelperFileDialogs scoped(options());
        filedialog::Request request;
        request.title = "never";
        scoped.ask(request, nullptr, [](Answer) {});
        ASSERT_EQ(scoped.helpersRunning(), 1u);
        pid = childRunning(std::filesystem::path(PASSWORDS_TEST_FAKE_FILE_DIALOG).filename().string());
        ASSERT_GT(pid, 0);
        // A group of its own, named by it.
        EXPECT_EQ(::getpgid(pid), pid);
    }
    // Collected, so no longer there at all, not even as a zombie.
    EXPECT_NE(::kill(pid, 0), 0);
}
