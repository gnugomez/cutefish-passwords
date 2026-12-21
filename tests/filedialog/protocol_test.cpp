// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "filedialog/protocol.h"

#include <gtest/gtest.h>

using namespace passwords::filedialog;

namespace {

Request everything()
{
    Request request;
    request.mode = Mode::SaveFile;
    request.title = "Save a Copy";
    // Values that look like options, or hold anything but NUL, stay values.
    request.acceptLabel = "--title";
    request.filters = {{"Password databases", {"*.kdbx"}}, {"", {"*"}}, {"No patterns", {}}};
    request.currentName = "Passwords backup\n\"1\".kdbx";
    request.currentFolder = "/home/sam/A folder/\xff";
    request.parentWindow = "wayland:4f1c2a";
    request.parentProcess = 4242;
    return request;
}

} // namespace

TEST(FileDialogProtocol, ArgumentsComeBackAsTheyWent)
{
    for (const Mode mode : {Mode::OpenFile, Mode::OpenFiles, Mode::OpenFolder, Mode::SaveFile}) {
        Request request = everything();
        request.mode = mode;
        EXPECT_EQ(fromArguments(toArguments(request)), request);
    }
    Request bare;
    EXPECT_EQ(toArguments(bare), (std::vector<std::string>{"--mode", "open-file"}));
    EXPECT_EQ(fromArguments(toArguments(bare)), bare);
}

TEST(FileDialogProtocol, AnythingElseIsRefused)
{
    using Arguments = std::vector<std::string>;
    EXPECT_FALSE(fromArguments({}));
    EXPECT_FALSE(fromArguments(Arguments{"--title", "No mode"}));
    EXPECT_FALSE(fromArguments(Arguments{"--mode", "delete-file"}));
    EXPECT_FALSE(fromArguments(Arguments{"--mode", "open-file", "--title"}));
    EXPECT_FALSE(fromArguments(Arguments{"--mode", "open-file", "--unknown", "x"}));
    EXPECT_FALSE(fromArguments(Arguments{"--mode", "open-file", "--pattern", "*.kdbx"}));
    for (const char* process : {"0", "-1", "12x", "", "99999999999999"})
        EXPECT_FALSE(fromArguments(Arguments{"--mode", "open-file", "--parent-process", process})) << process;
}

TEST(FileDialogProtocol, AnswersComeBackAsTheyWent)
{
    const std::vector<Answer> answers = {
        {Answer::Kind::Chosen, {"/home/sam/Passwords.kdbx"}, {}},
        {Answer::Kind::Chosen, {"/a b/c", std::string("/line\nbreak\t\x01\xff"), "/\"quoted\""}, {}},
        {Answer::Kind::Cancelled, {}, {}},
        {Answer::Kind::Failed, {}, "org.freedesktop.DBus.Error.ServiceUnknown: no portal"},
        {Answer::Kind::Failed, {}, ""},
    };
    for (const Answer& answer : answers)
        EXPECT_EQ(decodeAnswer(encodeAnswer(answer)), answer);
    EXPECT_EQ(encodeAnswer({Answer::Kind::Chosen, {"/a", "/b"}, {}}), std::string("chosen\0/a\0/b\0", 13));
    EXPECT_EQ(encodeAnswer(Answer{}), std::string("cancelled\0", 10));
}

TEST(FileDialogProtocol, ANulInADetailDoesNotSplitIt)
{
    const Answer answer{Answer::Kind::Failed, {}, std::string("a\0b", 3)};
    EXPECT_EQ(decodeAnswer(encodeAnswer(answer)), (Answer{Answer::Kind::Failed, {}, "a b"}));
}

TEST(FileDialogProtocol, OutputCutShortOrMalformedIsNoAnswer)
{
    const std::string whole = encodeAnswer({Answer::Kind::Chosen, {"/a/b", "/c"}, {}});
    for (size_t size = 0; size < whole.size(); ++size) {
        const std::optional<Answer> part = decodeAnswer(std::string_view(whole).substr(0, size));
        // Cut at a field's end it may read as fewer paths, never as others.
        if (part) {
            EXPECT_EQ(part->kind, Answer::Kind::Chosen);
            EXPECT_EQ(part->paths, std::vector<std::string>{"/a/b"});
        }
    }
    for (const std::string& output : {std::string("chosen\n/a\n"), std::string("chosen\0", 7),
                                      std::string("chosen\0relative\0", 16), std::string("cancelled\0/a\0", 13),
                                      std::string("failed\0", 7), std::string("maybe\0", 6), std::string("\0", 1)})
        EXPECT_FALSE(decodeAnswer(output)) << output;
}
