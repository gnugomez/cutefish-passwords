// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_portal.h"

#include "filedialog/portal.h"

#include <fcntl.h>

using namespace passwords::filedialog;
using passwords::filedialog::test::FakePortal;
namespace dbus = cutefish::base::dbus;

namespace {

// The helper's portal call and lifetime in this process, against the fake
// portal on the private bus.
class FileDialogPortalTest : public testing::Test
{
protected:
    void SetUp() override
    {
        bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(bus);
        ASSERT_EQ(::pipe2(cancel, O_CLOEXEC | O_NONBLOCK), 0);
    }

    void TearDown() override
    {
        ::close(cancel[0]);
        ::close(cancel[1]);
    }

    std::optional<Answer> run(const Request& request)
    {
        std::unique_ptr<Portal> portal = busPortal(bus.get());
        std::optional<Answer> answer;
        runDialog(request, *portal, loop, cancel[0], [&answer](const std::string& output) {
            answer = decodeAnswer(output);
            EXPECT_TRUE(answer);
        });
        return answer;
    }

    cutefish::base::EventLoop loop;
    FakePortal portal{loop};
    std::unique_ptr<dbus::Connection> bus;
    int cancel[2] = {-1, -1};
};

} // namespace

TEST_F(FileDialogPortalTest, SavingAsksWithTheWindowTitleNameAndFilters)
{
    portal.answerAtOnce = {0, {"file:///home/sam/A%20copy.kdbx"}};
    Request request;
    request.mode = Mode::SaveFile;
    request.title = "Save a Copy";
    request.acceptLabel = "Save";
    request.currentName = "Passwords.kdbx";
    request.currentFolder = "/home/sam";
    request.filters = {{"Password databases", {"*.kdbx"}}, {"All files", {"*"}}};
    request.parentWindow = "wayland:4f1c2a";
    EXPECT_EQ(run(request), (Answer{Answer::Kind::Chosen, {"/home/sam/A copy.kdbx"}, {}}));

    ASSERT_EQ(portal.calls.size(), 1u);
    FakePortal::Call& call = portal.calls.front();
    EXPECT_EQ(call.method, "SaveFile");
    EXPECT_EQ(call.parentWindow, "wayland:4f1c2a");
    EXPECT_EQ(call.title, "Save a Copy");
    EXPECT_EQ(call.options["modal"].value<bool>(), true);
    EXPECT_EQ(call.options["accept_label"].value<std::string>(), "Save");
    EXPECT_EQ(call.options["current_name"].value<std::string>(), "Passwords.kdbx");
    EXPECT_EQ(call.options["current_folder"].bytes(), std::string("/home/sam\0", 10));
    EXPECT_EQ(call.options.count("multiple"), 0u);
    const auto filters = call.options["filters"].value<std::vector<FakePortal::PortalFilter>>();
    ASSERT_EQ(filters.size(), 2u);
    EXPECT_EQ(std::get<0>(filters[0]), "Password databases");
    EXPECT_EQ(std::get<1>(filters[0]), (std::vector<FakePortal::PortalRule>{{0, "*.kdbx"}}));
}

TEST_F(FileDialogPortalTest, OpeningSeveralGivesEveryLocalPath)
{
    portal.answerAtOnce = {0, {"file:///a/one%0Aline.csv", "https://example.org/remote.csv", "file:///b/%FF.csv"}};
    Request request;
    request.mode = Mode::OpenFiles;
    std::optional<Answer> answer = run(request);
    EXPECT_EQ(answer, (Answer{Answer::Kind::Chosen, {"/a/one\nline.csv", "/b/\xff.csv"}, {}}));
    ASSERT_EQ(portal.calls.size(), 1u);
    EXPECT_EQ(portal.calls.front().method, "OpenFile");
    EXPECT_EQ(portal.calls.front().options["multiple"].value<bool>(), true);
    EXPECT_EQ(portal.calls.front().options["directory"].value<bool>(), false);
    EXPECT_EQ(portal.calls.front().parentWindow, "");
}

TEST_F(FileDialogPortalTest, AFolderIsAskedForAsOne)
{
    portal.answerAtOnce = {0, {"file:///home/sam/Backups"}};
    Request request;
    request.mode = Mode::OpenFolder;
    EXPECT_EQ(run(request), (Answer{Answer::Kind::Chosen, {"/home/sam/Backups"}, {}}));
    EXPECT_EQ(portal.calls.front().options["directory"].value<bool>(), true);
}

TEST_F(FileDialogPortalTest, TheUserCancellingIsCancelled)
{
    portal.answerAtOnce = {1, {}};
    EXPECT_EQ(run(Request{}), Answer{});
}

TEST_F(FileDialogPortalTest, OtherEndsAndRemoteFilesAreFailures)
{
    portal.answerAtOnce = {2, {}};
    EXPECT_EQ(run(Request{})->kind, Answer::Kind::Failed);
    portal.answerAtOnce = {0, {"https://example.org/a"}};
    EXPECT_EQ(run(Request{})->kind, Answer::Kind::Failed);
}

TEST_F(FileDialogPortalTest, CancellingClosesTheDialog)
{
    portal.onCall = [this] { EXPECT_EQ(::write(cancel[1], "x", 1), 1); };
    EXPECT_EQ(run(Request{}), Answer{});
    // The Close goes out once the loop runs again.
    EXPECT_TRUE(passwords::filedialog::test::runUntil(loop, [this] { return portal.closes == 1; }));
}
