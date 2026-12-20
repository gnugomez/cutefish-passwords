// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "shell/browsercontroller.h"
#include "ui/entrydetail.h"
#include "ui/entrylist.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"
#include "vault/search.h"
#include "vault/totp.h"

#include "ui/keys.h"

#include <filesystem>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
namespace key = cutefish::ui::key;

namespace {

std::string groupId(app::Session& session, const std::string& name)
{
    for (const model::Group& group : session.database().root.groups) {
        if (group.name == name)
            return ui::groupItemId(group.uuid);
    }
    ADD_FAILURE() << name;
    return {};
}

} // namespace

TEST_F(ShellTest, SidebarAndSearchFilterTheList)
{
    startUnlocked();
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Chat", "Mail"}));

    window().sidebar().selectByUser(groupId(*session, "Work"));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Mail"});
    EXPECT_EQ(preferences->lastSidebarItem(), groupId(*session, "Work"));

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::OneTimeCodes));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Bank"});

    window().sidebar().selectByUser(ui::tagItemId("work"));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Mail"});

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::AllItems));
    driver().focus("header:search");
    driver().typeText("ch");
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Chat"});
    driver().typeText("zzz");
    EXPECT_TRUE(listedTitles().empty());
    EXPECT_TRUE(driver().shows("entries:empty"));
    // The password is never searched.
    driver().typeKey(key::letter('a'), cutefish::ui::ControlModifier);
    driver().typeText("secret");
    EXPECT_TRUE(listedTitles().empty());
}

TEST_F(ShellTest, TheLastSidebarItemComesBackAfterUnlocking)
{
    startUnlocked();
    window().sidebar().selectByUser(groupId(*session, "Home"));
    session->lock();
    driver().layout();
    unlockWith(kPassword);
    EXPECT_EQ(window().sidebar().current(), groupId(*session, "Home"));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Bank"});
}

TEST_F(ShellTest, CopyingAPasswordShowsAToastAndClearsLater)
{
    startUnlocked();
    selectTitle("Mail");
    EXPECT_TRUE(clickInRow("detail:field:Password", "detail:copy:Password"));
    EXPECT_EQ(clipboard.text, "mail secret");
    EXPECT_TRUE(clipboard.secret);
    EXPECT_TRUE(driver().showsText("Password copied. It will be cleared from the clipboard in 30 seconds."));
    // Copying is not a use that rewrites the file.
    EXPECT_FALSE(saveTimer().isActive());
    EXPECT_EQ(session->findEntry(uuidOf("Mail"))->times.usageCount, 0u);

    ASSERT_TRUE(clipboardTimer().isActive());
    EXPECT_EQ(clipboardTimer().interval(), std::chrono::seconds(30));
    clipboardTimer().fire();
    EXPECT_TRUE(clipboard.text.empty());

    EXPECT_TRUE(clickInRow("detail:field:UserName", "detail:copy:UserName"));
    EXPECT_EQ(clipboard.text, "sam@example.org");
    EXPECT_FALSE(clipboard.secret);
    EXPECT_FALSE(clipboardTimer().isActive());
    EXPECT_TRUE(driver().showsText("User name copied."));
}

TEST_F(ShellTest, LockingTakesASecretOffTheClipboard)
{
    startUnlocked();
    selectTitle("Mail");
    clickInRow("detail:field:Password", "detail:copy:Password");
    ASSERT_EQ(clipboard.text, "mail secret");
    session->lock();
    EXPECT_TRUE(clipboard.text.empty());
}

TEST_F(ShellTest, RevealedValuesAreMaskedAgain)
{
    startUnlocked();
    selectTitle("Mail");
    driver().click("detail:reveal:Password");
    EXPECT_TRUE(window().entryDetail().isRevealed("Password"));
    selectTitle("Chat");
    EXPECT_FALSE(window().entryDetail().isRevealed("Password"));

    driver().click("detail:reveal:Password");
    ASSERT_TRUE(window().entryDetail().isRevealed("Password"));
    session->lock();
    driver().layout();
    EXPECT_FALSE(window().entryDetail().entry().has_value());
    unlockWith(kPassword);
    selectTitle("Chat");
    EXPECT_FALSE(window().entryDetail().isRevealed("Password"));
}

TEST_F(ShellTest, OneTimeCodesTickWhileShown)
{
    startUnlocked();
    selectTitle("Chat");
    EXPECT_EQ(ticker(), nullptr);

    selectTitle("Bank");
    FakeTimer* timer = ticker();
    ASSERT_NE(timer, nullptr);
    EXPECT_TRUE(timer->isActive());
    EXPECT_EQ(timer->interval(), std::chrono::seconds(1));
    const auto config = vault::parseOtpAuthUri("otpauth://totp/Bank:sam?secret=JBSWY3DPEHPK3PXP&issuer=Bank");
    ASSERT_TRUE(config);
    const std::string first = vault::totpCode(*config, now);
    EXPECT_EQ(driver().text("detail:value:otp"), first.substr(0, 3) + " " + first.substr(3));

    now += 30;
    timer->fire();
    driver().layout();
    const std::string second = vault::totpCode(*config, now);
    EXPECT_EQ(driver().text("detail:value:otp"), second.substr(0, 3) + " " + second.substr(3));
    EXPECT_TRUE(timer->isActive());

    clickInRow("detail:field:otp", "detail:copy:otp");
    EXPECT_EQ(clipboard.text, second);
    EXPECT_TRUE(clipboard.secret);

    selectTitle("Mail");
    EXPECT_FALSE(timer->isActive());
    selectTitle("Bank");
    EXPECT_TRUE(timer->isActive());
    session->lock();
    EXPECT_FALSE(timer->isActive());
    EXPECT_FALSE(shell->browser()->isTickerRunning());
}

TEST_F(ShellTest, ClosingTheWindowStopsTheTicker)
{
    startUnlocked();
    selectTitle("Bank");
    ASSERT_TRUE(ticker()->isActive());
    const size_t made = uiTimers.size();
    shell->closeWindow();
    // The timer went with the window's controllers, and no other was made.
    cutefish::ui::TestDriver::waitFor([this] { return shell->window() == nullptr; });
    EXPECT_EQ(shell->window(), nullptr);
    EXPECT_EQ(uiTimers.size(), made);
    EXPECT_EQ(exits, 0);
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(ShellTest, WebsitesOpenOnlyOverTheWeb)
{
    startUnlocked();
    selectTitle("Mail");
    clickInRow("detail:field:URL", "detail:open:URL");
    ASSERT_EQ(urls.opened, std::vector<std::string>{"https://mail.example.org/login"});
    selectTitle("Chat");
    clickInRow("detail:field:URL", "detail:open:URL");
    EXPECT_EQ(urls.opened.back(), "https://chat.example.org");

    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.change([](model::Database& database) {
        for (model::Entry& entry : database.root.entries) {
            entry.setValue(model::fields::Url, "file:///etc/passwd");
            entry.times.lastModification = 1'800'000'100;
        }
    }));
    ASSERT_TRUE(watches.notify());
    reloadTimer().fire();
    ASSERT_TRUE(cutefish::ui::TestDriver::waitFor([this] {
        const model::Entry* entry = session->findEntry(uuidOf("Chat"));
        return entry && entry->value(model::fields::Url) == "file:///etc/passwd";
    }, std::chrono::seconds(20)));
    window().entryDetail().openUrlRequested.emit("file:///etc/passwd");
    EXPECT_EQ(urls.opened.size(), 2u);
    driver().layout();
    EXPECT_TRUE(driver().showsText("Only web addresses can be opened."));
}

TEST_F(ShellTest, AttachmentsAreSavedForTheUserAlone)
{
    writeSampleDatabase(databasePath);
    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.change([](model::Database& database) {
        model::Attachment attachment;
        attachment.name = "recovery.txt";
        attachment.data = std::make_shared<const std::string>("recovery codes");
        database.root.entries.front().attachments.push_back(attachment);
    }));
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    selectTitle("Chat");
    const std::string target = scratch.file("saved.txt");
    files.answers.push_back(target);
    EXPECT_TRUE(clickInRow("detail:attachment:recovery.txt", "detail:save:recovery.txt"));
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::SaveAttachment);
    EXPECT_EQ(files.requests.back().suggestedName, "recovery.txt");
    EXPECT_EQ(app::test::contents(target), "recovery codes");
    EXPECT_EQ(std::filesystem::status(target).permissions() & std::filesystem::perms::all,
              std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
}

TEST_F(ShellTest, AnExternalChangeKeepsTheSelection)
{
    startUnlocked();
    selectTitle("Mail");
    const model::Uuid mail = uuidOf("Mail");
    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.change([](model::Database& database) {
        model::Entry entry;
        entry.setValue(model::fields::Title, "Added Elsewhere");
        ASSERT_TRUE(vault::addEntry(database, database.root.uuid, entry, 1'800'000'100));
    }));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(cutefish::ui::TestDriver::waitFor([this] { return listedTitles().size() == 4; },
                                                 std::chrono::seconds(20)));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Added Elsewhere", "Bank", "Chat", "Mail"}));
    EXPECT_EQ(window().entryList().selected(), mail);
    ASSERT_TRUE(window().entryDetail().entry());
    EXPECT_EQ(window().entryDetail().entry()->title, "Mail");
}
