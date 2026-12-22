// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "shell/editingcontroller.h"
#include "ui/browserview.h"
#include "ui/entrydetail.h"
#include "ui/entryeditor.h"
#include "ui/entrylist.h"
#include "ui/generatorview.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"
#include "vault/search.h"
#include "vault/totp.h"

#include "ui/keys.h"
#include "ui/menu.h"
#include "ui/test_input.h"
#include "ui/window.h"

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::ControlModifier;
namespace key = cutefish::ui::key;

namespace {

const model::Entry* entryTitled(const model::Database& database, const std::string& title)
{
    const model::Entry* found = nullptr;
    vault::forEachEntry(database, [&](const model::Entry& entry, auto) {
        if (entry.value(model::fields::Title) == title)
            found = &entry;
    });
    return found;
}

} // namespace

struct EditTest : ShellTest
{
    void retype(const std::string& name, const std::string& text)
    {
        driver().focus(name);
        driver().typeKey(key::letter('a'), ControlModifier);
        if (text.empty())
            driver().typeKey(key::BackSpace);
        else
            driver().typeText(text);
    }

    bool editing() { return window().browserView().isEditing(); }
};

TEST_F(EditTest, NewEntryIsSavedToTheFileWithEveryStandardField)
{
    startUnlocked();
    window().sidebar().selectByUser(ui::groupItemId(session->database().root.groups[0].uuid));
    driver().click("header:add");
    ASSERT_TRUE(editing());
    EXPECT_TRUE(window().entryEditor().isNew());
    retype("editor:input:Title", "Forum");
    retype("editor:input:Password", "forum secret");
    retype("editor:input:otp", "JBSW Y3DP EHPK 3PXP");
    EXPECT_FALSE(driver().shows("editor:otpProblem"));
    driver().click("header:save");
    EXPECT_FALSE(editing());
    EXPECT_EQ(window().entryDetail().entry()->title, "Forum");
    EXPECT_EQ(window().entryList().selected(), uuidOf("Forum"));

    saveNow();
    const std::optional<model::Database> onDisk = readBack();
    ASSERT_TRUE(onDisk);
    const model::Entry* forum = entryTitled(*onDisk, "Forum");
    ASSERT_NE(forum, nullptr);
    for (std::string_view key : {model::fields::Title, model::fields::UserName, model::fields::Password,
                                 model::fields::Url, model::fields::Notes})
        EXPECT_NE(forum->field(key), nullptr) << key;
    EXPECT_TRUE(forum->field(model::fields::Password)->isProtected);
    EXPECT_EQ(forum->value(model::fields::Password), "forum secret");
    const std::optional<vault::TotpConfig> config = vault::totpConfig(*forum);
    ASSERT_TRUE(config);
    EXPECT_EQ(vault::base32Encode(config->secret), "JBSWY3DPEHPK3PXP");
    // In the group selected when it was made.
    EXPECT_EQ(vault::findEntry(*onDisk, forum->uuid).parent->name, "Work");
}

TEST_F(EditTest, AnInvalidOneTimePasswordIsNotSaved)
{
    startUnlocked();
    driver().click("header:add");
    retype("editor:input:Title", "Odd");
    retype("editor:input:otp", "not a secret!");
    EXPECT_TRUE(driver().shows("editor:otpProblem"));
    driver().click("header:save");
    EXPECT_TRUE(editing());
    EXPECT_EQ(listedTitles().size(), 3u);
}

TEST_F(EditTest, EditingChangesTheEntryAndMovesIt)
{
    startUnlocked();
    selectTitle("Chat");
    driver().click("header:edit");
    ASSERT_TRUE(editing());
    retype("editor:input:UserName", "samantha");
    ui::EntryEditData data = window().entryEditor().data();
    data.group = session->database().root.groups[1].uuid;
    window().entryEditor().saveRequested.emit(data);
    EXPECT_FALSE(editing());
    saveNow();
    const std::optional<model::Database> onDisk = readBack();
    ASSERT_TRUE(onDisk);
    const model::Entry* chat = entryTitled(*onDisk, "Chat");
    ASSERT_NE(chat, nullptr);
    EXPECT_EQ(chat->value(model::fields::UserName), "samantha");
    EXPECT_EQ(vault::findEntry(*onDisk, chat->uuid).parent->name, "Home");
    EXPECT_EQ(chat->history.size(), 1u);
}

TEST_F(EditTest, LeavingAChangedEditorAsksFirst)
{
    startUnlocked();
    selectTitle("Chat");
    driver().click("header:edit");
    retype("editor:input:Title", "Chatter");
    window().entryList().selectByUser(uuidOf("Mail"));
    ASSERT_NE(driver().dialog(), nullptr);
    answerAlert("Keep Editing");
    EXPECT_TRUE(editing());
    EXPECT_EQ(window().entryList().selected(), uuidOf("Chat"));

    window().entryList().selectByUser(uuidOf("Mail"));
    answerAlert("Discard");
    EXPECT_FALSE(editing());
    EXPECT_EQ(window().entryList().selected(), uuidOf("Mail"));
    EXPECT_NE(entryTitled(session->database(), "Chat"), nullptr);
    EXPECT_EQ(entryTitled(session->database(), "Chatter"), nullptr);
    EXPECT_FALSE(saveTimer().isActive());
}

TEST_F(EditTest, CancelWithoutChangesLeavesAtOnce)
{
    startUnlocked();
    selectTitle("Chat");
    driver().click("header:edit");
    driver().click("header:cancel");
    EXPECT_FALSE(editing());
    EXPECT_EQ(driver().dialog(), nullptr);
}

TEST_F(EditTest, LockingLeavesTheEditorAndForgetsTheDraft)
{
    startUnlocked();
    selectTitle("Chat");
    driver().click("header:edit");
    retype("editor:input:Password", "draft secret");
    session->lock();
    driver().layout();
    EXPECT_FALSE(editing());
    EXPECT_TRUE(window().entryEditor().data().password.empty());
    EXPECT_TRUE(window().entryList().rows().empty());
    EXPECT_TRUE(window().sidebar().items().empty());
}

TEST_F(EditTest, TheGeneratorFillsTheEditor)
{
    startUnlocked();
    driver().click("header:add");
    driver().click("editor:generate");
    ASSERT_TRUE(window().generator().isOpen());
    ui::GeneratorView& generator = window().generator().view();
    // Six words, unless the user chose otherwise.
    EXPECT_EQ(std::count(generator.password().begin(), generator.password().end(), '-'), 5);
    EXPECT_EQ(generator.strengthLevel(), 2);
    ui::GeneratorViewOptions options = generator.options();
    options.words = 7;
    options.wordList = ui::GeneratorViewOptions::WordList::Short;
    options.separator = "/";
    options.casing = ui::GeneratorViewOptions::Casing::Upper;
    options.hackerify = ui::GeneratorViewOptions::Hackerify::EveryWord;
    options.salt = ui::GeneratorViewOptions::Salt::Start;
    generator.optionsChanged.emit(options);
    EXPECT_EQ(std::count(generator.password().begin(), generator.password().end(), '/'), 7);
    EXPECT_EQ(generator.password().find('/'), 4u);
    EXPECT_EQ(generator.password().find_first_of("abcdefghijklmnopqrstuvwxyz", 5), std::string::npos);
    EXPECT_EQ(generator.password().find_first_of("AEIOST", 5), std::string::npos);
    options.kind = ui::GeneratorViewOptions::Kind::Characters;
    options.length = 32;
    options.symbols = false;
    generator.optionsChanged.emit(options);
    EXPECT_EQ(generator.password().size(), 32u);
    EXPECT_EQ(generator.password().find_first_of("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"), std::string::npos);
    EXPECT_EQ(generator.strengthLevel(), 3);
    const std::string password = generator.password();
    generator.usePasswordRequested.emit(password);
    EXPECT_EQ(window().entryEditor().data().password, password);
    // For the next start.
    EXPECT_EQ(ui::generatorOptionsFromPreference(preferences->generatorOptions()), options);
}

TEST_F(EditTest, DeleteThenRecoverThenDeletePermanently)
{
    startUnlocked();
    selectTitle("Chat");
    window().entryList().contextMenuRequested.emit(uuidOf("Chat"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Delete Password"));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Mail"}));
    EXPECT_TRUE(driver().showsText("Moved to Deleted."));

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::RecentlyDeleted));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Chat"});
    EXPECT_EQ(driver().text("header:listTitle"), "Deleted");
    EXPECT_EQ(driver().text("header:listCount"), "1 Item");
    window().entryList().contextMenuRequested.emit(uuidOf("Chat"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Recover"));
    EXPECT_TRUE(listedTitles().empty());
    EXPECT_TRUE(driver().showsText("No Deleted Items"));

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::AllItems));
    EXPECT_EQ(listedTitles().size(), 3u);
    selectTitle("Mail");
    window().entryList().contextMenuRequested.emit(uuidOf("Mail"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Delete Password"));
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::RecentlyDeleted));
    selectTitle("Mail");
    driver().click("detail:delete");
    answerAlert("Cancel");
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Mail"});
    driver().click("detail:delete");
    answerAlert("Delete");
    EXPECT_TRUE(listedTitles().empty());

    saveNow();
    const std::optional<model::Database> onDisk = readBack();
    ASSERT_TRUE(onDisk);
    EXPECT_EQ(entryTitled(*onDisk, "Mail"), nullptr);
    EXPECT_NE(entryTitled(*onDisk, "Chat"), nullptr);
    EXPECT_FALSE(vault::isInRecycleBin(*onDisk, entryTitled(*onDisk, "Chat")->uuid));
}

TEST_F(EditTest, RecoverFromTheDetail)
{
    startUnlocked();
    window().entryList().contextMenuRequested.emit(uuidOf("Chat"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Delete Password"));
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::RecentlyDeleted));
    selectTitle("Chat");
    EXPECT_FALSE(driver().shows("header:edit"));
    driver().click("header:recover");
    EXPECT_TRUE(listedTitles().empty());
    EXPECT_TRUE(driver().showsText("Recovered."));
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::AllItems));
    EXPECT_EQ(listedTitles().size(), 3u);
}

TEST_F(EditTest, DeletingFromTheEditorAsksFirst)
{
    startUnlocked();
    selectTitle("Chat");
    driver().click("header:edit");
    driver().layout();
    // At the end of the form.
    cutefish::ui::ScrollEvent toTheEnd;
    toTheEnd.deltaY = 2000;
    driver().scroll("editor:scroll", toTheEnd);
    driver().layout();
    ASSERT_TRUE(driver().shows("editor:delete"));
    int asked = 0;
    auto subscription = window().entryEditor().deleteRequested.connect([&] { ++asked; });
    EXPECT_TRUE(driver().click("editor:delete"));
    EXPECT_EQ(asked, 1);
    answerAlert("Cancel");
    EXPECT_TRUE(editing());
    driver().click("editor:delete");
    answerAlert("Delete Password");
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Mail"}));
    EXPECT_FALSE(editing());
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::RecentlyDeleted));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Chat"});

    // A new password has nothing to delete.
    driver().click("header:add");
    driver().layout();
    EXPECT_FALSE(driver().shows("editor:delete"));
}

TEST_F(EditTest, EmptyingDeletedAsksFirst)
{
    startUnlocked();
    for (const char* title : {"Chat", "Bank"}) {
        window().entryList().contextMenuRequested.emit(uuidOf(title), {200, 200});
        ASSERT_TRUE(driver().choosePopupItem("Delete Password"));
    }
    window().sidebar().contextMenuRequested.emit(std::string(ui::sidebar_ids::RecentlyDeleted), {40, 200});
    ASSERT_TRUE(driver().choosePopupItem("Delete All Permanently…"));
    answerAlert("Delete All");
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::RecentlyDeleted));
    EXPECT_TRUE(listedTitles().empty());
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::AllItems));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Mail"});
}

TEST_F(EditTest, GroupsAreMadeRenamedAndDeleted)
{
    startUnlocked();
    const std::string work = ui::groupItemId(session->database().root.groups[0].uuid);
    window().sidebar().contextMenuRequested.emit(work, {40, 200});
    ASSERT_TRUE(driver().choosePopupItem("New Group…"));
    {
        std::unique_ptr<cutefish::ui::TestDriver> dialog = dialogDriver();
        ASSERT_NE(dialog, nullptr);
        dialog->focus("group:name");
        dialog->typeText("Projects");
        dialog->click("group:accept");
    }
    cutefish::ui::TestDriver::waitFor([this] { return driver().dialog() == nullptr; });
    const model::Group& created = session->database().root.groups[0].groups.at(0);
    EXPECT_EQ(created.name, "Projects");
    EXPECT_EQ(window().sidebar().current(), ui::groupItemId(created.uuid));

    const std::string projects = ui::groupItemId(created.uuid);
    window().sidebar().contextMenuRequested.emit(projects, {40, 200});
    ASSERT_TRUE(driver().choosePopupItem("Rename…"));
    {
        std::unique_ptr<cutefish::ui::TestDriver> dialog = dialogDriver();
        ASSERT_NE(dialog, nullptr);
        dialog->focus("group:name");
        dialog->typeKey(key::letter('a'), ControlModifier);
        dialog->typeText("Clients");
        dialog->typeKey(key::Return);
    }
    cutefish::ui::TestDriver::waitFor([this] { return driver().dialog() == nullptr; });
    EXPECT_EQ(session->database().root.groups[0].groups.at(0).name, "Clients");

    window().sidebar().contextMenuRequested.emit(work, {40, 200});
    ASSERT_TRUE(driver().choosePopupItem("Delete…"));
    answerAlert("Delete");
    EXPECT_EQ(window().sidebar().current(), std::string(ui::sidebar_ids::AllItems));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Chat"}));
    saveNow();
    const std::optional<model::Database> onDisk = readBack();
    ASSERT_TRUE(onDisk);
    EXPECT_TRUE(vault::isInRecycleBin(*onDisk, entryTitled(*onDisk, "Mail")->uuid));
}

TEST_F(EditTest, TheGroupsHeadingsButtonMakesATopLevelGroup)
{
    startUnlocked();
    const size_t before = session->database().root.groups.size();
    ASSERT_TRUE(driver().shows("sidebar:newGroup"));
    EXPECT_EQ(driver().find<cutefish::ui::View>("sidebar:newGroup")->toolTip(), "New Group");
    ASSERT_TRUE(driver().click("sidebar:newGroup"));
    {
        std::unique_ptr<cutefish::ui::TestDriver> dialog = dialogDriver();
        ASSERT_NE(dialog, nullptr);
        dialog->focus("group:name");
        dialog->typeText("Travel");
        dialog->click("group:accept");
    }
    cutefish::ui::TestDriver::waitFor([this] { return driver().dialog() == nullptr; });
    const std::vector<model::Group>& groups = session->database().root.groups;
    ASSERT_EQ(groups.size(), before + 1);
    const auto travel = std::find_if(groups.begin(), groups.end(), [](const model::Group& group) {
        return group.name == "Travel";
    });
    ASSERT_NE(travel, groups.end());
    // At the top level, and selected, as a group made inside another is.
    EXPECT_EQ(window().sidebar().current(), ui::groupItemId(travel->uuid));
    EXPECT_EQ(preferences->lastSidebarItem(), ui::groupItemId(travel->uuid));
    driver().layout();
    EXPECT_TRUE(driver().shows("sidebar:" + ui::groupItemId(travel->uuid)));
}

TEST_F(EditTest, TheSidebarsEmptySpaceOffersNewGroup)
{
    // No groups at all: the heading and its button are there all the same.
    writeDatabase(databasePath, {{"", {{"Forum", "sam", "1234", "forum.example.org", {}, {}}}}});
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    const size_t before = session->database().root.groups.size();
    driver().layout();
    EXPECT_TRUE(driver().shows("sidebar:section:groups"));
    EXPECT_TRUE(driver().shows("sidebar:newGroup"));

    // A right press below the lines.
    const cutefish::ui::RectF sidebar = driver().frame("sidebar");
    cutefish::ui::TestInput::click(window().window(), {sidebar.x + sidebar.width / 2, sidebar.bottom() - 20},
                                   cutefish::ui::MouseButton::Right);
    ASSERT_TRUE(driver().choosePopupItem("New Group…"));
    {
        std::unique_ptr<cutefish::ui::TestDriver> dialog = dialogDriver();
        ASSERT_NE(dialog, nullptr);
        dialog->focus("group:name");
        dialog->typeText("Projects");
        dialog->typeKey(key::Return);
    }
    cutefish::ui::TestDriver::waitFor([this] { return driver().dialog() == nullptr; });
    const std::vector<model::Group>& groups = session->database().root.groups;
    ASSERT_EQ(groups.size(), before + 1);
    EXPECT_EQ(groups.back().name, "Projects");
    EXPECT_EQ(window().sidebar().current(), ui::groupItemId(groups.back().uuid));

    // The heading's own menu offers it too.
    window().sidebar().contextMenuRequested.emit(std::string(ui::sidebar_ids::GroupsSection), {40, 200});
    EXPECT_TRUE(driver().choosePopupItem("New Group…"));
    std::unique_ptr<cutefish::ui::TestDriver> dialog = dialogDriver();
    ASSERT_NE(dialog, nullptr);
    dialog->typeKey(key::Escape);
    cutefish::ui::TestDriver::waitFor([this] { return driver().dialog() == nullptr; });
    EXPECT_EQ(session->database().root.groups.size(), before + 1);
}

TEST(EditingLogic, OneTimePasswordText)
{
    EXPECT_TRUE(isValidOtpText(""));
    EXPECT_TRUE(isValidOtpText("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP"));
    EXPECT_TRUE(isValidOtpText("jbsw y3dp ehpk 3pxp"));
    EXPECT_FALSE(isValidOtpText("not a secret!"));
    EXPECT_FALSE(isValidOtpText("otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP&counter=1"));

    const std::string uri = otpUriFor("JBSW Y3DP EHPK 3PXP", "Site");
    const std::optional<vault::TotpConfig> config = vault::parseOtpAuthUri(uri);
    ASSERT_TRUE(config);
    EXPECT_EQ(vault::base32Encode(config->secret), "JBSWY3DPEHPK3PXP");
    EXPECT_EQ(config->account, "Site");
    EXPECT_EQ(otpUriFor("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP", "x"), "otpauth://totp/A?secret=JBSWY3DPEHPK3PXP");
}

TEST(EditingLogic, NewEntriesHaveTheStandardFields)
{
    const model::Entry entry = newEntryDraft();
    ASSERT_EQ(entry.strings.size(), 5u);
    EXPECT_TRUE(entry.field(model::fields::Password)->isProtected);
    EXPECT_FALSE(entry.field(model::fields::Title)->isProtected);
}

TEST_F(EditTest, EmailAndFurtherWebsitesAreEdited)
{
    startUnlocked();
    selectTitle("Chat");
    driver().click("header:edit");
    ASSERT_TRUE(editing());
    ASSERT_TRUE(driver().shows("editor:input:Email"));
    EXPECT_LT(driver().frame("editor:input:UserName").y, driver().frame("editor:input:Email").y);
    retype("editor:input:Email", "sam@example.org");

    // Two websites added, the first removed again: the second keeps its field.
    EXPECT_TRUE(driver().click("editor:addWebsite"));
    driver().layout();
    ASSERT_TRUE(driver().shows("editor:input:website:0"));
    EXPECT_TRUE(driver().hasFocus("editor:input:website:0"));
    driver().typeText("one.example.org");
    EXPECT_TRUE(driver().click("editor:addWebsite"));
    driver().layout();
    driver().typeText("two.example.org");
    driver().click("header:save");
    EXPECT_FALSE(editing());
    const model::Entry* chat = session->findEntry(uuidOf("Chat"));
    ASSERT_TRUE(chat);
    EXPECT_EQ(chat->value("Email"), "sam@example.org");
    EXPECT_EQ(chat->value("URL-2"), "one.example.org");
    EXPECT_EQ(chat->value("URL-3"), "two.example.org");

    driver().click("header:edit");
    driver().layout();
    ASSERT_TRUE(driver().shows("editor:website:0:remove"));
    EXPECT_TRUE(driver().click("editor:website:0:remove"));
    driver().layout();
    EXPECT_EQ(driver().text("editor:input:website:0"), "two.example.org");
    driver().click("header:save");
    chat = session->findEntry(uuidOf("Chat"));
    EXPECT_EQ(chat->field("URL-2"), nullptr);
    EXPECT_EQ(chat->value("URL-3"), "two.example.org");
    driver().layout();
    EXPECT_TRUE(driver().shows("detail:field:URL-3"));
}

TEST_F(EditTest, ATagWithAColonIsRefused)
{
    startUnlocked();
    selectTitle("Chat");
    driver().click("header:edit");
    cutefish::ui::ScrollEvent toTheEnd;
    toTheEnd.deltaY = 2000;
    driver().scroll("editor:scroll", toTheEnd);
    retype("editor:input:tags", "home, a:b");
    driver().layout();
    EXPECT_TRUE(driver().shows("editor:tagProblem"));
    cutefish::ui::ScrollEvent toTheTop;
    toTheTop.deltaY = -2000;
    driver().scroll("editor:scroll", toTheTop);
    driver().click("header:save");
    EXPECT_TRUE(editing());
    driver().scroll("editor:scroll", toTheEnd);
    retype("editor:input:tags", "home");
    driver().layout();
    EXPECT_FALSE(driver().shows("editor:tagProblem"));
    driver().scroll("editor:scroll", toTheTop);
    driver().click("header:save");
    EXPECT_FALSE(editing());
    EXPECT_EQ(session->findEntry(uuidOf("Chat"))->tags, std::vector<std::string>{"home"});
}
