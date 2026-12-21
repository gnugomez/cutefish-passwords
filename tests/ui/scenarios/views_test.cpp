// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/dialogs.h"
#include "ui/generatorview.h"
#include "ui/settingswindow.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"

#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/menu.h"

#include <memory>

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

// The generator alone in a window, as the popup holds it.
struct GeneratorScenario
{
    GeneratorScenario()
    {
        auto content = std::make_unique<GeneratorView>();
        view = content.get();
        window.setContentView(std::move(content));
        window.resize(view->sizeHint());
        window.show();
        driver.setKeyboardFocus(true);
        driver.setActive(true);
        driver.layout();
        changes = view->optionsChanged.connect([this](GeneratorViewOptions options) { seen.push_back(options); });
    }

    Window window;
    GeneratorView* view;
    TestDriver driver{window, reportFailure};
    std::vector<GeneratorViewOptions> seen;
    cutefish::base::Subscription changes;
};

} // namespace

TEST(GeneratorScenario, TogglesClassesButKeepsTheLast)
{
    GeneratorScenario scenario;
    scenario.driver.click("generator:upper");
    ASSERT_EQ(scenario.seen.size(), 1u);
    EXPECT_FALSE(scenario.seen.back().upperCase);
    scenario.driver.click("generator:digits");
    scenario.driver.click("generator:symbols");
    EXPECT_EQ(scenario.seen.size(), 3u);
    EXPECT_EQ(classCount(scenario.view->options()), 1);
    // The last one stays on, and nothing is told.
    scenario.driver.click("generator:lower");
    scenario.driver.layout();
    EXPECT_EQ(scenario.seen.size(), 3u);
    EXPECT_TRUE(scenario.view->options().lowerCase);
    scenario.driver.click("generator:lookAlike");
    ASSERT_EQ(scenario.seen.size(), 4u);
    EXPECT_TRUE(scenario.seen.back().avoidLookAlike);
}

TEST(GeneratorScenario, LengthFollowsTheSlider)
{
    GeneratorScenario scenario;
    scenario.driver.dragSlider("generator:length", 0.25, 1);
    ASSERT_FALSE(scenario.seen.empty());
    EXPECT_EQ(scenario.seen.back().length, GeneratorViewOptions::maximumLength);
    EXPECT_EQ(scenario.driver.text("generator:lengthValue"), std::to_string(GeneratorViewOptions::maximumLength));
    scenario.driver.dragSlider("generator:length", 1, 0);
    EXPECT_EQ(scenario.seen.back().length, GeneratorViewOptions::minimumLength);
}

TEST(GeneratorScenario, ShowsThePasswordAndItsStrength)
{
    GeneratorScenario scenario;
    scenario.view->setPassword("abcd", 0, 18.8);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("generator:password"), "abcd");
    EXPECT_EQ(scenario.driver.text("generator:strengthLabel"), "Weak");
    EXPECT_EQ(scenario.driver.text("generator:entropy"), "19 bits");
    scenario.view->setPassword("Kq7#pX2!mW9$", 3, 131.1);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("generator:strengthLabel"), "Strong");
    EXPECT_EQ(scenario.view->strengthLevel(), 3);
}

TEST(GeneratorScenario, ButtonsAsk)
{
    GeneratorScenario scenario;
    scenario.view->setPassword("Kq7#pX2!mW9$", 3, 131.1);
    int regenerate = 0;
    std::vector<std::string> copied;
    std::vector<std::string> used;
    auto a = scenario.view->regenerateRequested.connect([&] { ++regenerate; });
    auto b = scenario.view->copyRequested.connect([&](std::string password) { copied.push_back(password); });
    auto c = scenario.view->usePasswordRequested.connect([&](std::string password) { used.push_back(password); });
    scenario.driver.click("generator:regenerate");
    scenario.driver.click("generator:copy");
    scenario.driver.click("generator:use");
    EXPECT_EQ(regenerate, 1);
    EXPECT_EQ(copied, std::vector<std::string>{"Kq7#pX2!mW9$"});
    EXPECT_EQ(used, std::vector<std::string>{"Kq7#pX2!mW9$"});
    scenario.view->setUseVisible(false);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("generator:use"));
}

TEST(GeneratorScenario, OpensFromTheHeaderWithoutUse)
{
    Scenario scenario;
    showDatabase(scenario.window, sampleDatabase());
    scenario.driver.layout();
    scenario.window.openGenerator();
    ASSERT_TRUE(scenario.window.generator().isOpen());
    TestDriver popup(*scenario.window.generator().window(), reportFailure);
    popup.layout();
    EXPECT_TRUE(popup.shows("generator:copy"));
    EXPECT_FALSE(popup.shows("generator:use"));
    popup.typeKey(key::Escape);
    EXPECT_FALSE(scenario.window.generator().isOpen());
}

TEST(SettingsScenario, TellsEachChange)
{
    Scenario scenario;
    SettingsWindow settings(&scenario.window.window());
    PreferencesData data;
    data.databasePath = "/data/household.kdbx";
    settings.setData(data);
    std::vector<PreferencesData> seen;
    int change = 0;
    int created = 0;
    std::vector<SettingsSection> sections;
    SettingsContext& context = settings.context();
    auto a = context.changed.connect([&](PreferencesData changed) { seen.push_back(changed); });
    auto b = context.changeDatabaseRequested.connect([&] { ++change; });
    auto c = context.newDatabaseRequested.connect([&] { ++created; });
    auto d = settings.sectionChanged.connect([&](SettingsSection section) { sections.push_back(section); });
    settings.show();
    ASSERT_TRUE(settings.isOpen());
    ASSERT_EQ(scenario.driver.dialog(), settings.window());
    TestDriver dialog(*settings.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    dialog.layout();
    // Without the browsers or the keyring, their sections aren't offered.
    EXPECT_TRUE(dialog.shows("settings:section:general"));
    EXPECT_FALSE(dialog.shows("settings:section:browsers"));
    EXPECT_FALSE(dialog.shows("settings:section:keyring"));
    EXPECT_EQ(dialog.text("settings:title"), "General");
    EXPECT_EQ(dialog.text("preferences:path"), "/data/household.kdbx");
    // Locked: what it holds isn't known.
    EXPECT_FALSE(dialog.shows("preferences:cipher"));
    EXPECT_TRUE(dialog.shows("preferences:lockedNote"));

    ASSERT_TRUE(dialog.click("settings:section:security"));
    dialog.layout();
    EXPECT_EQ(sections, std::vector<SettingsSection>{SettingsSection::Security});
    EXPECT_EQ(dialog.text("settings:title"), "Security");
    EXPECT_FALSE(dialog.shows("preferences:path"));
    EXPECT_EQ(dialog.text("preferences:lockAfter"), "5 minutes");
    EXPECT_EQ(dialog.text("preferences:clearClipboard"), "30 seconds");

    dialog.click("preferences:lockWithScreen");
    ASSERT_EQ(seen.size(), 1u);
    EXPECT_FALSE(seen.back().lockWithScreen);
    EXPECT_EQ(seen.back().databasePath, "/data/household.kdbx");

    dialog.click("preferences:lockWithScreen");
    ASSERT_EQ(seen.size(), 2u);
    EXPECT_TRUE(seen.back().lockWithScreen);

    dialog.click("preferences:lockAfter");
    EXPECT_TRUE(dialog.choosePopupItem("15 minutes"));
    ASSERT_EQ(seen.size(), 3u);
    EXPECT_EQ(seen.back().lockAfterSeconds, 900);

    dialog.click("preferences:clearClipboard");
    EXPECT_TRUE(dialog.choosePopupItem("Never"));
    ASSERT_EQ(seen.size(), 4u);
    EXPECT_EQ(seen.back().clearClipboardSeconds, 0);
    EXPECT_EQ(settings.data(), seen.back());

    // The keyboard moves through the sections.
    dialog.focus("settings:sidebar");
    dialog.typeKey(key::Up);
    dialog.layout();
    EXPECT_EQ(settings.section(), SettingsSection::General);
    dialog.click("preferences:change");
    EXPECT_EQ(change, 1);
    dialog.click("preferences:newDatabase");
    EXPECT_EQ(created, 1);

    // A new path while shown.
    data.databasePath = "/data/other.kdbx";
    settings.setData(data);
    dialog.layout();
    EXPECT_EQ(dialog.text("preferences:path"), "/data/other.kdbx");
    EXPECT_EQ(seen.size(), 4u);

    dialog.typeKey(key::Escape);
    EXPECT_FALSE(settings.isOpen());
}

// A section's own pages go back with Escape before the window closes.
TEST(SettingsScenario, EscapeGoesBackBeforeClosing)
{
    Scenario scenario;
    SettingsWindow settings(&scenario.window.window());
    PreferencesData data;
    data.keyringAvailable = true;
    data.keyring.group = "Keyring";
    data.keyring.status = KeyringData::Status::Taken;
    data.keyring.hasReport = true;
    settings.setData(data);
    settings.show();
    TestDriver dialog(*settings.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    ASSERT_TRUE(dialog.click("settings:section:keyring"));
    dialog.layout();
    EXPECT_FALSE(dialog.shows("settings:back"));
    ASSERT_TRUE(dialog.click("keyring:handOver"));
    dialog.layout();
    EXPECT_EQ(dialog.text("settings:title"), "Hand Over");
    EXPECT_TRUE(dialog.shows("settings:back"));
    dialog.typeKey(key::Escape);
    dialog.layout();
    EXPECT_TRUE(settings.isOpen());
    EXPECT_EQ(dialog.text("settings:title"), "Keyring");
    ASSERT_TRUE(dialog.click("keyring:report"));
    dialog.layout();
    ASSERT_TRUE(dialog.click("settings:back"));
    dialog.layout();
    EXPECT_FALSE(dialog.shows("settings:back"));

    // The keyring going away leaves its section.
    data.keyringAvailable = false;
    settings.setData(data);
    dialog.layout();
    EXPECT_EQ(settings.section(), SettingsSection::General);
    EXPECT_FALSE(dialog.shows("settings:section:keyring"));
    dialog.typeKey(key::Escape);
    EXPECT_FALSE(settings.isOpen());
}

TEST(DialogScenario, NewGroupTakesATrimmedName)
{
    Scenario scenario;
    GroupNameDialog group(&scenario.window.window(), GroupNameDialog::Mode::New, {}, "Finance");
    std::vector<std::string> names;
    int rejected = 0;
    auto a = group.accepted.connect([&](std::string name) { names.push_back(name); });
    auto b = group.rejected.connect([&] { ++rejected; });
    group.show();
    ASSERT_TRUE(group.isOpen());
    TestDriver dialog(*group.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    dialog.layout();
    EXPECT_TRUE(dialog.hasFocus("group:name"));
    EXPECT_EQ(dialog.text("group:accept"), "Create");
    EXPECT_TRUE(dialog.showsText("Inside “Finance”"));
    // Blank: not taken.
    dialog.typeText("   ");
    dialog.typeKey(key::Return);
    EXPECT_TRUE(group.isOpen());
    EXPECT_TRUE(names.empty());
    dialog.typeText("Taxes ");
    dialog.typeKey(key::Return);
    EXPECT_FALSE(group.isOpen());
    EXPECT_EQ(names, std::vector<std::string>{"Taxes"});
    EXPECT_EQ(rejected, 0);
}

TEST(DialogScenario, RenameStartsFromTheNameAndCancels)
{
    Scenario scenario;
    GroupNameDialog group(&scenario.window.window(), GroupNameDialog::Mode::Rename, "Servers");
    int accepted = 0;
    int rejected = 0;
    auto a = group.accepted.connect([&](std::string) { ++accepted; });
    auto b = group.rejected.connect([&] { ++rejected; });
    group.show();
    TestDriver dialog(*group.window(), reportFailure);
    dialog.setKeyboardFocus(true);
    dialog.setActive(true);
    dialog.layout();
    EXPECT_EQ(dialog.text("group:name"), "Servers");
    EXPECT_EQ(dialog.text("group:accept"), "Rename");
    EXPECT_FALSE(dialog.shows("group:place"));
    dialog.typeKey(key::Escape);
    EXPECT_FALSE(group.isOpen());
    EXPECT_EQ(rejected, 1);

    group.show();
    TestDriver again(*group.window(), reportFailure);
    again.layout();
    again.click("group:cancel");
    EXPECT_EQ(rejected, 2);
    EXPECT_EQ(accepted, 0);
}

TEST(DialogScenario, ConfirmationsAreDestructive)
{
    Scenario scenario;
    int deleted = 0;
    auto confirm = deleteEntryConfirmation(&scenario.window.window(), "Old Forum");
    confirm->onAccepted = [&] { ++deleted; };
    confirm->show();
    ASSERT_NE(scenario.driver.dialog(), nullptr);
    TestDriver alert(*scenario.driver.dialog(), reportFailure);
    alert.layout();
    EXPECT_TRUE(alert.showsText("Delete “Old Forum” Permanently?"));
    alert.typeKey(key::Escape);
    EXPECT_EQ(deleted, 0);
    EXPECT_TRUE(TestDriver::waitFor([&] { return scenario.driver.dialog() == nullptr; }));

    auto empty = emptyRecentlyDeletedConfirmation(&scenario.window.window(), 3);
    empty->onAccepted = [&] { ++deleted; };
    empty->show();
    ASSERT_NE(scenario.driver.dialog(), nullptr);
    TestDriver second(*scenario.driver.dialog(), reportFailure);
    second.layout();
    EXPECT_TRUE(second.showsText("Delete All Items Permanently?"));
    EXPECT_TRUE(second.clickText("Delete All"));
    EXPECT_EQ(deleted, 1);
    EXPECT_TRUE(TestDriver::waitFor([&] { return scenario.driver.dialog() == nullptr; }));

    // Deleting from the editor says where the password goes.
    auto password = deletePasswordConfirmation(&scenario.window.window(), "Old Forum", true);
    password->onAccepted = [&] { ++deleted; };
    password->show();
    ASSERT_NE(scenario.driver.dialog(), nullptr);
    TestDriver third(*scenario.driver.dialog(), reportFailure);
    third.layout();
    EXPECT_TRUE(third.showsText("Delete “Old Forum”?"));
    EXPECT_TRUE(third.showsText("You can recover it from Deleted."));
    EXPECT_TRUE(third.clickText("Delete Password"));
    EXPECT_EQ(deleted, 2);
}

TEST(MenuScenario, EntryMenuOffersWhatTheEntryHas)
{
    Scenario scenario;
    std::vector<std::string> done;
    EntryMenuOptions options;
    options.hasPassword = true;
    options.copyPassword = [&] { done.push_back("password"); };
    options.copyUserName = [&] { done.push_back("user"); };
    options.edit = [&] { done.push_back("edit"); };
    options.moveToRecentlyDeleted = [&] { done.push_back("delete"); };
    auto menu = entryContextMenu(options);
    menu->popupAt(&scenario.window.window(), {300, 100});
    // No user name: the item does nothing.
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy User Name"));
    EXPECT_TRUE(done.empty());
    menu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy Password"));
    menu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Delete Password"));
    EXPECT_EQ(done, (std::vector<std::string>{"password", "delete"}));
    menu->close();

    EntryMenuOptions bin;
    bin.inRecentlyDeleted = true;
    bin.putBack = [&] { done.push_back("back"); };
    bin.deletePermanently = [&] { done.push_back("gone"); };
    auto binMenu = entryContextMenu(bin);
    binMenu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Recover"));
    binMenu->popupAt(&scenario.window.window(), {300, 100});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Delete Permanently…"));
    EXPECT_EQ(done, (std::vector<std::string>{"password", "delete", "back", "gone"}));
}

TEST(MenuScenario, SidebarAsksForAGroupMenu)
{
    Scenario scenario;
    showDatabase(scenario.window, sampleDatabase());
    scenario.driver.layout();
    std::vector<std::string> ids;
    auto subscription = scenario.window.sidebar().contextMenuRequested.connect(
        [&](std::string id, PointF) { ids.push_back(id); });
    const std::string work = groupItemId(uuidOf(0x10005));
    scenario.driver.click("sidebar:" + work, MouseButton::Right);
    EXPECT_EQ(ids, std::vector<std::string>{work});
    // It does not select.
    EXPECT_EQ(scenario.window.sidebar().current(), "all");

    std::vector<std::string> done;
    GroupMenuOptions options;
    options.canDelete = false;
    options.newGroup = [&] { done.push_back("new"); };
    options.rename = [&] { done.push_back("rename"); };
    options.remove = [&] { done.push_back("remove"); };
    auto menu = groupContextMenu(options);
    menu->popupAt(&scenario.window.window(), {40, 200});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Delete…"));
    menu->popupAt(&scenario.window.window(), {40, 200});
    EXPECT_TRUE(scenario.driver.choosePopupItem("Rename…"));
    EXPECT_EQ(done, std::vector<std::string>{"rename"});
}
