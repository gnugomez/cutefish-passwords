// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/entrydetail.h"
#include "ui/entrylist.h"
#include "ui/generatorview.h"
#include "ui/unlockview.h"
#include "ui/welcomeview.h"

#include "ui/header_button.h"
#include "ui/keys.h"
#include "ui/test_driver.h"

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

static void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

TEST(WindowScenario, OpensOnTheWelcome)
{
    Scenario scenario;
    EXPECT_EQ(scenario.window.content(), PasswordsWindow::Content::Welcome);
    EXPECT_TRUE(scenario.driver.shows("welcome"));
    EXPECT_FALSE(scenario.driver.shows("unlock"));
    EXPECT_FALSE(scenario.driver.shows("browser"));
    EXPECT_FALSE(scenario.driver.shows("header:search"));
    EXPECT_FALSE(scenario.driver.shows("header:add"));
    EXPECT_FALSE(scenario.driver.shows("header:generator"));
    EXPECT_FALSE(scenario.driver.shows("header:lock"));
}

TEST(WindowScenario, WelcomeButtonsAsk)
{
    Scenario scenario;
    int open = 0;
    int create = 0;
    auto a = scenario.window.welcomeView().openRequested.connect([&] { ++open; });
    auto b = scenario.window.welcomeView().createRequested.connect([&] { ++create; });
    EXPECT_EQ(scenario.driver.text("welcome:open"), "Open Database…");
    EXPECT_EQ(scenario.driver.text("welcome:create"), "Create Database…");
    scenario.driver.click("welcome:open");
    EXPECT_EQ(open, 1);
    scenario.driver.click("welcome:create");
    EXPECT_EQ(create, 1);
}

TEST(WindowScenario, ContentsSwitch)
{
    Scenario scenario;
    scenario.window.showContent(PasswordsWindow::Content::Unlock);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("unlock"));
    EXPECT_FALSE(scenario.driver.shows("welcome"));
    EXPECT_TRUE(scenario.driver.hasFocus("unlock:password"));
    scenario.window.showContent(PasswordsWindow::Content::Browser);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("browser"));
    EXPECT_TRUE(scenario.driver.shows("header:search"));
    EXPECT_TRUE(scenario.driver.shows("header:add"));
    EXPECT_FALSE(scenario.driver.shows("unlock"));
}

TEST(WindowScenario, SearchTellsItsText)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database);
    std::vector<std::string> texts;
    auto subscription = scenario.window.searchTextChanged.connect([&](std::string text) { texts.push_back(text); });
    scenario.driver.typeKey(key::letter('f'), ControlModifier);
    EXPECT_TRUE(scenario.driver.hasFocus("header:search"));
    scenario.driver.typeText("ba");
    EXPECT_EQ(texts, (std::vector<std::string>{"b", "ba"}));
    EXPECT_EQ(scenario.window.searchText(), "ba");

    scenario.window.setSearchText("quiet");
    EXPECT_EQ(texts.size(), 2u);
    EXPECT_EQ(scenario.window.searchText(), "quiet");
}

TEST(WindowScenario, ArrowsInSearchMoveTheSelection)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database);
    scenario.window.focusSearch();
    scenario.driver.layout();
    scenario.driver.typeKey(key::Down);
    EXPECT_EQ(scenario.window.entryList().selectedIndex(), 0u);
    scenario.driver.typeKey(key::Down);
    EXPECT_EQ(scenario.window.entryList().selectedIndex(), 1u);
    scenario.driver.typeKey(key::Up);
    EXPECT_EQ(scenario.window.entryList().selectedIndex(), 0u);
    EXPECT_TRUE(scenario.driver.hasFocus("header:search"));

    scenario.driver.typeText("x");
    scenario.driver.typeKey(key::Escape);
    EXPECT_EQ(scenario.window.searchText(), "");
    scenario.driver.typeKey(key::Escape);
    EXPECT_TRUE(scenario.driver.hasFocus("entries"));
}

TEST(WindowScenario, ShortcutsAsk)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database, fullEntryUuid());
    int newEntry = 0;
    int lock = 0;
    int preferences = 0;
    std::vector<std::string> copied;
    int codes = 0;
    auto a = scenario.window.newEntryRequested.connect([&] { ++newEntry; });
    auto b = scenario.window.lockRequested.connect([&] { ++lock; });
    auto c = scenario.window.preferencesRequested.connect([&] { ++preferences; });
    auto d = scenario.window.entryDetail().copyRequested.connect([&](std::string key) { copied.push_back(key); });
    auto e = scenario.window.entryDetail().copyVerificationCodeRequested.connect([&] { ++codes; });

    scenario.driver.typeKey(key::letter('n'), ControlModifier);
    scenario.driver.typeKey(key::letter('l'), ControlModifier);
    scenario.driver.typeKey(',', ControlModifier);
    scenario.driver.typeKey(key::letter('b'), ControlModifier);
    scenario.driver.typeKey(key::letter('c'), ControlModifier);
    scenario.driver.typeKey(key::letter('t'), ControlModifier);
    EXPECT_EQ(newEntry, 1);
    EXPECT_EQ(lock, 1);
    EXPECT_EQ(preferences, 1);
    EXPECT_EQ(copied, (std::vector<std::string>{"UserName", "Password"}));
    EXPECT_EQ(codes, 1);
}

TEST(WindowScenario, CopyInTheSearchFieldStaysWithTheField)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database, fullEntryUuid());
    std::vector<std::string> copied;
    auto d = scenario.window.entryDetail().copyRequested.connect([&](std::string key) { copied.push_back(key); });
    scenario.window.focusSearch();
    scenario.driver.typeText("abc");
    scenario.driver.typeKey(key::letter('a'), ControlModifier);
    scenario.driver.typeKey(key::letter('c'), ControlModifier);
    EXPECT_TRUE(copied.empty());
}

TEST(WindowScenario, ShortcutsWaitForTheBrowser)
{
    Scenario scenario;
    int lock = 0;
    int newEntry = 0;
    auto a = scenario.window.lockRequested.connect([&] { ++lock; });
    auto b = scenario.window.newEntryRequested.connect([&] { ++newEntry; });
    scenario.driver.typeKey(key::letter('l'), ControlModifier);
    scenario.driver.typeKey(key::letter('n'), ControlModifier);
    EXPECT_EQ(lock, 0);
    EXPECT_EQ(newEntry, 0);
}

TEST(WindowScenario, CopyNeedsTheField)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    // A card: no user name, no code.
    showDatabase(scenario.window, database, uuidOf(40));
    std::vector<std::string> copied;
    int codes = 0;
    auto d = scenario.window.entryDetail().copyRequested.connect([&](std::string key) { copied.push_back(key); });
    auto e = scenario.window.entryDetail().copyVerificationCodeRequested.connect([&] { ++codes; });
    scenario.driver.typeKey(key::letter('b'), ControlModifier);
    scenario.driver.typeKey(key::letter('t'), ControlModifier);
    scenario.driver.typeKey(key::letter('c'), ControlModifier);
    EXPECT_EQ(copied, std::vector<std::string>{"Password"});
    EXPECT_EQ(codes, 0);
}

TEST(WindowScenario, HeaderButtons)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database);
    int newEntry = 0;
    int lock = 0;
    auto a = scenario.window.newEntryRequested.connect([&] { ++newEntry; });
    auto b = scenario.window.lockRequested.connect([&] { ++lock; });
    scenario.driver.click("header:add");
    EXPECT_EQ(newEntry, 1);
    scenario.driver.click("header:lock");
    EXPECT_EQ(lock, 1);
}

// The header's button stays pressed while the generator is open, which offers
// Use Password only to an entry being edited.
TEST(WindowScenario, HeaderGenerator)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database, fullEntryUuid());
    GeneratorPopup& generator = scenario.window.generator();
    const auto* button = scenario.driver.find<HeaderButton>("header:generator");
    scenario.driver.click("header:generator");
    ASSERT_TRUE(generator.isOpen());
    EXPECT_TRUE(button->isChecked());
    EXPECT_FALSE(TestDriver(*generator.window(), reportFailure).shows("generator:use"));
    generator.close();
    EXPECT_FALSE(button->isChecked());

    EXPECT_TRUE(scenario.driver.chooseMenuItem("File", "Password Generator"));
    ASSERT_TRUE(generator.isOpen());
    EXPECT_TRUE(button->isChecked());
    generator.close();

    editEntry(scenario.window, database, fullEntryUuid());
    scenario.driver.layout();
    scenario.driver.click("header:generator");
    ASSERT_TRUE(generator.isOpen());
    EXPECT_TRUE(TestDriver(*generator.window(), reportFailure).shows("generator:use"));
    generator.close();
}

// The database's settings are offered next to Settings, only while it is
// open.
TEST(WindowScenario, DatabaseSettingsOnlyWhileUnlocked)
{
    Scenario scenario;
    int asked = 0;
    auto a = scenario.window.databaseSettingsRequested.connect([&] { ++asked; });
    scenario.window.showContent(PasswordsWindow::Content::Unlock);
    scenario.driver.layout();
    TestDriver refused(scenario.window.window(), [](const std::string&) {});
    EXPECT_FALSE(refused.chooseMenuItem("Passwords", "Database Settings…"));
    scenario.driver.typeKey(',', ControlModifier | ShiftModifier);
    EXPECT_EQ(asked, 0);

    showDatabase(scenario.window, sampleDatabase());
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.chooseMenuItem("Passwords", "Database Settings…"));
    EXPECT_EQ(asked, 1);
    scenario.driver.typeKey(',', ControlModifier | ShiftModifier);
    EXPECT_EQ(asked, 2);
    scenario.driver.typeKey('<', ControlModifier | ShiftModifier);
    EXPECT_EQ(asked, 3);
}

TEST(WindowScenario, MainMenu)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database, fullEntryUuid());
    int lock = 0;
    int newEntry = 0;
    std::vector<std::string> copied;
    int codes = 0;
    auto a = scenario.window.lockRequested.connect([&] { ++lock; });
    auto b = scenario.window.newEntryRequested.connect([&] { ++newEntry; });
    auto d = scenario.window.entryDetail().copyRequested.connect([&](std::string key) { copied.push_back(key); });
    auto e = scenario.window.entryDetail().copyVerificationCodeRequested.connect([&] { ++codes; });
    EXPECT_TRUE(scenario.driver.chooseMenuItem("File", "New Password"));
    EXPECT_TRUE(scenario.driver.chooseMenuItem("File", "Lock"));
    EXPECT_TRUE(scenario.driver.chooseMenuItem("Edit", "Copy User Name"));
    EXPECT_TRUE(scenario.driver.chooseMenuItem("Edit", "Copy Password"));
    EXPECT_TRUE(scenario.driver.chooseMenuItem("Edit", "Copy Verification Code"));
    EXPECT_TRUE(scenario.driver.chooseMenuItem("Edit", "Find"));
    EXPECT_EQ(lock, 1);
    EXPECT_EQ(newEntry, 1);
    EXPECT_EQ(copied, (std::vector<std::string>{"UserName", "Password"}));
    EXPECT_EQ(codes, 1);
    EXPECT_TRUE(scenario.driver.hasFocus("header:search"));
}

TEST(WindowScenario, ListHeadingAndSortMenu)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("header:listTitle"), "All");
    EXPECT_EQ(scenario.driver.text("header:listCount"), std::to_string(allEntries(database).size()) + " Items");
    // The heading over the list, its buttons at the list's end.
    const RectF list = scenario.driver.frame("entries");
    EXPECT_GE(scenario.driver.frame("header:listTitle").x, list.x);
    EXPECT_LE(scenario.driver.frame("header:add").right(), list.right());
    EXPECT_LT(scenario.driver.frame("header:sort").right(), scenario.driver.frame("header:add").x + 1);

    std::vector<SortOrder> orders;
    auto subscription = scenario.window.sortOrderChanged.connect([&](SortOrder order) { orders.push_back(order); });
    scenario.driver.click("header:sort");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Date Edited"));
    ASSERT_EQ(orders.size(), 1u);
    EXPECT_EQ(orders[0].key, SortOrder::Key::DateEdited);
    EXPECT_TRUE(orders[0].ascending);
    scenario.driver.click("header:sort");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Descending"));
    EXPECT_EQ(scenario.window.sortOrder().key, SortOrder::Key::DateEdited);
    EXPECT_FALSE(scenario.window.sortOrder().ascending);
    // Choosing what is already chosen says nothing.
    scenario.driver.click("header:sort");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Descending"));
    EXPECT_EQ(orders.size(), 2u);
    // Set from outside: quiet.
    scenario.window.setSortOrder({});
    EXPECT_EQ(orders.size(), 2u);
    EXPECT_EQ(scenario.window.sortOrder().key, SortOrder::Key::Title);

    scenario.window.setSearchPlaceholder("Search Codes");
    EXPECT_EQ(scenario.window.searchPlaceholder(), "Search Codes");
}
