// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/sampledatabase.h"
#include "ui/entryrows.h"
#include "ui/quickaccess.h"

#include "ui/keys.h"
#include "ui/menu.h"
#include "ui/status_item.h"
#include "ui/test_driver.h"
#include "ui/window.h"

#include <gtest/gtest.h>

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

EntryRow row(uint32_t number, std::string title, std::string userName, bool code)
{
    EntryRow row;
    row.uuid = uuidOf(number);
    row.title = std::move(title);
    row.subtitle = userName;
    row.hasUserName = !userName.empty();
    row.hasVerificationCode = code;
    return row;
}

// The menu bar's item made headless, unlocked over three entries, and
// every request it makes counted.
struct QuickScenario
{
    explicit QuickScenario(bool statusItems = true)
        : quick(statusItems)
    {
        QuickAccessView& view = quick.view();
        subscriptions.push_back(view.searchTextChanged.connect([this](std::string text) { searches.push_back(text); }));
        subscriptions.push_back(view.copyPasswordRequested.connect([this](model::Uuid uuid) { asked("password", uuid); }));
        subscriptions.push_back(view.copyUserNameRequested.connect([this](model::Uuid uuid) { asked("user", uuid); }));
        subscriptions.push_back(
            view.copyVerificationCodeRequested.connect([this](model::Uuid uuid) { asked("code", uuid); }));
        subscriptions.push_back(view.showEntryRequested.connect([this](model::Uuid uuid) { asked("show", uuid); }));
        subscriptions.push_back(view.unlockRequested.connect([this](std::string password) { unlocks.push_back(password); }));
        subscriptions.push_back(quick.openApplicationRequested.connect([this] { requests.push_back("open"); }));
        subscriptions.push_back(quick.lockRequested.connect([this] { requests.push_back("lock"); }));
        subscriptions.push_back(quick.quitRequested.connect([this] { requests.push_back("quit"); }));
        quick.setStatusItemVisible(true);
        quick.setState(QuickAccessView::State::Unlocked);
        quick.setRows({row(1, "Mail", "sam@example.org", false), row(2, "Bank", "", true),
                       row(3, "Chat", "sam", true)});
    }

    void asked(const std::string& what, const model::Uuid& uuid) { requests.push_back(what + ":" + std::to_string(uuid.bytes[15])); }

    // A driver for the open popup, with the keyboard.
    std::unique_ptr<TestDriver> popup()
    {
        EXPECT_TRUE(quick.isOpen());
        if (!quick.window())
            return nullptr;
        auto driver = std::make_unique<TestDriver>(*quick.window(), reportFailure);
        driver->setKeyboardFocus(true);
        driver->setActive(true);
        driver->layout();
        return driver;
    }

    QuickAccess quick;
    std::vector<std::string> searches;
    std::vector<std::string> requests;
    std::vector<std::string> unlocks;
    std::vector<cutefish::base::Subscription> subscriptions;
};

} // namespace

TEST(QuickAccessScenario, StatusItemOpensThePopup)
{
    QuickScenario scenario;
    StatusItem* item = scenario.quick.statusItem();
    ASSERT_NE(item, nullptr);
    EXPECT_FALSE(scenario.quick.isOpen());
    TestDriver bar(item->window(), reportFailure);
    bar.layout();
    EXPECT_TRUE(bar.shows("quick:item"));
    bar.click("quick:item");
    EXPECT_TRUE(scenario.quick.isOpen());
    bar.click("quick:item");
    EXPECT_FALSE(scenario.quick.isOpen());

    scenario.quick.setStatusItemVisible(false);
    EXPECT_EQ(scenario.quick.statusItem(), nullptr);
    // Still there from a shortcut, as a window of its own.
    scenario.quick.open();
    EXPECT_TRUE(scenario.quick.isOpen());
    scenario.quick.close();
}

TEST(QuickAccessScenario, StatusItemMenu)
{
    QuickScenario scenario;
    TestDriver bar(scenario.quick.statusItem()->window(), reportFailure);
    bar.layout();
    bar.click("quick:item", MouseButton::Right);
    ASSERT_NE(scenario.quick.menu(), nullptr);
    EXPECT_TRUE(bar.choosePopupItem("Lock"));
    bar.click("quick:item", MouseButton::Right);
    EXPECT_TRUE(bar.choosePopupItem("Open Passwords"));
    bar.click("quick:item", MouseButton::Right);
    EXPECT_TRUE(bar.choosePopupItem("Quit Passwords"));
    EXPECT_EQ(scenario.requests, (std::vector<std::string>{"lock", "open", "quit"}));
    // Locked: nothing to lock.
    scenario.quick.setState(QuickAccessView::State::Locked);
    bar.click("quick:item", MouseButton::Right);
    EXPECT_TRUE(bar.choosePopupItem("Lock"));
    EXPECT_EQ(scenario.requests.size(), 3u);
}

TEST(QuickAccessScenario, KeyboardCopiesThePassword)
{
    QuickScenario scenario;
    scenario.quick.open();
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    EXPECT_TRUE(popup->hasFocus("quick:search"));
    EXPECT_EQ(popup->countShown("quick:row:0") + popup->countShown("quick:row:1") + popup->countShown("quick:row:2"), 3u);
    popup->typeText("ba");
    EXPECT_EQ(scenario.searches, (std::vector<std::string>{"b", "ba"}));
    popup->typeKey(key::Down);
    popup->typeKey(key::Down);
    popup->typeKey(key::Down);
    EXPECT_EQ(scenario.quick.view().selectedIndex(), 2u);
    popup->typeKey(key::Up);
    EXPECT_EQ(scenario.quick.view().selectedIndex(), 1u);
    popup->typeKey(key::Return);
    EXPECT_EQ(scenario.requests, std::vector<std::string>{"password:2"});
    EXPECT_FALSE(scenario.quick.isOpen());

    // A fresh start on the next opening.
    scenario.quick.open();
    popup = scenario.popup();
    EXPECT_EQ(popup->text("quick:search"), "");
    EXPECT_EQ(scenario.quick.view().selectedIndex(), 0u);
    EXPECT_EQ(scenario.searches.size(), 2u);
}

TEST(QuickAccessScenario, TitleRowAndSection)
{
    QuickScenario scenario;
    int added = 0;
    int opened = 0;
    auto a = scenario.quick.view().newEntryRequested.connect([&] { ++added; });
    auto b = scenario.quick.view().openApplicationRequested.connect([&] { ++opened; });
    scenario.quick.view().setSectionTitle("Recently Created");
    scenario.quick.open();
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    EXPECT_EQ(popup->text("quick:title"), "Passwords");
    EXPECT_EQ(popup->text("quick:section"), "Recently Created");
    // Title, search, section, rows, top to bottom.
    EXPECT_LT(popup->frame("quick:title").bottom(), popup->frame("quick:search").y);
    EXPECT_LT(popup->frame("quick:search").bottom(), popup->frame("quick:section").y);
    EXPECT_LE(popup->frame("quick:section").bottom(), popup->frame("quick:row:0").y);
    popup->click("quick:add");
    EXPECT_EQ(added, 1);
    EXPECT_FALSE(scenario.quick.isOpen());

    // While searching, no section.
    scenario.quick.view().setSectionTitle({});
    scenario.quick.open();
    popup = scenario.popup();
    EXPECT_FALSE(popup->shows("quick:section"));
    popup->click("quick:window");
    EXPECT_EQ(opened, 1);
    EXPECT_FALSE(scenario.quick.isOpen());
}

TEST(QuickAccessScenario, OtherShortcuts)
{
    QuickScenario scenario;
    scenario.quick.open();
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    // Mail has no code: nothing happens and the popup stays.
    popup->typeKey(key::letter('t'), ControlModifier);
    EXPECT_TRUE(scenario.requests.empty());
    EXPECT_TRUE(scenario.quick.isOpen());
    popup->typeKey(key::letter('b'), ControlModifier);
    EXPECT_EQ(scenario.requests, std::vector<std::string>{"user:1"});
    EXPECT_FALSE(scenario.quick.isOpen());

    scenario.quick.open();
    popup = scenario.popup();
    popup->typeKey(key::Down);
    popup->typeKey(key::letter('t'), ControlModifier);
    scenario.quick.open();
    popup = scenario.popup();
    popup->typeKey(key::Return, ControlModifier);
    EXPECT_EQ(scenario.requests, (std::vector<std::string>{"user:1", "code:2", "show:1"}));

    scenario.quick.open();
    popup = scenario.popup();
    popup->typeKey(key::Escape);
    EXPECT_FALSE(scenario.quick.isOpen());
    EXPECT_EQ(scenario.requests.size(), 3u);
}

TEST(QuickAccessScenario, ClicksAct)
{
    QuickScenario scenario;
    scenario.quick.open();
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    EXPECT_TRUE(popup->shows("quick:hint:userName"));
    popup->click("quick:row:2");
    EXPECT_EQ(scenario.requests, std::vector<std::string>{"password:3"});
    EXPECT_FALSE(scenario.quick.isOpen());
    scenario.quick.open();
    popup = scenario.popup();
    popup->click("quick:hint:open");
    EXPECT_EQ(scenario.requests, (std::vector<std::string>{"password:3", "show:1"}));
}

TEST(QuickAccessScenario, NoResults)
{
    QuickScenario scenario;
    scenario.quick.open();
    scenario.quick.setRows({});
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    EXPECT_TRUE(popup->shows("quick:empty"));
    popup->typeKey(key::Return);
    popup->typeKey(key::Down);
    EXPECT_TRUE(scenario.requests.empty());
    EXPECT_TRUE(scenario.quick.isOpen());
}

TEST(QuickAccessScenario, LockedAsksForThePassword)
{
    QuickScenario scenario;
    scenario.quick.view().setDatabaseName("Household");
    scenario.quick.setState(QuickAccessView::State::Locked);
    scenario.quick.open();
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    EXPECT_FALSE(popup->shows("quick:search"));
    EXPECT_TRUE(popup->showsText("Household"));
    EXPECT_TRUE(popup->hasFocus("quick:password"));
    popup->typeText("hunter2");
    popup->typeKey(key::Return);
    EXPECT_EQ(scenario.unlocks, std::vector<std::string>{"hunter2"});
    EXPECT_TRUE(scenario.quick.isOpen());

    scenario.quick.view().setBusy(true);
    popup->layout();
    EXPECT_TRUE(popup->shows("quick:busy"));
    scenario.quick.view().setBusy(false);
    scenario.quick.view().showError("Wrong password");
    popup->layout();
    EXPECT_EQ(popup->text("quick:error"), "Wrong password");

    // Unlocked while open: the search takes over.
    scenario.quick.setState(QuickAccessView::State::Unlocked);
    popup = scenario.popup();
    EXPECT_TRUE(popup->hasFocus("quick:search"));
    EXPECT_FALSE(popup->shows("quick:password"));
}

TEST(QuickAccessScenario, NoDatabaseLeadsToTheApplication)
{
    QuickScenario scenario;
    scenario.quick.setState(QuickAccessView::State::NoDatabase);
    scenario.quick.open();
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    EXPECT_TRUE(popup->shows("quick:noDatabase"));
    EXPECT_FALSE(popup->shows("quick:search"));
    popup->click("quick:openApp");
    EXPECT_EQ(scenario.requests, std::vector<std::string>{"open"});
    EXPECT_FALSE(scenario.quick.isOpen());
}

TEST(QuickAccessScenario, WithoutStatusItemsItIsAWindow)
{
    QuickScenario scenario(false);
    EXPECT_EQ(scenario.quick.statusItem(), nullptr);
    scenario.quick.open();
    auto popup = scenario.popup();
    ASSERT_TRUE(popup);
    EXPECT_TRUE(popup->hasFocus("quick:search"));
    popup->typeKey(key::Return);
    EXPECT_EQ(scenario.requests, std::vector<std::string>{"password:1"});
    EXPECT_FALSE(scenario.quick.isOpen());
    // Turning elsewhere closes it.
    scenario.quick.open();
    popup = scenario.popup();
    popup->setActive(false);
    EXPECT_FALSE(scenario.quick.isOpen());
}

TEST(QuickAccessScenario, ListIsCapped)
{
    QuickScenario scenario;
    std::vector<EntryRow> rows;
    for (uint32_t i = 0; i < 20; ++i)
        rows.push_back(row(i + 1, "Entry " + std::to_string(i), "", false));
    scenario.quick.setRows(rows);
    EXPECT_EQ(scenario.quick.view().rows().size(), QuickAccessView::maximumRows);
}
