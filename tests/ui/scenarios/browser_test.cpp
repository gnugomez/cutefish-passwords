// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/entrylist.h"
#include "ui/entryrows.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"

#include "ui/keys.h"
#include "ui/list_view.h"
#include "ui/test_input.h"

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

struct BrowserScenario : Scenario
{
    BrowserScenario()
    {
        showDatabase(window, database);
        driver.layout();
        selection = window.entryList().selectionChanged.connect([this](model::Uuid uuid) { selected.push_back(uuid); });
        activation = window.entryList().activated.connect([this](model::Uuid uuid) { activated.push_back(uuid); });
    }

    EntryList& list() { return window.entryList(); }
    size_t indexOf(const model::Uuid& uuid)
    {
        const auto& rows = list().rows();
        for (size_t i = 0; i < rows.size(); ++i) {
            if (rows[i].uuid == uuid)
                return i;
        }
        ADD_FAILURE() << "no row";
        return 0;
    }

    model::Database database = sampleDatabase();
    std::vector<model::Uuid> selected;
    std::vector<model::Uuid> activated;
    cutefish::base::Subscription selection;
    cutefish::base::Subscription activation;
};

} // namespace

TEST(BrowserScenario, SidebarShowsItsItems)
{
    BrowserScenario scenario;
    EXPECT_EQ(scenario.driver.text("sidebar:label:all"), "All Items");
    EXPECT_EQ(scenario.driver.text("sidebar:label:otp"), "One-Time Codes");
    EXPECT_EQ(scenario.driver.text("sidebar:label:deleted"), "Recently Deleted");
    EXPECT_TRUE(scenario.driver.showsText("Groups"));
    EXPECT_TRUE(scenario.driver.showsText("Tags"));
    const std::string work = "sidebar:" + groupItemId(uuidOf(0x10005));
    const std::string servers = "sidebar:label:" + groupItemId(uuidOf(0x10006));
    EXPECT_EQ(scenario.driver.text("sidebar:label:" + groupItemId(uuidOf(0x10005))), "Work");
    // Indented by depth.
    EXPECT_GT(scenario.driver.frame(servers).x, scenario.driver.frame("sidebar:label:" + groupItemId(uuidOf(0x10005))).x);
    EXPECT_EQ(scenario.window.sidebar().current(), "all");
}

TEST(BrowserScenario, SidebarClickAndKeys)
{
    BrowserScenario scenario;
    std::vector<std::string> ids;
    auto subscription = scenario.window.sidebar().selectionChanged.connect([&](std::string id) { ids.push_back(id); });
    scenario.driver.click("sidebar:otp");
    EXPECT_EQ(ids, std::vector<std::string>{"otp"});
    EXPECT_EQ(scenario.window.sidebar().current(), "otp");
    scenario.driver.typeKey(key::Down);
    EXPECT_EQ(ids.back(), "deleted");
    // Section headings are passed over.
    scenario.driver.typeKey(key::Down);
    EXPECT_EQ(ids.back(), groupItemId(uuidOf(0x10001)));
    scenario.driver.typeKey(key::Home);
    EXPECT_EQ(ids.back(), "all");
    scenario.driver.typeKey(key::End);
    EXPECT_EQ(ids.back(), tagItemId("paperwork"));
    scenario.driver.typeKey(key::Up);
    EXPECT_EQ(ids.back(), tagItemId("learning"));
    // Setting it from outside is quiet.
    const size_t count = ids.size();
    scenario.window.sidebar().setCurrent("all");
    EXPECT_EQ(ids.size(), count);
}

TEST(BrowserScenario, RowsShowTitleAndSubtitle)
{
    BrowserScenario scenario;
    const std::vector<std::string> texts = scenario.driver.texts("entries:row:0");
    ASSERT_GE(texts.size(), 2u);
    const EntryRow& first = scenario.list().rows()[0];
    EXPECT_NE(std::find(texts.begin(), texts.end(), first.title.empty() ? "Untitled" : first.title), texts.end());
}

TEST(BrowserScenario, ClickSelects)
{
    BrowserScenario scenario;
    scenario.driver.click("entries:row:2");
    ASSERT_EQ(scenario.selected.size(), 1u);
    EXPECT_EQ(scenario.selected[0], scenario.list().rows()[2].uuid);
    EXPECT_EQ(scenario.list().selected(), scenario.list().rows()[2].uuid);
    EXPECT_TRUE(scenario.driver.hasFocus("entries"));
    // Again: nothing new.
    scenario.driver.click("entries:row:2");
    EXPECT_EQ(scenario.selected.size(), 1u);
}

TEST(BrowserScenario, KeysMoveTheSelection)
{
    BrowserScenario scenario;
    scenario.driver.click("entries:row:0");
    scenario.driver.typeKey(key::Down);
    scenario.driver.typeKey(key::Down);
    EXPECT_EQ(scenario.list().selectedIndex(), 2u);
    scenario.driver.typeKey(key::Up);
    EXPECT_EQ(scenario.list().selectedIndex(), 1u);
    scenario.driver.typeKey(key::End);
    EXPECT_EQ(scenario.list().selectedIndex(), scenario.list().rows().size() - 1);
    // The last row shows.
    const std::string last = "entries:row:" + std::to_string(scenario.list().rows().size() - 1);
    EXPECT_TRUE(scenario.driver.shows(last));
    scenario.driver.typeKey(key::Home);
    EXPECT_EQ(scenario.list().selectedIndex(), 0u);
    scenario.driver.typeKey(key::PageDown);
    EXPECT_GT(*scenario.list().selectedIndex(), 3u);
    scenario.driver.typeKey(key::Return);
    ASSERT_EQ(scenario.activated.size(), 1u);
    EXPECT_EQ(scenario.activated[0], scenario.list().selected());
}

TEST(BrowserScenario, DoubleClickActivates)
{
    BrowserScenario scenario;
    const RectF frame = scenario.driver.frame("entries:row:1");
    const PointF centre{frame.x + frame.width / 2, frame.y + frame.height / 2};
    TestInput::click(scenario.window.window(), centre);
    TestInput::click(scenario.window.window(), centre);
    scenario.driver.layout();
    ASSERT_EQ(scenario.activated.size(), 1u);
    EXPECT_EQ(scenario.activated[0], scenario.list().rows()[1].uuid);
}

TEST(BrowserScenario, RightClickAsksForAMenu)
{
    BrowserScenario scenario;
    std::vector<model::Uuid> asked;
    PointF where;
    auto subscription = scenario.list().contextMenuRequested.connect([&](model::Uuid uuid, PointF position) {
        asked.push_back(uuid);
        where = position;
    });
    scenario.driver.click("entries:row:3", MouseButton::Right);
    ASSERT_EQ(asked.size(), 1u);
    EXPECT_EQ(asked[0], scenario.list().rows()[3].uuid);
    EXPECT_EQ(scenario.list().selected(), asked[0]);
    const RectF frame = scenario.driver.frame("entries:row:3");
    EXPECT_TRUE(frame.contains(where));
}

TEST(BrowserScenario, SelectionSurvivesNewRows)
{
    BrowserScenario scenario;
    const model::Uuid bank = uuidOf(30);
    scenario.list().setSelected(bank);
    EXPECT_TRUE(scenario.selected.empty());
    filterRows(scenario.window, scenario.database, "n");
    EXPECT_EQ(scenario.list().selected(), bank);
    EXPECT_EQ(scenario.list().selectedIndex(), scenario.indexOf(bank));
    EXPECT_TRUE(scenario.selected.empty());

    // Gone: the list says nothing is selected.
    filterRows(scenario.window, scenario.database, "mail");
    EXPECT_TRUE(scenario.list().selected().isNull());
    ASSERT_EQ(scenario.selected.size(), 1u);
    EXPECT_TRUE(scenario.selected[0].isNull());
}

TEST(BrowserScenario, EmptyStates)
{
    BrowserScenario scenario;
    filterRows(scenario.window, scenario.database, "zzzz");
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("entries:empty"));
    EXPECT_TRUE(scenario.driver.showsText("No Results"));
    EXPECT_TRUE(scenario.driver.showsText("Nothing matches “zzzz”."));

    scenario.list().setRows({});
    scenario.list().setEmpty(EntryList::Empty::NoEntries);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.showsText("No Items"));

    filterRows(scenario.window, scenario.database, "");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("entries:empty"));
}

TEST(BrowserScenario, ManyRowsReuseTheirViews)
{
    BrowserScenario scenario;
    std::vector<EntryRow> rows;
    for (uint32_t i = 0; i < 5000; ++i)
        rows.push_back({uuidOf(100000 + i), "Entry " + std::to_string(i), "user" + std::to_string(i), 0});
    scenario.list().setRows(rows);
    scenario.driver.layout();
    // Only what shows has a view.
    size_t views = 0;
    for (size_t i = 0; i < rows.size(); ++i)
        views += scenario.list().listView()->itemForRow(i) != nullptr;
    EXPECT_LT(views, 40u);
    scenario.list().setSelected(uuidOf(100000 + 4321));
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("entries:row:4321"));
}

TEST(BrowserScenario, ColumnsResize)
{
    BrowserScenario scenario;
    BrowserView& browser = scenario.window.browserView();
    browser.setSidebarWidth(1000);
    EXPECT_EQ(browser.sidebarWidth(), 260);
    browser.setListWidth(10);
    EXPECT_EQ(browser.listWidth(), 240);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.frame("entries").x, 260);
    // The search field follows the list.
    const RectF search = scenario.driver.frame("header:search");
    EXPECT_GE(search.x, 260);
    EXPECT_LE(search.right(), 260 + 240);
}

TEST(BrowserScenario, FirstSelectionScrollsIntoView)
{
    Scenario scenario;
    const model::Database database = sampleDatabase();
    showDatabase(scenario.window, database, uuidOf(85));
    scenario.driver.layout();
    const size_t index = *scenario.window.entryList().selectedIndex();
    EXPECT_GT(index, 20u);
    EXPECT_TRUE(scenario.driver.shows("entries:row:" + std::to_string(index)));
    const RectF row = scenario.driver.frame("entries:row:" + std::to_string(index));
    EXPECT_GE(row.y, 46);
    EXPECT_LE(row.bottom(), scenario.window.window().size().height);
}
