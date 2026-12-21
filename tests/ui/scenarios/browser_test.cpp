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
#include "ui/style.h"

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
    EXPECT_EQ(scenario.driver.text("sidebar:label:all"), "All");
    EXPECT_EQ(scenario.driver.text("sidebar:label:otp"), "Codes");
    EXPECT_EQ(scenario.driver.text("sidebar:label:security"), "Security");
    EXPECT_EQ(scenario.driver.text("sidebar:label:deleted"), "Deleted");
    EXPECT_FALSE(scenario.driver.shows("sidebar:passkeys"));
    // Each place with its count.
    EXPECT_EQ(scenario.driver.text("sidebar:count:all"), std::to_string(allEntries(scenario.database).size()));
    EXPECT_EQ(scenario.driver.text("sidebar:count:deleted"), "1");
    EXPECT_EQ(scenario.driver.text("sidebar:count:" + groupItemId(uuidOf(0x10005))), "10");
    // The categories are tiles two to a row, over the groups.
    const RectF all = scenario.driver.frame("sidebar:all");
    const RectF codes = scenario.driver.frame("sidebar:otp");
    const RectF security = scenario.driver.frame("sidebar:security");
    EXPECT_EQ(all.y, codes.y);
    EXPECT_LT(all.right(), codes.x);
    EXPECT_EQ(security.x, all.x);
    EXPECT_GT(security.y, all.bottom());
    EXPECT_GT(scenario.driver.frame("sidebar:" + groupItemId(uuidOf(0x10001))).y,
              scenario.driver.frame("sidebar:deleted").bottom());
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
    EXPECT_EQ(ids.back(), "security");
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
    EXPECT_TRUE(scenario.driver.showsText("No Passwords"));
    scenario.list().setEmpty(EntryList::Empty::NoCodes);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.showsText("No Verification Codes"));
    scenario.list().setEmpty(EntryList::Empty::NoRecommendations);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.showsText("No Security Recommendations"));
    scenario.list().setEmpty(EntryList::Empty::NothingDeleted);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.showsText("No Deleted Items"));

    filterRows(scenario.window, scenario.database, "");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("entries:empty"));
}

TEST(BrowserScenario, ManyRowsReuseTheirViews)
{
    BrowserScenario scenario;
    std::vector<EntryRow> rows;
    for (uint32_t i = 0; i < 5000; ++i) {
        EntryRow row;
        row.uuid = uuidOf(100000 + i);
        row.title = "Entry " + std::to_string(i);
        row.subtitle = "user" + std::to_string(i);
        rows.push_back(std::move(row));
    }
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
    // The list's heading and buttons follow the list; the search field
    // stays over the entry.
    const RectF title = scenario.driver.frame("header:listTitle");
    EXPECT_GE(title.x, 260);
    EXPECT_LE(scenario.driver.frame("header:add").right(), 260 + 240);
    EXPECT_GE(scenario.driver.frame("header:search").x, 260 + 240);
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

TEST(BrowserScenario, CompactRowsKeepTheSelectionAndTheKeys)
{
    BrowserScenario scenario;
    scenario.driver.click("entries:row:2");
    const model::Uuid chosen = scenario.list().selected();
    scenario.list().setCompact(true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.list().isCompact());
    EXPECT_EQ(scenario.list().selected(), chosen);
    // Switching tells no one: the selection did not change.
    EXPECT_EQ(scenario.selected.size(), 1u);
    const EntryRow& row = scenario.list().rows()[2];
    EXPECT_EQ(scenario.driver.text("entries:title:2"), row.title);
    if (!row.subtitle.empty()) {
        EXPECT_EQ(scenario.driver.text("entries:subtitle:2"), row.subtitle);
    }

    scenario.driver.typeKey(key::Down);
    EXPECT_EQ(scenario.list().selectedIndex(), 3u);
    scenario.driver.typeKey(key::End);
    const std::string last = "entries:row:" + std::to_string(scenario.list().rows().size() - 1);
    EXPECT_TRUE(scenario.driver.shows(last));
    scenario.driver.typeKey(key::Home);
    scenario.driver.typeKey(key::PageDown);
    // More rows to a page than before.
    EXPECT_GT(*scenario.list().selectedIndex(), 3u);
    scenario.driver.typeKey(key::Return);
    ASSERT_EQ(scenario.activated.size(), 1u);

    scenario.driver.click("entries:row:1", MouseButton::Right);
    EXPECT_EQ(scenario.list().selectedIndex(), 1u);
    scenario.list().setCompact(false);
    scenario.driver.layout();
    EXPECT_EQ(scenario.list().selectedIndex(), 1u);
    EXPECT_NEAR(scenario.driver.frame("entries:row:1").height, metrics::listRowHeight, 1e-6);
}

TEST(BrowserScenario, CompactSwitchBindsOnlyTheRowsInSight)
{
    BrowserScenario scenario;
    std::vector<EntryRow> rows;
    for (uint32_t i = 0; i < 5000; ++i) {
        EntryRow row;
        row.uuid = uuidOf(100000 + i);
        row.title = "Entry " + std::to_string(i);
        row.subtitle = "user" + std::to_string(i);
        rows.push_back(std::move(row));
    }
    scenario.list().setRows(rows);
    scenario.list().setSelected(uuidOf(100000 + 2500));
    scenario.driver.layout();
    scenario.list().setCompact(true);
    scenario.driver.layout();
    size_t views = 0;
    for (size_t i = 0; i < rows.size(); ++i)
        views += scenario.list().listView()->itemForRow(i) != nullptr;
    EXPECT_LT(views, 60u);
    EXPECT_TRUE(scenario.driver.shows("entries:row:2500"));
}

namespace {

std::vector<EntryRow> manyRows(size_t count)
{
    std::vector<EntryRow> rows;
    for (uint32_t i = 0; i < count; ++i) {
        EntryRow row;
        row.uuid = uuidOf(100000 + i);
        row.title = "Entry " + std::to_string(i);
        row.userName = "user" + std::to_string(i);
        row.subtitle = row.userName;
        row.website = "site" + std::to_string(i) + ".example";
        row.modified = 1700000000 + i * 86400;
        rows.push_back(std::move(row));
    }
    return rows;
}

// Drags the divider by its middle, in window coordinates.
void dragDivider(BrowserScenario& scenario, double by)
{
    const RectF divider = scenario.driver.frame("browser:listDivider");
    const PointF from{divider.x + divider.width / 2, divider.y + divider.height / 2};
    TestInput::movePointer(scenario.window.window(), from);
    TestInput::press(scenario.window.window(), from);
    TestInput::movePointer(scenario.window.window(), {from.x + by / 2, from.y});
    TestInput::movePointer(scenario.window.window(), {from.x + by, from.y});
    TestInput::release(scenario.window.window(), {from.x + by, from.y});
    scenario.driver.layout();
}

void doubleClickDivider(BrowserScenario& scenario)
{
    const RectF divider = scenario.driver.frame("browser:listDivider");
    const PointF middle{divider.x + divider.width / 2, divider.y + divider.height / 2};
    TestInput::click(scenario.window.window(), middle);
    TestInput::click(scenario.window.window(), middle);
    scenario.driver.layout();
}

} // namespace

TEST(BrowserScenario, ListDividerDragsWithinItsLimits)
{
    BrowserScenario scenario;
    BrowserView& browser = scenario.window.browserView();
    int finished = 0;
    auto counted = browser.columnsResized.connect([&finished] { ++finished; });
    const double sidebar = browser.sidebarEdge();
    const double window = scenario.window.window().size().width;

    dragDivider(scenario, 60);
    EXPECT_EQ(browser.listWidth(), metrics::listWidth + 60);
    EXPECT_EQ(scenario.driver.frame("entries").width, metrics::listWidth + 60);
    // Told once, when the drag ends.
    EXPECT_EQ(finished, 1);

    // As far as leaves the entry its room, and the width kept is the one seen.
    dragDivider(scenario, 2000);
    EXPECT_EQ(browser.listWidth(), window - sidebar - metrics::detailMinimumWidth);
    EXPECT_EQ(scenario.driver.frame("detail").width, metrics::detailMinimumWidth);
    dragDivider(scenario, -2000);
    EXPECT_EQ(browser.listWidth(), metrics::listMinimumWidth);

    // A double click puts the default back.
    dragDivider(scenario, 50);
    doubleClickDivider(scenario);
    EXPECT_EQ(browser.listWidth(), metrics::listWidth);
    EXPECT_EQ(scenario.driver.frame("entries").width, metrics::listWidth);
}

TEST(BrowserScenario, CompactListKeepsAWidthOfItsOwn)
{
    BrowserScenario scenario;
    BrowserView& browser = scenario.window.browserView();
    dragDivider(scenario, 40);
    EXPECT_EQ(browser.listWidth(), metrics::listWidth + 40);

    browser.setCompactList(true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.list().isCompact());
    EXPECT_EQ(scenario.driver.frame("entries").width, metrics::compactListWidth);
    dragDivider(scenario, -1000);
    // Narrower than the normal list may go.
    EXPECT_EQ(browser.compactListWidth(), metrics::compactListMinimumWidth);
    EXPECT_EQ(browser.listWidth(), metrics::listWidth + 40);
    doubleClickDivider(scenario);
    EXPECT_EQ(browser.compactListWidth(), metrics::compactListWidth);

    browser.setCompactList(false);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.frame("entries").width, metrics::listWidth + 40);
}

TEST(BrowserScenario, ListGivesWayInANarrowWindow)
{
    BrowserScenario scenario;
    BrowserView& browser = scenario.window.browserView();
    browser.setListWidth(400);
    scenario.window.window().resize({1100, metrics::windowHeight});
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.frame("entries").width, 400);
    scenario.window.window().resize({metrics::windowMinimumWidth, metrics::windowHeight});
    scenario.driver.layout();
    // The list gives way first; the entry keeps its minimum.
    EXPECT_EQ(scenario.driver.frame("entries").width, metrics::windowMinimumWidth - browser.sidebarEdge()
                                                          - metrics::detailMinimumWidth);
    EXPECT_GE(scenario.driver.frame("detail").width, metrics::detailMinimumWidth);
    // The width chosen comes back with the room.
    scenario.window.window().resize({1100, metrics::windowHeight});
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.frame("entries").width, 400);
    EXPECT_EQ(browser.listWidth(), 400);
}

TEST(BrowserScenario, TableColumnsAppearAsTheListWidens)
{
    BrowserScenario scenario;
    scenario.window.window().resize({1300, metrics::windowHeight});
    BrowserView& browser = scenario.window.browserView();
    browser.setCompactList(true);
    scenario.driver.layout();
    ASSERT_TRUE(scenario.driver.shows("entries:header"));
    const auto columnsAt = [&scenario, &browser](double width) {
        browser.setCompactListWidth(width);
        scenario.driver.layout();
        std::vector<bool> shown;
        for (const char* column : {"title", "userName", "website", "modified"})
            shown.push_back(scenario.driver.shows(std::string("entries:header:") + column));
        return shown;
    };
    using Shown = std::vector<bool>;
    // The rows' width is the list's less its margins.
    const double margins = 2 * metrics::listMargin;
    const double title = TableColumns::titleMinimum + margins;
    EXPECT_EQ(columnsAt(metrics::compactListMinimumWidth), (Shown{true, false, false, false}));
    EXPECT_EQ(columnsAt(title + TableColumns::userNameWidth), (Shown{true, true, false, false}));
    EXPECT_EQ(columnsAt(title + TableColumns::userNameWidth + TableColumns::websiteWidth),
              (Shown{true, true, true, false}));
    EXPECT_EQ(columnsAt(700), (Shown{true, true, true, true}));

    // The cells follow their header.
    const size_t index = 1;
    const EntryRow& row = scenario.list().rows()[index];
    const std::string n = std::to_string(index);
    EXPECT_EQ(scenario.driver.text("entries:title:" + n), row.title);
    if (!row.userName.empty()) {
        EXPECT_EQ(scenario.driver.text("entries:subtitle:" + n), row.userName);
    }
    EXPECT_EQ(scenario.driver.text("entries:website:" + n), row.website);
    EXPECT_FALSE(scenario.driver.text("entries:modified:" + n).empty());

    columnsAt(title + TableColumns::userNameWidth);
    EXPECT_FALSE(scenario.driver.shows("entries:website:" + n));
    EXPECT_FALSE(scenario.driver.shows("entries:modified:" + n));

    // The normal list has none of it.
    browser.setCompactList(false);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("entries:header"));
    EXPECT_FALSE(scenario.driver.shows("entries:website:" + n));
    EXPECT_FALSE(scenario.driver.shows("entries:modified:" + n));
}

TEST(BrowserScenario, HeaderClickSortsAsTheSortMenuDoes)
{
    BrowserScenario scenario;
    scenario.window.window().resize({1300, metrics::windowHeight});
    BrowserView& browser = scenario.window.browserView();
    browser.setCompactList(true);
    browser.setCompactListWidth(700);
    scenario.driver.layout();
    std::vector<SortOrder> orders;
    auto subscription = scenario.window.sortOrderChanged.connect([&](SortOrder order) { orders.push_back(order); });

    EXPECT_TRUE(scenario.driver.shows("entries:header:title:arrow"));
    ASSERT_TRUE(scenario.driver.click("entries:header:website"));
    ASSERT_EQ(orders.size(), 1u);
    EXPECT_EQ(orders.back(), (SortOrder{SortOrder::Key::Website, true}));
    EXPECT_EQ(scenario.window.sortOrder(), orders.back());
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("entries:header:website:arrow"));
    EXPECT_FALSE(scenario.driver.shows("entries:header:title:arrow"));

    // Again: the other way round.
    ASSERT_TRUE(scenario.driver.click("entries:header:website"));
    EXPECT_EQ(orders.back(), (SortOrder{SortOrder::Key::Website, false}));
    // Dates start with the newest.
    ASSERT_TRUE(scenario.driver.click("entries:header:modified"));
    EXPECT_EQ(orders.back(), (SortOrder{SortOrder::Key::DateEdited, false}));
    ASSERT_TRUE(scenario.driver.click("entries:header:userName"));
    EXPECT_EQ(orders.back(), (SortOrder{SortOrder::Key::UserName, true}));

    // The menu chooses for the header too.
    scenario.driver.click("header:sort");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Title"));
    scenario.driver.click("header:sort");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Descending"));
    EXPECT_EQ(scenario.list().sortOrder(), (SortOrder{SortOrder::Key::Title, false}));
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("entries:header:title:arrow"));
    EXPECT_FALSE(scenario.driver.shows("entries:header:userName:arrow"));
    // And set from outside, quietly.
    const size_t told = orders.size();
    scenario.window.setSortOrder({SortOrder::Key::DateEdited, true});
    scenario.driver.layout();
    EXPECT_EQ(orders.size(), told);
    EXPECT_TRUE(scenario.driver.shows("entries:header:modified:arrow"));
}

TEST(BrowserScenario, EveryOtherTableRowIsTinted)
{
    BrowserScenario scenario;
    scenario.list().setRows(manyRows(200));
    scenario.window.browserView().setCompactList(true);
    scenario.driver.layout();
    TestInput::leavePointer(scenario.window.window());
    const auto tinted = [&scenario](size_t row) {
        View* item = scenario.list().listView()->itemForRow(row);
        return item && TestInput::inkRect(*item, 1).width > 0;
    };
    for (size_t row = 0; row < 6; ++row)
        EXPECT_EQ(tinted(row), row % 2 == 1) << row;
    // By index: reused rows further down stripe the same way.
    scenario.list().setSelected(uuidOf(100000 + 150));
    scenario.list().setSelected({});
    scenario.driver.layout();
    for (size_t row = 146; row < 154; ++row) {
        if (scenario.list().listView()->itemForRow(row)) {
            EXPECT_EQ(tinted(row), row % 2 == 1) << row;
        }
    }
    // The normal list has no stripes.
    scenario.window.browserView().setCompactList(false);
    scenario.driver.layout();
    for (size_t row = 146; row < 150; ++row) {
        if (scenario.list().listView()->itemForRow(row)) {
            EXPECT_FALSE(tinted(row)) << row;
        }
    }
}

TEST(BrowserScenario, TableOfManyRowsKeepsFewViews)
{
    BrowserScenario scenario;
    const std::vector<EntryRow> rows = manyRows(5000);
    scenario.list().setRows(rows);
    scenario.window.window().resize({1300, metrics::windowHeight});
    scenario.window.browserView().setCompactList(true);
    scenario.window.browserView().setCompactListWidth(700);
    scenario.driver.layout();
    const auto views = [&scenario, &rows] {
        size_t count = 0;
        for (size_t i = 0; i < rows.size(); ++i)
            count += scenario.list().listView()->itemForRow(i) != nullptr;
        return count;
    };
    EXPECT_LT(views(), 40u);
    scenario.driver.typeKey(key::End);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("entries:row:4999"));
    EXPECT_EQ(scenario.driver.text("entries:website:4999"), "site4999.example");
    EXPECT_LT(views(), 40u);
    // Under the column titles, not behind them.
    EXPECT_GE(scenario.driver.frame("entries:row:4999").y,
              scenario.driver.frame("entries:header").bottom() - 1e-6);
    scenario.driver.typeKey(key::PageUp);
    EXPECT_LT(*scenario.list().selectedIndex(), 4999u);
    const RectF selected = scenario.driver.frame("entries:row:" + std::to_string(*scenario.list().selectedIndex()));
    EXPECT_GE(selected.y, scenario.driver.frame("entries:header").bottom() - 1e-6);
}
