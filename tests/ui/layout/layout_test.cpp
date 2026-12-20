// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/entrydetail.h"
#include "ui/passwordswindow.h"
#include "ui/style.h"
#include "ui/unlockview.h"

#include "ui/application.h"
#include "ui/header_button_group.h"
#include "ui/test_driver.h"
#include "ui/test_input.h"
#include "ui/window.h"
#include "ui/window_header.h"

#include <gtest/gtest.h>

#include <cmath>

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

constexpr double kScales[] = {1, 1.75, 2};

struct Fixture
{
    Fixture(double scale, SizeF size = {metrics::windowWidth, metrics::windowHeight})
        : scale(scale)
    {
        window.window().setScale(scale);
        window.window().resize(size);
        window.window().show();
        driver.layout();
    }

    void browse(const model::Uuid& selected = fullEntryUuid())
    {
        showDatabase(window, database, selected);
        driver.layout();
    }

    RectF frame(const std::string& name) { return driver.frame(name); }

    double centreY(const std::string& name)
    {
        const RectF rect = frame(name);
        return rect.y + rect.height / 2;
    }

    // Starting on whole device pixels; the toolkit's own controls measure in
    // logical pixels, so their far edges may not.
    void expectSnapped(const std::string& name)
    {
        const RectF rect = frame(name);
        for (const double value : {rect.x, rect.y}) {
            const double device = value * scale;
            EXPECT_NEAR(device, std::round(device), 1e-6) << name << " at " << scale << ": " << value;
        }
    }

    double scale;
    model::Database database = sampleDatabase();
    PasswordsWindow window;
    TestDriver driver{window.window(), [](const std::string& message) { ADD_FAILURE() << message; }};
};

// The window buttons' middle, which the header's tools line up on.
double buttonsCentre(Fixture& fixture)
{
    const auto* header = fixture.driver.find<WindowHeader>("header");
    return header->buttonsTop() + 11;
}

} // namespace

TEST(Layout, HeaderToolsShareTheButtonsLine)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        const double centre = buttonsCentre(fixture);
        const double half = 0.5 / scale + 1e-6;
        EXPECT_NEAR(fixture.centreY("header:search"), centre, half) << scale;
        EXPECT_NEAR(fixture.centreY("header:add"), centre, half) << scale;
        EXPECT_NEAR(fixture.centreY("header:menu"), centre, half) << scale;

        // The menu's plate is as far from the end as from the top.
        const RectF menu = fixture.frame("header:menu");
        const RectF add = fixture.frame("header:add");
        EXPECT_NEAR(metrics::windowWidth - menu.right(), menu.y, 1 / scale + 1e-6) << scale;
        EXPECT_GE(menu.x - add.right(), metrics::plateGap - 1e-6) << scale;
        for (const char* name : {"header:search", "header:add", "header:menu"})
            fixture.expectSnapped(name);
    }
}

TEST(Layout, SearchSpansTheListColumn)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        const RectF list = fixture.frame("entries");
        const RectF search = fixture.frame("header:search");
        EXPECT_NEAR(search.x, list.x + metrics::listMargin, 1 / scale) << scale;
        EXPECT_NEAR(search.right(), list.right() - metrics::listMargin, 1 / scale) << scale;
        EXPECT_EQ(search.height, metrics::searchHeight);
    }
}

TEST(Layout, ColumnsTileTheWindow)
{
    for (const double scale : kScales) {
        for (const SizeF size : {SizeF{metrics::windowWidth, metrics::windowHeight},
                                 SizeF{metrics::windowMinimumWidth, metrics::windowMinimumHeight},
                                 SizeF{1400, 900}}) {
            Fixture fixture(scale, size);
            fixture.browse();
            const RectF sidebar = fixture.frame("sidebar");
            const RectF list = fixture.frame("entries");
            const RectF detail = fixture.frame("detail");
            EXPECT_EQ(sidebar.x, 0);
            EXPECT_EQ(sidebar.right(), list.x);
            EXPECT_EQ(list.right(), detail.x);
            EXPECT_EQ(detail.right(), size.width);
            for (const RectF& rect : {sidebar, list, detail}) {
                EXPECT_EQ(rect.y, 0);
                EXPECT_EQ(rect.height, size.height);
            }
            EXPECT_GE(detail.width, metrics::detailMinimumWidth - 1e-6) << size.width << " at " << scale;
            EXPECT_GE(list.width, metrics::listMinimumWidth - 1e-6);
            for (const char* name : {"sidebar", "entries", "detail"})
                fixture.expectSnapped(name);
        }
    }
}

TEST(Layout, ListRowsSitUnderTheHeader)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse({});
        const RectF list = fixture.frame("entries");
        const RectF first = fixture.frame("entries:row:0");
        const RectF second = fixture.frame("entries:row:1");
        EXPECT_NEAR(first.y, metrics::headerHeight, 1 / scale) << scale;
        EXPECT_NEAR(first.x, list.x + metrics::listMargin, 1 / scale);
        EXPECT_NEAR(first.right(), list.right() - metrics::listMargin, 1 / scale);
        EXPECT_NEAR(first.height, metrics::listRowHeight, 1 / scale);
        EXPECT_NEAR(second.y - first.bottom(), metrics::listRowGap, 1 / scale);
    }
}

TEST(Layout, SidebarRows)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        const RectF all = fixture.frame("sidebar:all");
        const RectF otp = fixture.frame("sidebar:otp");
        EXPECT_GE(all.y, metrics::headerHeight);
        EXPECT_NEAR(all.height, metrics::sidebarRowHeight, 1 / scale);
        EXPECT_NEAR(otp.y - all.bottom(), metrics::sidebarRowGap, 1 / scale);
        EXPECT_NEAR(all.x, metrics::sidebarPadding, 1 / scale);
        // The glyph sits on device pixels, centred in its row.
        const RectF glyph = fixture.frame("sidebar:glyph:all");
        EXPECT_NEAR(glyph.y + glyph.height / 2, all.y + all.height / 2, 0.5 / scale + 1e-6);
        fixture.expectSnapped("sidebar:glyph:all");
    }
}

TEST(Layout, DetailCardsLineUp)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        const RectF detail = fixture.frame("detail");
        const RectF fields = fixture.frame("detail:fields");
        const RectF notes = fixture.frame("detail:notes");
        const RectF attachments = fixture.frame("detail:attachments");
        const RectF title = fixture.frame("detail:titleBlock");
        EXPECT_NEAR(title.y, metrics::headerHeight + metrics::pageTopMargin, 1 / scale) << scale;
        for (const RectF& card : {fields, notes, attachments, title}) {
            EXPECT_NEAR(card.x, detail.x + metrics::pagePadding, 1 / scale) << scale;
            EXPECT_NEAR(card.right(), detail.right() - metrics::pagePadding, 1 / scale) << scale;
        }
        EXPECT_LT(fields.bottom(), notes.y);
        EXPECT_LT(notes.bottom(), attachments.y);
        // Two-line rows.
        EXPECT_NEAR(fixture.frame("detail:field:UserName").height, metrics::twoLineRowHeight, 1 / scale);
        EXPECT_NEAR(fixture.frame("detail:attachment:contract.pdf").height, metrics::rowHeight, 1 / scale);
        // The label and value begin at the card's padding.
        EXPECT_NEAR(fixture.frame("detail:label:UserName").x, fields.x + metrics::cardHorizontalPadding, 1 / scale);
        EXPECT_NEAR(fixture.frame("detail:value:UserName").x, fields.x + metrics::cardHorizontalPadding, 1 / scale);
    }
}

TEST(Layout, LongTextStaysInside)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse(longEntryUuid());
        const RectF detail = fixture.frame("detail");
        const RectF title = fixture.frame("detail:title");
        const RectF edit = fixture.frame("detail:edit");
        EXPECT_LE(title.right(), edit.x);
        EXPECT_LE(edit.right(), detail.right() - metrics::pagePadding + 1e-6);
        const RectF notes = fixture.frame("detail:notes");
        const RectF text = fixture.frame("detail:notes:text");
        EXPECT_GT(notes.height, 200);
        EXPECT_LE(text.bottom(), notes.bottom() - metrics::cardVerticalPadding + 1 / scale);
        EXPECT_LE(fixture.frame("detail:value:URL").right(), fixture.frame("detail:open:URL").x + 1e-6);
    }
}

TEST(Layout, WelcomeAndUnlockAreCentred)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        const RectF open = fixture.frame("welcome:open");
        const RectF create = fixture.frame("welcome:create");
        const double middle = metrics::windowWidth / 2;
        EXPECT_NEAR((open.x + create.right()) / 2, middle, 1 / scale) << scale;
        EXPECT_EQ(open.y, create.y);
        EXPECT_NEAR(create.x - open.right(), metrics::buttonSpacing, 1 / scale);
        fixture.expectSnapped("welcome:open");

        fixture.window.unlockView().setDatabase("Household", "/srv/vaults/household.kdbx");
        fixture.window.showContent(PasswordsWindow::Content::Unlock);
        fixture.driver.layout();
        const RectF field = fixture.frame("unlock:password");
        const RectF submit = fixture.frame("unlock:submit");
        EXPECT_NEAR(field.x + field.width / 2, middle, 1 / scale);
        EXPECT_EQ(field.width, metrics::fieldWidth);
        EXPECT_EQ(submit.x, field.x);
        EXPECT_EQ(submit.width, field.width);
        EXPECT_GT(submit.y, field.bottom());
        fixture.expectSnapped("unlock:password");
        fixture.expectSnapped("unlock:submit");
    }
}

TEST(Layout, MinimumSize)
{
    Fixture fixture(1);
    TestInput::resizeInteractively(fixture.window.window(), {100, 100});
    fixture.driver.layout();
    const SizeF size = fixture.window.window().size();
    EXPECT_GE(size.width, metrics::windowMinimumWidth);
    EXPECT_GE(size.height, metrics::windowMinimumHeight);
}

TEST(Layout, VerifiesLayout)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        TestInput::presentFrame(fixture.window.window());
        fixture.browse(longEntryUuid());
        TestInput::presentFrame(fixture.window.window());
    }
}

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    Application application(argc, argv, Application::Platform::Headless);
    // A view left where a second pass would not put it is reported on
    // standard error.
    TestInput::setVerifiesLayout(true);
    return RUN_ALL_TESTS();
}
