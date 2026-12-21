// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "layout/fixture.h"
#include "ui/browserview.h"
#include "ui/entrylist.h"
#include "ui/entryrows.h"
#include "ui/unlockview.h"

#include "ui/label.h"
#include "ui/list_view.h"

#include <gtest/gtest.h>

// The icon over the heading, the lock on its bottom-right corner, and the
// options revealed under Unlock without moving what was there.
TEST(Layout, UnlockIconBadgeAndOptions)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        UnlockView& unlock = fixture.window.unlockView();
        unlock.setDatabase("Household", "/srv/vaults/household.kdbx");
        fixture.window.showContent(PasswordsWindow::Content::Unlock);
        fixture.driver.layout();
        const double middle = metrics::windowWidth / 2;
        const RectF icon = fixture.frame("unlock:icon");
        const RectF badge = fixture.frame("unlock:badge");
        const RectF name = fixture.frame("unlock:name");
        EXPECT_NEAR(icon.width, 96, 1e-6);
        EXPECT_NEAR(icon.x + icon.width / 2, middle, 1 / scale) << scale;
        EXPECT_GT(badge.width, 36 - 1e-6);
        // Over the corner: inside it more than out of it.
        EXPECT_GT(badge.x, icon.x + icon.width / 2);
        EXPECT_GT(badge.y, icon.y + icon.height / 2);
        EXPECT_LT(badge.x, icon.right());
        EXPECT_LT(badge.y, icon.bottom());
        EXPECT_LT(badge.right() - icon.right(), badge.width / 2);
        EXPECT_GT(name.y, icon.bottom());
        EXPECT_LT(fixture.frame("unlock:path").y, fixture.frame("unlock:password").y);
        for (const char* part : {"unlock:icon", "unlock:badge", "unlock:name", "unlock:moreOptions"})
            fixture.expectSnapped(part);

        const RectF submit = fixture.frame("unlock:submit");
        const RectF more = fixture.frame("unlock:moreOptions");
        EXPECT_GT(more.y, submit.bottom());
        EXPECT_NEAR(more.x + more.width / 2, middle, 1 / scale);

        unlock.setHardwareKeysAvailable(true);
        unlock.showMoreOptions();
        fixture.driver.layout();
        EXPECT_EQ(fixture.frame("unlock:submit"), submit) << scale;
        EXPECT_EQ(fixture.frame("unlock:icon"), icon);
        const RectF keyFile = fixture.frame("unlock:keyFile");
        const RectF hardwareKey = fixture.frame("unlock:hardwareKey");
        const RectF other = fixture.frame("unlock:other");
        EXPECT_NEAR(keyFile.y, more.y, 1e-6);
        EXPECT_GT(hardwareKey.y, keyFile.bottom() - 1e-6);
        EXPECT_GT(other.y, hardwareKey.bottom() - 1e-6);
        EXPECT_LT(other.bottom(), metrics::windowHeight);
        for (const char* part : {"unlock:keyFile", "unlock:hardwareKey", "unlock:other"})
            fixture.expectSnapped(part);

        // An error takes the line under the field: Unlock stays put.
        unlock.showError("The password is not correct.");
        fixture.driver.layout();
        EXPECT_EQ(fixture.frame("unlock:submit"), submit);
        const RectF error = fixture.frame("unlock:error");
        EXPECT_GE(error.y, fixture.frame("unlock:password").bottom() - 1e-6);
        EXPECT_LE(error.bottom(), submit.y + 1e-6);
    }
}

// Single-line rows of the compact height under the table's column titles,
// the user name in its column on the title's line, and the selection kept
// in sight across the switch.
TEST(Layout, CompactListRows)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse({});
        EntryList& list = fixture.window.entryList();
        const double tall = fixture.frame("entries:row:0").height;
        list.setCompact(true);
        fixture.driver.layout();
        const RectF first = fixture.frame("entries:row:0");
        const RectF second = fixture.frame("entries:row:1");
        EXPECT_NEAR(first.height, metrics::compactRowHeight, 1 / scale) << scale;
        EXPECT_LT(first.height, tall);
        EXPECT_NEAR(second.y - first.bottom(), metrics::compactRowGap, 1 / scale);
        EXPECT_NEAR(first.y, metrics::headerHeight + metrics::tableHeaderHeight, 1 / scale);
        EXPECT_NEAR(fixture.frame("entries:header").bottom(), first.y, 1e-6);
        size_t subtitles = 0;
        for (size_t row = 0; row < 4; ++row) {
            const std::string n = std::to_string(row);
            const RectF title = fixture.frame("entries:title:" + n);
            EXPECT_GE(title.y, fixture.frame("entries:row:" + n).y - 1e-6);
            EXPECT_LE(title.bottom(), fixture.frame("entries:row:" + n).bottom() + 1e-6);
            if (!fixture.driver.shows("entries:subtitle:" + n))
                continue;
            ++subtitles;
            const RectF subtitle = fixture.frame("entries:subtitle:" + n);
            EXPECT_GE(subtitle.x, title.right() - 1e-6) << n;
            EXPECT_NEAR(subtitle.x, fixture.frame("entries:header:userName").x + metrics::listRowPadding, 1e-6);
            EXPECT_LT(subtitle.y, title.bottom());
            EXPECT_LE(subtitle.right(), first.right() + 1e-6);
        }
        EXPECT_GT(subtitles, 0u);

        // The last row selected stays in sight when the rows grow again.
        const size_t last = list.rows().size() - 1;
        list.setSelected(list.rows()[last].uuid);
        fixture.driver.layout();
        list.setCompact(false);
        fixture.driver.layout();
        ASSERT_EQ(list.selectedIndex(), last);
        // Reused rows out of sight keep their names, so the row is taken by
        // its index.
        View* row = list.listView()->itemForRow(last);
        ASSERT_NE(row, nullptr);
        const PointF top = row->mapToWindow({0, 0});
        EXPECT_NEAR(row->geometry().height, metrics::listRowHeight, 1 / scale);
        EXPECT_LE(top.y + row->geometry().height, fixture.frame("entries").bottom() + 1e-6);
        EXPECT_GE(top.y, metrics::headerHeight - 1e-6);
    }
}

// The column titles start where their cells' text does, share one line, and
// the sorted one's arrow follows its title; every cell's text shares the
// title's baseline and ends inside its column.
TEST(Layout, TableHeaderLinesUpWithItsCells)
{
    for (const double scale : kScales) {
        Fixture fixture(scale, {1300, metrics::windowHeight});
        fixture.browse({});
        BrowserView& browser = fixture.window.browserView();
        browser.setCompactList(true);
        browser.setCompactListWidth(700);
        fixture.window.setSortOrder({SortOrder::Key::Website, false});
        fixture.driver.layout();
        const RectF header = fixture.frame("entries:header");
        EXPECT_NEAR(header.y, metrics::headerHeight, 1e-6);
        EXPECT_NEAR(header.height, metrics::tableHeaderHeight, 1e-6);
        const std::string n = "1";
        const RectF row = fixture.frame("entries:row:" + n);
        const RectF title = fixture.frame("entries:title:" + n);
        const auto titleOf = [&fixture](const std::string& column) {
            View* cell = fixture.driver.find<View>("entries:header:" + column);
            const RectF local = cell->children().front()->geometry();
            const PointF origin = cell->mapToWindow({local.x, local.y});
            return RectF{origin.x, origin.y, local.width, local.height};
        };
        EXPECT_NEAR(titleOf("title").x, title.x, 1e-6) << scale;
        const std::pair<const char*, const char*> cells[] = {
            {"userName", "entries:subtitle:"}, {"website", "entries:website:"}, {"modified", "entries:modified:"}};
        const double baseline = title.y + fixture.driver.find<Label>("entries:title:" + n)->baselineOffset();
        for (const auto& [column, cell] : cells) {
            ASSERT_TRUE(fixture.driver.shows(cell + n)) << column;
            const RectF text = fixture.frame(cell + n);
            const RectF headerCell = fixture.frame(std::string("entries:header:") + column);
            EXPECT_NEAR(titleOf(column).x, text.x, 1e-6) << column << " at " << scale;
            EXPECT_GE(text.x, headerCell.x);
            EXPECT_LE(text.right(), headerCell.right() + 1e-6) << column;
            EXPECT_NEAR(text.y + fixture.driver.find<Label>(cell + n)->baselineOffset(), baseline, 1 / scale)
                << column << " at " << scale;
            EXPECT_NEAR(titleOf(column).y, titleOf("title").y, 1e-6);
            EXPECT_NEAR(text.y * scale, std::round(text.y * scale), 1e-6) << column << " at " << scale;
        }
        EXPECT_LE(fixture.frame("entries:header:modified").right(), row.right() + 1e-6);
        const RectF arrow = fixture.frame("entries:header:website:arrow");
        EXPECT_GT(arrow.x, titleOf("website").right() - 1e-6);
        EXPECT_LE(arrow.right(), fixture.frame("entries:header:website").right());
        EXPECT_NEAR(arrow.y + arrow.height / 2, header.y + header.height / 2, 1 / scale);
        fixture.expectSnapped("entries:header:website:arrow");
        EXPECT_FALSE(fixture.driver.shows("entries:header:title:arrow"));
    }
}

// Nothing selected: the glyph, the heading and the sentence, centred in the
// pane both ways, the sentence wrapping in a narrow one.
TEST(Layout, DetailPlaceholderIsCentred)
{
    for (const double scale : kScales) {
        for (const double width : {metrics::windowWidth, metrics::windowMinimumWidth}) {
            Fixture fixture(scale, {width, metrics::windowHeight});
            fixture.browse({});
            ASSERT_TRUE(fixture.driver.shows("detail:empty"));
            const RectF pane = fixture.frame("detail");
            const RectF icon = fixture.frame("detail:emptyIcon");
            const RectF title = fixture.frame("detail:emptyTitle");
            const RectF text = fixture.frame("detail:emptyText");
            const double middle = pane.x + pane.width / 2;
            for (const RectF& part : {icon, title, text}) {
                EXPECT_NEAR(part.x + part.width / 2, middle, 1 / scale) << width << " at " << scale;
                EXPECT_GE(part.x, pane.x);
                EXPECT_LE(part.right(), pane.right() + 1e-6);
            }
            EXPECT_LE(text.width, 320 + 1e-6);
            EXPECT_GT(title.y, icon.bottom());
            EXPECT_GE(text.y, title.bottom() - 1e-6);
            const double block = (icon.y + text.bottom()) / 2;
            const double room = (pane.y + metrics::headerHeight + pane.bottom()) / 2;
            EXPECT_NEAR(block, room, 2);
            fixture.expectSnapped("detail:emptyIcon");
            fixture.expectSnapped("detail:emptyTitle");
        }
    }
}
