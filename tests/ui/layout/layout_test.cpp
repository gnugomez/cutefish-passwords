// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "layout/fixture.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/changepassworddialog.h"
#include "ui/dialogs.h"
#include "ui/entrydetail.h"
#include "ui/generatorview.h"
#include "ui/passwordswindow.h"
#include "ui/settingswindow.h"
#include "ui/sidebaritems.h"
#include "ui/style.h"
#include "ui/unlockview.h"

#include "ui/application.h"
#include "ui/dialog_window.h"
#include "ui/header_button_group.h"
#include "ui/test_driver.h"
#include "ui/test_input.h"
#include "ui/window.h"
#include "ui/window_header.h"

#include <gtest/gtest.h>

#include <cmath>
#include <string>
#include <vector>

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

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
        EXPECT_NEAR(fixture.centreY("header:sort"), centre, half) << scale;
        EXPECT_NEAR(fixture.centreY("header:generator"), centre, half) << scale;
        EXPECT_NEAR(fixture.centreY("header:lock"), centre, half) << scale;

        // Lock's plate is as far from the end as from the top; the search
        // field keeps a plate's gap before it.
        const RectF lock = fixture.frame("header:lock");
        const RectF search = fixture.frame("header:search");
        EXPECT_NEAR(metrics::windowWidth - lock.right(), lock.y, 1 / scale + 1e-6) << scale;
        EXPECT_GE(lock.x - search.right(), metrics::plateGap - 1e-6) << scale;
        for (const char* name : {"header:search", "header:sort", "header:generator", "header:lock", "header:listTitle"})
            fixture.expectSnapped(name);
    }
}

TEST(Layout, HeaderEditSitsAtTheEntryPanesStart)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        const RectF edit = fixture.frame("header:edit");
        const RectF search = fixture.frame("header:search");
        EXPECT_NEAR(edit.x - fixture.frame("detail").x, metrics::pagePadding, 1 / scale) << scale;
        EXPECT_GE(search.x - edit.right(), metrics::plateGap - 1e-6) << scale;
        EXPECT_EQ(edit.height, HeaderButtonGroup::kSegment);
        EXPECT_NEAR(edit.y + edit.height / 2, buttonsCentre(fixture), 0.5 / scale + 1e-6) << scale;
        EXPECT_GE(edit.x, fixture.frame("detail").x);
        // The search field keeps its width where there is room.
        EXPECT_EQ(search.width, metrics::searchMaximumWidth);
        fixture.expectSnapped("header:edit");

        // The search field stays put as Edit comes and goes.
        fixture.browse(model::Uuid{});
        EXPECT_FALSE(fixture.driver.shows("header:edit"));
        EXPECT_EQ(fixture.frame("header:search"), search);
    }
}

// Every tool in the header at the window's minimum width, with the widest
// sidebar, keeps clear of its neighbours: the search field gives way first.
TEST(Layout, HeaderFitsTheMinimumWidth)
{
    const auto expectApart = [](Fixture& fixture, const std::vector<std::string>& names) {
        for (size_t i = 0; i + 1 < names.size(); ++i) {
            const RectF left = fixture.frame(names[i]);
            const RectF right = fixture.frame(names[i + 1]);
            EXPECT_GE(right.x - left.right(), metrics::plateGap - 1e-6)
                << names[i] << " and " << names[i + 1] << " at " << fixture.scale;
        }
        EXPECT_LE(fixture.frame(names.back()).right(), metrics::windowMinimumWidth) << fixture.scale;
    };
    for (const double scale : kScales) {
        for (const double sidebar : {metrics::sidebarWidth, metrics::sidebarMaximumWidth}) {
            Fixture fixture(scale, {metrics::windowMinimumWidth, metrics::windowMinimumHeight});
            fixture.window.browserView().setSidebarWidth(sidebar);
            fixture.browse();
            expectApart(fixture, {"header:listTitle", "header:generator", "header:sort"});
            EXPECT_GE(fixture.frame("header:listTitle").width, 80) << scale;
            expectApart(fixture, {"header:add", "header:edit", "header:search", "header:lock"});
            EXPECT_GT(fixture.frame("header:search").width, 0) << scale;

            EntryDetailData deleted = *fixture.window.entryDetail().entry();
            deleted.inRecentlyDeleted = true;
            fixture.window.entryDetail().setEntry(deleted);
            fixture.driver.layout();
            ASSERT_TRUE(fixture.driver.shows("header:recover"));
            expectApart(fixture, {"header:add", "header:recover", "header:search", "header:lock"});

            editEntry(fixture.window, fixture.database, fullEntryUuid());
            fixture.driver.layout();
            expectApart(fixture, {"header:add", "header:cancel", "header:save", "header:search", "header:lock"});
            EXPECT_GT(fixture.frame("header:search").width, 0) << scale;
            for (const char* name : {"header:cancel", "header:save", "header:search", "header:lock"})
                fixture.expectSnapped(name);
        }
    }
}

TEST(Layout, ListHeadingAndSearchHaveTheirColumns)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        const RectF list = fixture.frame("entries");
        const RectF detail = fixture.frame("detail");
        const RectF title = fixture.frame("header:listTitle");
        const RectF count = fixture.frame("header:listCount");
        const RectF add = fixture.frame("header:add");
        // In line with the rows' monograms.
        EXPECT_NEAR(title.x, list.x + metrics::listMargin + metrics::listRowPadding, 1 / scale) << scale;
        EXPECT_NEAR(count.x, title.x, 1 / scale);
        EXPECT_GT(count.y, title.y);
        EXPECT_LE(count.bottom(), metrics::headerHeight + 1e-6);
        EXPECT_NEAR(add.right(), list.right() - metrics::listMargin, 1 / scale) << scale;
        EXPECT_LE(title.right(), fixture.frame("header:generator").x + 1e-6);

        const RectF search = fixture.frame("header:search");
        EXPECT_GE(search.x, detail.x);
        EXPECT_LE(search.width, metrics::searchMaximumWidth + 1e-6);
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

TEST(Layout, SidebarTilesAndRows)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        const RectF sidebar = fixture.frame("sidebar");
        const RectF all = fixture.frame("sidebar:all");
        const RectF otp = fixture.frame("sidebar:otp");
        const RectF security = fixture.frame("sidebar:security");
        EXPECT_GE(all.y, metrics::headerHeight);
        EXPECT_NEAR(all.height, metrics::tileHeight, 1 / scale);
        EXPECT_NEAR(all.x, metrics::sidebarPadding, 1 / scale);
        EXPECT_NEAR(otp.x - all.right(), metrics::tileGap, 1 / scale) << scale;
        EXPECT_NEAR(otp.right(), sidebar.right() - metrics::sidebarPadding, 1 / scale) << scale;
        EXPECT_NEAR(security.y - all.bottom(), metrics::tileGap, 1 / scale) << scale;
        EXPECT_NEAR(all.width, otp.width, 1 / scale);

        // The glyph centred in the badge, which keeps the tile's padding to
        // its corner; the count ends at the padding on the other side.
        const RectF glyph = fixture.frame("sidebar:glyph:all");
        const double badgeMiddle = metrics::tilePadding + metrics::tileBadge / 2;
        EXPECT_NEAR(glyph.x + glyph.width / 2 - all.x, badgeMiddle, 0.5 / scale + 1e-6);
        EXPECT_NEAR(glyph.y + glyph.height / 2 - all.y, badgeMiddle, 0.5 / scale + 1e-6);
        const RectF count = fixture.frame("sidebar:count:all");
        EXPECT_NEAR(count.right(), all.right() - metrics::tilePadding, 1 / scale + 1e-6);
        EXPECT_LT(count.y, all.y + badgeMiddle);
        EXPECT_GT(count.bottom(), all.y + badgeMiddle);
        EXPECT_LE(fixture.frame("sidebar:label:all").bottom(), all.bottom());
        fixture.expectSnapped("sidebar:glyph:all");

        // Groups as rows under the tiles.
        const RectF personal = fixture.frame("sidebar:" + groupItemId(uuidOf(0x10001)));
        EXPECT_NEAR(personal.height, metrics::sidebarRowHeight, 1 / scale);
        EXPECT_GT(personal.y, fixture.frame("sidebar:deleted").bottom());
        const RectF rowGlyph = fixture.frame("sidebar:glyph:" + groupItemId(uuidOf(0x10001)));
        EXPECT_NEAR(rowGlyph.y + rowGlyph.height / 2, personal.y + personal.height / 2, 0.5 / scale + 1e-6);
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
        // One-line rows: the label at the card's padding, the value at its end.
        EXPECT_NEAR(fixture.frame("detail:field:UserName").height, metrics::rowHeight, 1 / scale);
        EXPECT_NEAR(fixture.frame("detail:attachment:contract.pdf").height, metrics::rowHeight, 1 / scale);
        EXPECT_NEAR(fixture.frame("detail:label:UserName").x, fields.x + metrics::cardHorizontalPadding, 1 / scale);
        EXPECT_NEAR(fixture.frame("detail:value:UserName").right(), fields.right() - metrics::cardHorizontalPadding,
                    1 / scale);
        const RectF label = fixture.frame("detail:label:UserName");
        const RectF value = fixture.frame("detail:value:UserName");
        EXPECT_NEAR(label.y + label.height / 2, value.y + value.height / 2, 1 / scale);
    }
}

TEST(Layout, LongTextStaysInside)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse(longEntryUuid());
        const RectF detail = fixture.frame("detail");
        const RectF title = fixture.frame("detail:title");
        const RectF star = fixture.frame("detail:favourite");
        const RectF block = fixture.frame("detail:titleBlock");
        EXPECT_LE(title.right(), star.x);
        // The star's glyph, not its plate, keeps the card's padding.
        const double glyphInset = (metrics::glyphButton - metrics::rowGlyph) / 2;
        EXPECT_NEAR(star.right(), block.right() - metrics::cardHorizontalPadding + glyphInset, 1 / scale) << scale;
        EXPECT_LE(block.right(), detail.right() - metrics::pagePadding + 1e-6);
        const RectF notes = fixture.frame("detail:notes");
        const RectF text = fixture.frame("detail:notes:text");
        EXPECT_GT(notes.height, 200);
        EXPECT_LE(text.bottom(), notes.bottom() - metrics::cardVerticalPadding + 1 / scale);
        // A long value stops short of its label.
        EXPECT_GE(fixture.frame("detail:value:URL").x, fixture.frame("detail:label:URL").right());
        EXPECT_LE(fixture.frame("detail:value:URL").right(), fixture.frame("detail:fields").right() + 1e-6);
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

// With the system's password offered: Unlock where the field was, the
// way back to the password under it.
TEST(Layout, QuickUnlockIsCentred)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.window.unlockView().setDatabase("Household", "/srv/vaults/household.kdbx");
        fixture.window.unlockView().setQuickUnlock(true);
        fixture.window.showContent(PasswordsWindow::Content::Unlock);
        fixture.driver.layout();
        const double middle = metrics::windowWidth / 2;
        EXPECT_FALSE(fixture.driver.shows("unlock:password"));
        EXPECT_FALSE(fixture.driver.shows("unlock:submit"));
        EXPECT_FALSE(fixture.driver.shows("unlock:keyFile"));
        const RectF quick = fixture.frame("unlock:quick");
        const RectF instead = fixture.frame("unlock:usePassword");
        const RectF path = fixture.frame("unlock:path");
        EXPECT_NEAR(quick.x + quick.width / 2, middle, 1 / scale);
        EXPECT_EQ(quick.width, metrics::fieldWidth);
        EXPECT_GT(quick.y, path.bottom());
        EXPECT_NEAR(instead.x + instead.width / 2, middle, 1 / scale);
        EXPECT_GT(instead.y, quick.bottom());
        EXPECT_FALSE(fixture.driver.shows("unlock:other"));
        EXPECT_FALSE(fixture.driver.shows("unlock:moreOptions"));
        fixture.expectSnapped("unlock:quick");
        fixture.expectSnapped("unlock:usePassword");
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

// Another window's views, with the scale's snapping checked.
struct Other
{
    Other(Window& window, double scale)
        : scale(scale)
        , driver(window, [](const std::string& message) { ADD_FAILURE() << message; })
    {
        window.setScale(scale);
        driver.layout();
    }

    RectF frame(const std::string& name) { return driver.frame(name); }

    // From the origin of the view named, where a dialog's own frame puts
    // the content where it will.
    void expectSnapped(const std::string& name, const std::string& origin = {})
    {
        const RectF rect = frame(name);
        const RectF base = origin.empty() ? RectF{} : frame(origin);
        for (const double value : {rect.x - base.x, rect.y - base.y}) {
            const double device = value * scale;
            EXPECT_NEAR(device, std::round(device), 1e-6) << name << " at " << scale << ": " << value;
        }
    }

    double scale;
    TestDriver driver;
};

TEST(Layout, EditorRowsLineUp)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        editEntry(fixture.window, fixture.database, fullEntryUuid());
        fixture.driver.layout();
        const RectF editor = fixture.frame("editor");
        EXPECT_EQ(editor, fixture.frame("detail"));
        const RectF fields = fixture.frame("editor:fields");
        const RectF organize = fixture.frame("editor:organize");
        EXPECT_NEAR(fixture.frame("editor:headingBlock").y, metrics::headerHeight + metrics::pageTopMargin, 1 / scale);
        for (const RectF& card : {fields, organize, fixture.frame("editor:notesCard")}) {
            EXPECT_NEAR(card.x, editor.x + metrics::pagePadding, 1 / scale) << scale;
            EXPECT_NEAR(card.right(), editor.right() - metrics::pagePadding, 1 / scale) << scale;
        }
        EXPECT_LT(fields.bottom(), organize.y);
        for (const char* name : {"editor:field:Title", "editor:field:Password", "editor:field:group"})
            EXPECT_NEAR(fixture.frame(name).height, metrics::rowHeight, 1 / scale) << name;
        // One value column across the cards.
        const double column = fixture.frame("editor:input:Title").x;
        EXPECT_NEAR(fixture.frame("editor:input:tags").x, column, 1 / scale);
        EXPECT_NEAR(fixture.frame("editor:input:otp").x, column, 1 / scale);
        EXPECT_GE(column, fields.x + metrics::cardHorizontalPadding);
        // The field stops before its buttons, which stay inside the card.
        EXPECT_LE(fixture.frame("editor:input:Password").right(), fixture.frame("editor:reveal").x + 1e-6);
        // A glyph button's glyph, not its plate, keeps the padding.
        const double glyphInset = (metrics::glyphButton - metrics::rowGlyph) / 2;
        EXPECT_NEAR(fixture.frame("editor:generate").right(), fields.right() - metrics::cardHorizontalPadding + glyphInset,
                    1 / scale);
        // The heading lines up with the cards' contents.
        const RectF heading = fixture.frame("editor:heading");
        EXPECT_NEAR(heading.x, fields.x + metrics::cardHorizontalPadding, 1 / scale);
        EXPECT_NEAR(heading.right(), fields.right() - metrics::cardHorizontalPadding, 1 / scale);
        // In the header, Cancel at the cards' edge and Save a plate's gap
        // after it.
        const RectF cancel = fixture.frame("header:cancel");
        const RectF save = fixture.frame("header:save");
        const RectF search = fixture.frame("header:search");
        EXPECT_FALSE(fixture.driver.shows("header:edit"));
        EXPECT_NEAR(cancel.x, fields.x, 1 / scale);
        EXPECT_GE(search.x - save.right(), metrics::plateGap - 1e-6);
        EXPECT_NEAR(save.x - cancel.right(), metrics::plateGap, 1 / scale);
        // The search field gives way to them, a little at this size.
        EXPECT_LE(search.width, metrics::searchMaximumWidth);
        EXPECT_GT(search.width, metrics::searchMaximumWidth / 2);
        const double centre = buttonsCentre(fixture);
        for (const RectF& button : {cancel, save}) {
            EXPECT_NEAR(button.y + button.height / 2, centre, 0.5 / scale + 1e-6);
            EXPECT_EQ(button.height, HeaderButtonGroup::kSegment);
        }
        fixture.expectSnapped("header:cancel");
        fixture.expectSnapped("header:save");
        TestInput::presentFrame(fixture.window.window());
    }
}

TEST(Layout, EditorFitsTheMinimumSize)
{
    for (const double scale : kScales) {
        Fixture fixture(scale, {metrics::windowMinimumWidth, metrics::windowMinimumHeight});
        fixture.browse(longEntryUuid());
        editEntry(fixture.window, fixture.database, longEntryUuid());
        fixture.driver.layout();
        const RectF editor = fixture.frame("editor");
        const RectF title = fixture.frame("editor:heading");
        EXPECT_LE(title.right(), editor.right() - metrics::pagePadding - metrics::cardHorizontalPadding + 1e-6);
        EXPECT_GE(fixture.frame("editor:input:Title").width, 80);
        EXPECT_LE(fixture.frame("editor:fields").right(), editor.right() - metrics::pagePadding + 1e-6);
        TestInput::presentFrame(fixture.window.window());
    }
}

TEST(Layout, GeneratorPopup)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        fixture.browse();
        editEntry(fixture.window, fixture.database, fullEntryUuid());
        fixture.driver.layout();
        GeneratorViewOptions options;
        options.kind = GeneratorViewOptions::Kind::Characters;
        fixture.window.generator().view().setOptions(options);
        fixture.window.openGenerator();
        Window* popup = fixture.window.generator().window();
        ASSERT_NE(popup, nullptr);
        Other other(*popup, scale);
        const double width = popup->size().width;
        const RectF password = other.frame("generator:password");
        const RectF use = other.frame("generator:use");
        const RectF copy = other.frame("generator:copy");
        EXPECT_NEAR(copy.x, width - use.right(), 1 / scale);
        EXPECT_NEAR(copy.y, use.y, 1 / scale);
        EXPECT_LE(use.bottom(), popup->size().height);
        // Inside its box, which starts where the buttons do.
        EXPECT_GT(password.x, copy.x);
        for (const char* name : {"generator:classes", "generator:lookAlike"}) {
            EXPECT_NEAR(other.frame(name).right(), use.right(), 1 / scale) << name;
            other.expectSnapped(name);
        }
        EXPECT_LE(other.frame("generator:regenerate").right(), use.right() + 1e-6);
        EXPECT_LE(password.right(), other.frame("generator:regenerate").x + 1e-6);
        other.expectSnapped("generator:use");
        other.expectSnapped("generator:password");
        const RectF excluded = other.frame("generator:excluded");
        EXPECT_NEAR(excluded.right(), use.right(), 1 / scale);
        EXPECT_LE(excluded.bottom(), use.y);
        // The open popup takes the size of the other options.
        const double height = popup->size().height;
        options.kind = GeneratorViewOptions::Kind::Words;
        fixture.window.generator().view().setOptions(options);
        other.driver.layout();
        EXPECT_GT(popup->size().height, height);
        for (const char* name : {"generator:separator", "generator:add"}) {
            EXPECT_NEAR(other.frame(name).right(), other.frame("generator:use").right(), 1 / scale) << name;
            other.expectSnapped(name);
        }
        for (const char* name : {"generator:wordList", "generator:casing", "generator:hackerify", "generator:salt"})
            other.expectSnapped(name);
        EXPECT_LE(other.frame("generator:use").bottom(), popup->size().height);
        TestInput::presentFrame(*popup);
        fixture.window.generator().close();
    }
}

static PreferencesData settingsData()
{
    PreferencesData data;
    data.databasePath = "/home/sam/a/rather/long/path/to/the/folder/that/holds/the/household.kdbx";
    data.database.name = "A Household Database With a Name Long Enough to Need Shortening";
    data.database.sizeBytes = 48'213;
    data.database.modified = 1'700'000'000;
    data.database.unlocked = true;
    data.database.format = "KDBX 4.1";
    data.database.cipher = "ChaCha20";
    data.database.keyDerivation = "Argon2id";
    data.database.kdfIterations = 10;
    data.database.kdfMemoryBytes = 64ull << 20;
    data.databaseUnlocked = true;
    data.canRevealDatabase = true;
    data.hardwareKeysAvailable = true;
    data.backupDirectory = "/home/sam/.local/state/passwords/backups/with/a/long/folder/name";
    data.canRevealBackups = true;
    data.browsersAvailable = true;
    data.browserIntegration = true;
    data.extensionName = "Extension";
    data.browsers = {{"one", "A Browser With a Very Long Name Indeed, Long Enough to Wrap", true, false},
                     {"two", "Second", false, true}};
    data.pairings = {"A pairing with a long name, as a browser might give it"};
    data.keyringAvailable = true;
    data.keyring.group = "Keyring";
    data.keyring.databaseUnlocked = true;
    return data;
}

// The sidebar's items, the page's cards and the controls at their ends
// line up on whole device pixels, at the default and the smallest size,
// in both Settings windows.
static void expectSettingsSidebar(Other& other, const SettingsWindow& settings, double scale)
{
    const RectF sidebar = other.frame("settings:sidebar");
    EXPECT_EQ(sidebar.x, 0);
    double previous = -1;
    if (other.driver.shows("settings:caption")) {
        const RectF caption = other.frame("settings:caption");
        EXPECT_GE(caption.x, 12);
        EXPECT_LE(caption.right(), sidebar.right() - 12 + 1e-6);
        previous = caption.bottom();
    }
    for (const SettingsSection section : settings.sections()) {
        const std::string name = "settings:section:" + settingsSectionId(section);
        const RectF item = other.frame(name);
        EXPECT_NEAR(item.height, 34, 1e-6) << name;
        EXPECT_NEAR(item.x, 12, 1e-6) << name;
        EXPECT_NEAR(item.right(), sidebar.right() - 12, 1 / scale) << name;
        EXPECT_GT(item.y, previous) << name;
        previous = item.bottom();
        other.expectSnapped(name);
    }
}

static void expectSettingsPages(Other& other, SettingsWindow& settings, double width)
{
    const RectF sidebar = other.frame("settings:sidebar");
    EXPECT_GE(other.frame("settings:title").x, sidebar.right());
    EXPECT_LE(other.frame("settings:title").right(), width + 1e-6);
    for (const SettingsSection section : settings.sections()) {
        settings.setSection(section);
        other.driver.layout();
        const std::string page = "page:" + settingsSectionId(section);
        const RectF frame = other.frame(page);
        EXPECT_NEAR(frame.x, sidebar.right(), 1e-6) << page;
        EXPECT_NEAR(frame.right(), width, 1e-6) << page;
    }
}

TEST(Layout, SettingsWindow)
{
    for (const double scale : kScales) {
        for (const bool smallest : {false, true}) {
            Fixture fixture(scale);
            SettingsWindow settings(&fixture.window.window());
            settings.setData(settingsData());
            settings.show();
            ASSERT_NE(settings.window(), nullptr);
            if (smallest)
                settings.window()->resize({640, 440});
            Other other(*settings.window(), scale);
            const double width = settings.window()->size().width;
            EXPECT_FALSE(other.driver.shows("settings:caption"));
            expectSettingsSidebar(other, settings, scale);
            expectSettingsPages(other, settings, width);

            settings.setSection(SettingsSection::General);
            other.driver.layout();
            const RectF page = other.frame("page:general");
            const RectF card = other.frame("preferences:database");
            EXPECT_NEAR(card.x, page.x + 24, 1 / scale);
            EXPECT_NEAR(card.right(), page.right() - 24, 1 / scale);
            const RectF reveal = other.frame("preferences:revealDatabase");
            const double end = card.right() - metrics::cardHorizontalPadding;
            EXPECT_NEAR(reveal.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:path").right(), reveal.x + 1e-6);
            EXPECT_LE(other.frame("preferences:databaseName").right(), reveal.x + 1e-6);
            const RectF databaseSettings = other.frame("preferences:databaseSettings");
            EXPECT_NEAR(databaseSettings.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:databaseSettingsDetail").right(), databaseSettings.x + 1e-6);
            const RectF change = other.frame("preferences:change");
            EXPECT_NEAR(change.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:changeDetail").right(), change.x + 1e-6);
            const RectF screen = other.frame("preferences:lockWithScreen");
            EXPECT_NEAR(screen.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:lockWithScreenRowDetail").right(), screen.x + 1e-6);
            const RectF quick = other.frame("preferences:quickUnlock");
            EXPECT_NEAR(quick.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:quickUnlockRowDetail").right(), quick.x + 1e-6);
            EXPECT_GT(other.frame("preferences:quickUnlockRow").y, other.frame("preferences:lockWithScreenRow").y);
            const RectF after = other.frame("preferences:quickUnlockAfter");
            EXPECT_EQ(after.right(), other.frame("preferences:lockAfter").right());
            EXPECT_GE(after.y, other.frame("preferences:quickUnlockRow").bottom() - 1e-6);
            // The long name keeps clear of its choice.
            EXPECT_LE(other.frame("preferences:quickUnlockAfterRow").x, after.x);
            for (const char* name : {"preferences:database", "preferences:revealDatabase",
                                     "preferences:databaseSettings", "preferences:change", "preferences:newDatabase",
                                     "preferences:lockAfter", "preferences:lockWithScreen", "preferences:quickUnlock",
                                     "preferences:quickUnlockAfter", "preferences:clearClipboard"})
                other.expectSnapped(name);

            settings.setSection(SettingsSection::Files);
            other.driver.layout();
            const RectF folder = other.frame("preferences:changeBackupFolder");
            EXPECT_NEAR(folder.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:backups").right(), folder.x + 1e-6);
            for (const char* name : {"preferences:saveMethod", "preferences:keepBackups", "preferences:changeBackupFolder"})
                other.expectSnapped(name);

            settings.setSection(SettingsSection::Browsers);
            other.driver.layout();
            const RectF browser = other.frame("preferences:browser:one");
            EXPECT_NEAR(browser.right(), end, 1 / scale);
            EXPECT_NEAR(other.frame("preferences:browserIntegration").right(), end, 1 / scale);
            // The pairings are the database's.
            EXPECT_FALSE(other.driver.shows("preferences:pairing:A pairing with a long name, as a browser might give it"));
            for (const char* name : {"preferences:browserIntegration", "preferences:browser:one", "preferences:browser:two"})
                other.expectSnapped(name);

            settings.setSection(SettingsSection::Keyring);
            other.driver.layout();
            EXPECT_NEAR(other.frame("keyring:enabled").right(), end, 1 / scale);
            EXPECT_NEAR(other.frame("keyring:import").right(), end, 1 / scale);
            other.expectSnapped("keyring:enabled");
            other.expectSnapped("keyring:import");
            TestInput::presentFrame(*settings.window());
        }
    }
}

TEST(Layout, DatabaseSettingsWindow)
{
    for (const double scale : kScales) {
        for (const bool smallest : {false, true}) {
            Fixture fixture(scale);
            SettingsWindow settings(&fixture.window.window(), SettingsKind::Database);
            PreferencesData data = settingsData();
            data.database.databaseName = data.database.name;
            data.hasPassword = true;
            data.hasKeyFile = true;
            data.keyFilePath = "/home/sam/a/rather/long/path/to/the/folder/that/holds/the/household.keyx";
            data.hardwareKey = "Key 12345678, slot 2";
            data.sync.available = true;
            data.sync.downloadCommand =
                "transfer-tool copy 'remote:A Folder With a Long Name/Another One/Passwords.kdbx' {file}";
            data.sync.uploadCommand = "transfer-tool copy {file} remote:Passwords.kdbx";
            data.sync.uploadProblem = "A quote is not closed.";
            data.sync.automatic = true;
            data.sync.status = SyncData::Status::Failed;
            data.sync.lastSynced = 1'700'000'000;
            data.sync.error = "The download command failed with exit status 3. Nothing was uploaded.";
            data.sync.output = "transfer-tool: a line long enough to wrap at least once across the card, as a "
                               "tool's error might be, whichever font it is drawn with: remote:A Folder With a "
                               "Long Name/Another One/Passwords.kdbx not found\nsecond line";
            data.sync.canSync = true;
            data.sync.canUpload = true;
            settings.setData(data);
            settings.show();
            ASSERT_NE(settings.window(), nullptr);
            if (smallest)
                settings.window()->resize({640, 440});
            Other other(*settings.window(), scale);
            const double width = settings.window()->size().width;
            ASSERT_TRUE(other.driver.shows("settings:caption"));
            expectSettingsSidebar(other, settings, scale);
            expectSettingsPages(other, settings, width);

            settings.setSection(SettingsSection::DatabaseGeneral);
            other.driver.layout();
            const RectF page = other.frame("page:database");
            const RectF field = other.frame("preferences:databaseNameField");
            EXPECT_LE(field.right(), page.right() - 24 + 1e-6);
            const RectF reveal = other.frame("preferences:revealFile");
            const double end = page.right() - 24 - metrics::cardHorizontalPadding;
            EXPECT_NEAR(reveal.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:file").right(), reveal.x + 1e-6);
            EXPECT_NEAR(other.frame("preferences:cipher").right(), end, 1 / scale);
            // The field sits on the row's baseline, as text does.
            for (const char* name : {"preferences:revealFile", "preferences:size", "preferences:cipher",
                                     "preferences:kdf"})
                other.expectSnapped(name);

            settings.setSection(SettingsSection::DatabaseSecurity);
            other.driver.layout();
            const RectF password = other.frame("preferences:changePassword");
            EXPECT_NEAR(password.right(), end, 1 / scale);
            const RectF keyFile = other.frame("preferences:changeKeyFile");
            EXPECT_NEAR(keyFile.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:keyFile").right(), keyFile.x + 1e-6);
            const RectF hardwareKey = other.frame("preferences:changeHardwareKey");
            EXPECT_NEAR(hardwareKey.right(), end, 1 / scale);
            EXPECT_LE(other.frame("preferences:hardwareKey").right(), hardwareKey.x + 1e-6);
            EXPECT_TRUE(other.driver.shows("preferences:hardwareKeyWarning"));
            for (const char* name : {"preferences:changePassword", "preferences:changeKeyFile",
                                     "preferences:changeHardwareKey"})
                other.expectSnapped(name);

            settings.setSection(SettingsSection::DatabaseSync);
            other.driver.layout();
            {
                const RectF syncPage = other.frame("page:database-sync");
                const double cardEnd = syncPage.right() - 24;
                for (const char* name : {"preferences:syncAutomatic", "preferences:syncNow",
                                         "preferences:uploadDatabase"})
                    EXPECT_NEAR(other.frame(name).right(), end, 1 / scale) << name;
                EXPECT_LE(other.frame("preferences:syncAutomaticRowDetail").right(),
                          other.frame("preferences:syncAutomatic").x + 1e-6);
                EXPECT_LE(other.frame("preferences:syncNowDetail").right(), other.frame("preferences:syncNow").x + 1e-6);
                const RectF download = other.frame("preferences:downloadCommand");
                const RectF upload = other.frame("preferences:uploadCommand");
                EXPECT_NEAR(download.x, upload.x, 1e-6);
                EXPECT_NEAR(download.right(), upload.right(), 1e-6);
                EXPECT_LE(download.right(), cardEnd + 1e-6);
                EXPECT_TRUE(other.driver.shows("preferences:commandProblem"));
                EXPECT_GE(other.frame("preferences:commandProblem").y, upload.bottom());
                const RectF failure = other.frame("preferences:syncFailure");
                const RectF error = other.frame("preferences:syncError");
                const RectF output = other.frame("preferences:syncOutput");
                EXPECT_NEAR(error.x, failure.x + metrics::cardHorizontalPadding, 1e-6);
                EXPECT_NEAR(output.x, error.x, 1e-6);
                EXPECT_GE(output.y, error.bottom());
                EXPECT_LE(output.right(), failure.right() - metrics::cardHorizontalPadding + 1e-6);
                EXPECT_LE(output.bottom(), failure.bottom() - metrics::cardVerticalPadding + 1e-6);
                // The output wraps rather than running off the card.
                EXPECT_GT(output.height, 2.5 * other.frame("preferences:syncStatus").height);
                EXPECT_GE(other.frame("preferences:syncNowRow").y, failure.bottom() - 1e-6);
                // As on the other pages, only what comes before wrapped
                // text of the page.
                for (const char* name : {"preferences:syncAutomatic", "preferences:syncTimeout",
                                         "preferences:syncFailure"})
                    other.expectSnapped(name);
            }

            settings.setSection(SettingsSection::DatabasePairings);
            other.driver.layout();
            const RectF remove = other.frame("preferences:pairing:A pairing with a long name, as a browser might give it");
            EXPECT_NEAR(remove.right(), end, 1 / scale);
            TestInput::presentFrame(*settings.window());
        }
    }
}

TEST(Layout, ChangePasswordDialog)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        ChangePasswordDialog dialog(&fixture.window.window(), {});
        dialog.strengthOf = [](const std::string&) { return 1; };
        dialog.show();
        ASSERT_NE(dialog.window(), nullptr);
        Other other(*dialog.window(), scale);
        const RectF field = other.frame("changePassword:password");
        // The fields sit on their rows' baselines, as text does.
        for (const char* name : {"changePassword:current", "changePassword:password", "changePassword:confirm"})
            EXPECT_NEAR(other.frame(name).x, field.x, 1e-6) << name;
        const RectF reveal = other.frame("changePassword:reveal");
        EXPECT_GE(reveal.x, field.right() - 1e-6);
        const RectF change = other.frame("changePassword:change");
        const RectF cancel = other.frame("changePassword:cancel");
        EXPECT_LE(cancel.right(), change.x);
        EXPECT_NEAR(cancel.y, change.y, 1e-6);
        EXPECT_GT(change.y, other.frame("changePassword:note").bottom());
        // A problem takes the strength's place and pushes nothing off.
        dialog.showProblem("This is not the password the database opens with now, and it says so at some "
                           "length to wrap.");
        other.driver.layout();
        const RectF problem = other.frame("changePassword:problem");
        EXPECT_FALSE(other.driver.shows("changePassword:strengthLabel"));
        EXPECT_LE(problem.bottom(), other.frame("changePassword:note").y + 1e-6);
        EXPECT_LE(other.frame("changePassword:change").bottom(), dialog.window()->size().height);
        other.expectSnapped("changePassword:cancel", "changePassword:change");
        TestInput::presentFrame(*dialog.window());
    }
}

TEST(Layout, GroupNameDialog)
{
    for (const double scale : kScales) {
        Fixture fixture(scale);
        GroupNameDialog dialog(&fixture.window.window(), GroupNameDialog::Mode::New, {}, "Finance");
        dialog.show();
        ASSERT_NE(dialog.window(), nullptr);
        Other other(*dialog.window(), scale);
        const RectF name = other.frame("group:name");
        const RectF cancel = other.frame("group:cancel");
        const RectF accept = other.frame("group:accept");
        EXPECT_NEAR(accept.right(), name.right(), 1 / scale);
        EXPECT_NEAR(accept.x - cancel.right(), metrics::buttonSpacing, 1 / scale);
        EXPECT_NEAR(dialog.window()->size().height - accept.bottom(), 16, 1 / scale);
        other.expectSnapped("group:accept", "group:name");
        other.expectSnapped("group:cancel", "group:name");
        TestInput::presentFrame(*dialog.window());
    }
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
