// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/color_provider.h"
#include "ui/view.h"

#include <cstdint>
#include <string>

namespace cutefish::ui {
class Painter;
class View;
}

namespace passwords::ui {

// Spelled out so every field is set, which -Wextra asks of a designated
// initializer.
inline cutefish::ui::LayoutHints fillingWidth()
{
    cutefish::ui::LayoutHints hints;
    hints.fillWidth = true;
    return hints;
}

// The window's proportions, in logical pixels, from the design rules and the
// applications whose layout this one shares: the header and the sidebar as
// Disk Utility's, the cards and rows as Settings' pages.
namespace metrics {

inline constexpr double windowWidth = 920;
inline constexpr double windowHeight = 600;
inline constexpr double windowMinimumWidth = 760;
inline constexpr double windowMinimumHeight = 480;

inline constexpr double headerHeight = 46;
inline constexpr double searchHeight = 28;
// Between two plates at the header's end, and between a dialog's buttons.
inline constexpr double plateGap = 8;
inline constexpr double buttonSpacing = 8;

inline constexpr double sidebarWidth = 200;
inline constexpr double sidebarMinimumWidth = 170;
inline constexpr double sidebarMaximumWidth = 260;
inline constexpr double sidebarPadding = 12;
inline constexpr double sidebarRowHeight = 30;
inline constexpr double sidebarRowGap = 2;
inline constexpr double sidebarGlyph = 16;
inline constexpr double sidebarIndent = 16;
// The sidebar's text, as Settings' and Disk Utility's: 8 points.
inline constexpr double sidebarFontSize = 8 * 4.0 / 3;
inline constexpr double headingHeight = 26;
inline constexpr double headingSpace = 14;
// The category tiles over the sidebar's lines, two to a row.
inline constexpr double tileHeight = 58;
inline constexpr double tileGap = 8;
inline constexpr double tilePadding = 8;
inline constexpr double tileBadge = 24;
inline constexpr double tileGlyph = 16;

inline constexpr double listWidth = 280;
inline constexpr double listMinimumWidth = 240;
// The compact list, a table that the user widens for its columns.
inline constexpr double compactListWidth = 360;
inline constexpr double compactListMinimumWidth = 200;
// The table's column titles over its rows, as the file manager's list view.
inline constexpr double tableHeaderHeight = 26;
inline constexpr double listMargin = 8;
inline constexpr double listRowHeight = 52;
// The entry's column keeps this much in a narrow window.
inline constexpr double detailMinimumWidth = 320;
inline constexpr double listRowGap = 2;
inline constexpr double listRowPadding = 10;
inline constexpr double listTile = 32;
// The compact list's single-line rows.
inline constexpr double compactRowHeight = 28;
inline constexpr double compactRowGap = 0;
inline constexpr double compactTile = 18;

inline constexpr double pagePadding = 24;
inline constexpr double pageTopMargin = 12;
inline constexpr double cardHorizontalPadding = 16;
inline constexpr double cardVerticalPadding = 12;
inline constexpr double cardSpacing = 12;
inline constexpr double sectionLabelSpacing = 8;
// Between the blocks of a page, as Settings' sections.
inline constexpr double sectionSpacing = 24;
inline constexpr double rowHeight = 44;
inline constexpr double twoLineRowHeight = 56;
// The list column's name and count over its rows.
inline constexpr double listTitleSize = 11 * 4.0 / 3;
inline constexpr double searchMaximumWidth = 240;
// Between the row's text and the controls at its end.
inline constexpr double rowSpacing = 12;
inline constexpr double rowGlyph = 16;
// A glyph button's box, a little larger than its glyph for the pointer.
inline constexpr double glyphButton = 24;
inline constexpr double detailTile = 56;
// Disk Utility's detail name and subtitle.
inline constexpr double titleSize = 19;
inline constexpr double subtitleSize = 12;
// Preview's welcome title: 15 points.
inline constexpr double welcomeTitleSize = 15 * 4.0 / 3;
inline constexpr double welcomeWidth = 300;
inline constexpr double fieldWidth = 260;
inline constexpr double countdown = 14;

constexpr double points(double pointSize)
{
    return pointSize * 4 / 3;
}

} // namespace metrics

// The application's own colours, after the toolkit's, each made from the
// theme's roles.
enum class PasswordsColor : uint16_t {
    SidebarBackground = uint16_t(cutefish::ui::ColorId::ApplicationFirst),
    // Under the current sidebar line, over a faint wash of the text colour.
    SidebarItemCurrent,
    SidebarItemCurrentWash,
    RowHovered,
    // Every other row of the compact list, as the file manager's list view.
    AlternateRow,
    // An entry's letter tile, and the same on the selected row's accent.
    Tile,
    TileText,
    SelectedTile,
    CountdownTrack,
    TitleText,
    // A generated password's strength, weak to strong, on CountdownTrack.
    StrengthWeak,
    StrengthFair,
    StrengthGood,
    StrengthStrong,
    // A generated password's characters other than lower case letters.
    PasswordUpperCase,
    PasswordDigit,
    PasswordSymbol,
    // The sidebar's category tiles: the tile, and each category's badge,
    // which also fills its tile while it is selected.
    CategoryTile,
    // A tile's count.
    CategoryCount,
    CategoryAll,
    CategoryFavourites,
    CategoryPasskeys,
    CategoryCodes,
    CategorySecurity,
    CategorySecurityClear,
    CategoryDeleted,
    // A security recommendation's panel over the entry's fields.
    RecommendationBackground,
    // The Settings window's page badges, each under a white glyph.
    SettingsGeneral,
    SettingsSecurity,
    SettingsFiles,
    SettingsBrowsers,
    SettingsKeyring,
    SettingsImport,
    SettingsSync,
    // A status line's dot: working, waiting on something, and off.
    StatusOn,
    StatusWaiting,
    StatusOff,
    // The lock on the application's icon while locked: a light disc in
    // both modes, its glyph and its edge.
    LockBadge,
    LockBadgeGlyph,
    LockBadgeEdge,
};

void addPasswordsColors(cutefish::ui::ColorMixer& mixer, const cutefish::ui::Theme& theme);

// Added before main by every program that names one of the colours.
[[maybe_unused]] inline const bool passwordsColorsAdded =
    (cutefish::ui::ColorProvider::addMixer(addPasswordsColors), true);

// The view's window scale, 1 out of a window.
double scaleOf(const cutefish::ui::View* view);

// The WCAG contrast ratio of two opaque colours, 1 to 21.
double contrastRatio(const cutefish::ui::Color& a, const cutefish::ui::Color& b);
// A selected category tile's fill: the badge's colour, darkened only as far
// as the highlighted text's colour needs to read on it as large bold text
// (3:1).
cutefish::ui::Color selectedFill(const cutefish::ui::Color& badge);
// On the device pixel grid.
double snap(double value, double scale);
// The next length on the device pixel grid at or above the value, for the
// height of a row stacked on others.
double snapUp(double value, double scale);

// The edge beside a sidebar or a column: the header backdrop's hairline, half
// a logical pixel, below 2x one device pixel with its alpha scaled down.
void paintColumnEdge(cutefish::ui::Painter& painter, double x, double height);
// The same hairline under a header, its bottom at y.
void paintHeaderEdge(cutefish::ui::Painter& painter, double x, double y, double width);

// The theme's fixed-width family, which secrets are shown in.
std::string monospaceFamily();

// The application's glyphs, once per process.
void registerGlyphs();

} // namespace passwords::ui
