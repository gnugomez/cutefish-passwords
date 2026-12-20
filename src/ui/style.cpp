// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/style.h"

#include "icons.h"

#include "ui/icon.h"
#include "ui/painter.h"
#include "ui/theme.h"
#include "ui/view.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>
#include <string>

using namespace cutefish::ui;

namespace passwords::ui {

void addPasswordsColors(ColorMixer& mixer, const Theme& theme)
{
    const bool dark = theme.darkMode;

    // As Settings' sidebar and its current line.
    mixer[PasswordsColor::SidebarBackground] =
        withAlpha(dark ? lighter(ColorId::Background, 1.5) : darker(ColorId::Background, 1.05), 0.7);
    mixer[PasswordsColor::SidebarItemCurrent] = withAlpha(ColorId::Text, dark ? 0.1 : 0.05);
    mixer[PasswordsColor::SidebarItemCurrentWash] = withAlpha(ColorId::Text, 0.05);
    mixer[PasswordsColor::RowHovered] = withAlpha(ColorId::Text, dark ? 0.06 : 0.04);
    mixer[PasswordsColor::Tile] = withAlpha(ColorId::Text, dark ? 0.12 : 0.07);
    mixer[PasswordsColor::TileText] = withAlpha(ColorId::Text, 0.6);
    mixer[PasswordsColor::SelectedTile] = withAlpha(ColorId::HighlightedText, 0.22);
    mixer[PasswordsColor::CountdownTrack] = withAlpha(ColorId::Text, dark ? 0.16 : 0.1);
    // Settings' and Disk Utility's header titles and section labels.
    mixer[PasswordsColor::TitleText] = withAlpha(ColorId::Text, 0.85);
    mixer[PasswordsColor::StrengthWeak] = ColorId::DestructiveAction;
    mixer[PasswordsColor::StrengthFair] = accent::orange;
    mixer[PasswordsColor::StrengthGood] = withAlpha(accent::green, 0.75);
    mixer[PasswordsColor::StrengthStrong] = accent::green;
    mixer[PasswordsColor::CategoryTile] = dark ? withAlpha(ColorId::Text, 0.08) : withAlpha(ColorId::SecondBackground, 0.8);
    mixer[PasswordsColor::CategoryAll] = ColorId::Highlight;
    // The stars' yellow; the accent palette has none.
    mixer[PasswordsColor::CategoryFavourites] = Color::rgb(0xF0A800);
    mixer[PasswordsColor::CategoryPasskeys] = accent::green;
    mixer[PasswordsColor::CategoryCodes] = accent::orange;
    mixer[PasswordsColor::CategorySecurity] = ColorId::DestructiveAction;
    mixer[PasswordsColor::CategorySecurityClear] = withAlpha(ColorId::Text, 0.4);
    mixer[PasswordsColor::CategoryDeleted] = accent::grey;
    mixer[PasswordsColor::RecommendationBackground] = ColorId::SecondBackground;
}

double scaleOf(const View* view)
{
    const Window* window = view ? view->window() : nullptr;
    return window ? window->scale() : 1;
}

double snap(double value, double scale)
{
    return std::round(value * scale) / scale;
}

void paintColumnEdge(Painter& painter, double x, double height)
{
    const double scale = painter.scale();
    const double devicePixels = std::max(1.0, std::round(0.5 * scale));
    const double lineWidth = devicePixels / scale;
    const Color separator = color(ColorId::HeaderSeparator);
    painter.drawRoundedRect({x - lineWidth, 0, lineWidth, height}, {0},
                            separator.withAlpha(separator.a / 255.0 * 0.5 * scale / devicePixels));
}

std::string monospaceFamily()
{
    const std::string& family = Theme::current().fixedFontFamily;
    return family.empty() ? std::string("monospace") : family;
}

void registerGlyphs()
{
    static const bool registered = [] {
        for (const auto& [name, svg] : embeddedIcons())
            Icon::registerGlyph(std::string(name), std::string(svg));
        return true;
    }();
    (void)registered;
}

} // namespace passwords::ui
