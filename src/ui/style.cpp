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
    mixer[PasswordsColor::AlternateRow] = withAlpha(ColorId::Text, dark ? 0.03 : 0.025);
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
    // Darker or lighter than the accents, to read as text.
    mixer[PasswordsColor::PasswordUpperCase] = dark ? Color::rgb(0xCFA6FF) : Color::rgb(0x7A35B8);
    mixer[PasswordsColor::PasswordDigit] = dark ? Color::rgb(0x74B9FF) : Color::rgb(0x0A5CC2);
    mixer[PasswordsColor::PasswordSymbol] = dark ? Color::rgb(0xFFA466) : Color::rgb(0xB04A00);
    // Opaque in light mode, so that what shows through the window does not
    // thin the text on it.
    mixer[PasswordsColor::CategoryTile] = dark ? withAlpha(ColorId::Text, 0.1) : ColorRecipe(ColorId::SecondBackground);
    mixer[PasswordsColor::CategoryCount] = dark ? withAlpha(ColorId::Text, 0.7) : ColorRecipe(ColorId::DisabledText);
    mixer[PasswordsColor::CategoryAll] = ColorId::Highlight;
    mixer[PasswordsColor::CategoryFavourites] = Color::rgb(0xFFB800);
    mixer[PasswordsColor::CategoryPasskeys] = Color::rgb(0x30B94D);
    mixer[PasswordsColor::CategoryCodes] = Color::rgb(0x28A8E0);
    mixer[PasswordsColor::CategorySecurity] = Color::rgb(0xE5564B);
    mixer[PasswordsColor::CategorySecurityClear] = Color::rgb(0x8E8E93);
    mixer[PasswordsColor::CategoryDeleted] = Color::rgb(0xF28C28);
    mixer[PasswordsColor::RecommendationBackground] = ColorId::SecondBackground;
    // Each at least 3:1 against the white glyph on it.
    mixer[PasswordsColor::SettingsGeneral] = Color::rgb(0x86868C);
    mixer[PasswordsColor::SettingsSecurity] = Color::rgb(0x2F7CF6);
    mixer[PasswordsColor::SettingsFiles] = Color::rgb(0x16958A);
    mixer[PasswordsColor::SettingsBrowsers] = Color::rgb(0x7B5CEB);
    mixer[PasswordsColor::SettingsKeyring] = Color::rgb(0xD9730B);
    mixer[PasswordsColor::SettingsImport] = Color::rgb(0x27984A);
    mixer[PasswordsColor::SettingsSync] = Color::rgb(0x1C8FCE);
    mixer[PasswordsColor::StatusOn] = accent::green;
    mixer[PasswordsColor::StatusWaiting] = accent::orange;
    mixer[PasswordsColor::StatusOff] = withAlpha(ColorId::Text, dark ? 0.35 : 0.3);
    mixer[PasswordsColor::LockBadge] = dark ? Color::rgb(0xE8E8ED) : Color::rgb(0xFFFFFF);
    mixer[PasswordsColor::LockBadgeGlyph] = Color::rgb(0x1D1D1F);
    mixer[PasswordsColor::LockBadgeEdge] = dark ? Color::rgb(0xE8E8ED) : withAlpha(ColorId::Text, 0.14);
}

static double luminance(const Color& color)
{
    const auto channel = [](uint8_t value) {
        const double v = value / 255.0;
        return v <= 0.03928 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
}

double contrastRatio(const Color& a, const Color& b)
{
    const double first = luminance(a);
    const double second = luminance(b);
    return (std::max(first, second) + 0.05) / (std::min(first, second) + 0.05);
}

Color selectedFill(const Color& badge)
{
    const Color text = Theme::current().highlightedText;
    Color fill = badge;
    // Darkened in small steps, keeping the hue, until the text reads.
    for (int step = 0; step < 40 && contrastRatio(text, fill) < 3.0; ++step)
        fill = Color{uint8_t(fill.r * 0.96), uint8_t(fill.g * 0.96), uint8_t(fill.b * 0.96), fill.a};
    return fill;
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

double snapUp(double value, double scale)
{
    return std::ceil(value * scale - 1e-6) / scale;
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

void paintHeaderEdge(Painter& painter, double x, double y, double width)
{
    const double scale = painter.scale();
    const double devicePixels = std::max(1.0, std::round(0.5 * scale));
    const double lineHeight = devicePixels / scale;
    const Color separator = color(ColorId::HeaderSeparator);
    painter.drawRoundedRect({x, y - lineHeight, width, lineHeight}, {0},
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
