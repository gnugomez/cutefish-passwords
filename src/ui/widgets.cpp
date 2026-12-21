// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/widgets.h"

#include "ui/entryrows.h"
#include "ui/style.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/header_button_group.h"
#include "ui/icon.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/theme.h"
#include "ui/window.h"
#include "ui/window_controls.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr Color kWhite = Color::rgb(0xFFFFFF);

GlyphButton::GlyphButton(std::string glyph, double glyphSize)
    : m_glyph(std::move(glyph))
    , m_glyphSize(glyphSize)
{
    m_icon = addChild<Icon>(m_glyph, glyphSize);
    m_icon->setColor(ColorId::Highlight);
    m_overlay = addChild<Icon>(m_glyph, glyphSize);
    m_overlay->setColor(kWhite);
    m_overlay->setOpacity(0.5);
    m_overlay->setVisible(false);
}

void GlyphButton::setGlyph(std::string glyph)
{
    if (glyph == m_glyph)
        return;
    m_glyph = std::move(glyph);
    m_icon->setIconName(m_glyph);
    m_overlay->setIconName(m_glyph);
}

void GlyphButton::setColor(std::optional<ColorRecipe> color)
{
    m_icon->setColor(std::move(color));
}

SizeF GlyphButton::sizeHint() const
{
    return {metrics::glyphButton, metrics::glyphButton};
}

void GlyphButton::layout()
{
    const double scale = scaleOf(this);
    const double x = snap((geometry().width - m_glyphSize) / 2, scale);
    const double y = snap((geometry().height - m_glyphSize) / 2, scale);
    m_icon->setGeometry({x, y, m_glyphSize, m_glyphSize});
    m_overlay->setGeometry({x, y, m_glyphSize, m_glyphSize});
}

void GlyphButton::enabledChanged()
{
    m_icon->setOpacity(isEnabled() ? 1 : 0.35);
}

void GlyphButton::pointerPress(const PointerEvent& event)
{
    if (event.button != MouseButton::Left)
        return;
    m_pressed = true;
    m_overlay->setVisible(true);
}

void GlyphButton::pointerMove(const PointerEvent& event)
{
    if (m_pressed)
        m_overlay->setVisible(localRect().contains(event.position));
}

void GlyphButton::pointerRelease(const PointerEvent& event)
{
    if (!m_pressed)
        return;
    m_pressed = false;
    m_overlay->setVisible(false);
    if (localRect().contains(event.position) && onClicked)
        onClicked();
}

LinkLabel::LinkLabel(std::string text)
{
    m_label = addChild<Label>(std::move(text));
    m_label->setColor(ColorId::Highlight);
}

void LinkLabel::setText(std::string text)
{
    m_label->setText(std::move(text));
    requestLayout();
}

SizeF LinkLabel::sizeHint() const
{
    return m_label->sizeHint();
}

void LinkLabel::layout()
{
    m_label->setGeometry(localRect());
}

void LinkLabel::pointerPress(const PointerEvent& event)
{
    if (event.button != MouseButton::Left)
        return;
    m_pressed = true;
    m_label->setOpacity(0.6);
}

void LinkLabel::pointerRelease(const PointerEvent& event)
{
    if (!m_pressed)
        return;
    m_pressed = false;
    m_label->setOpacity(1);
    if (localRect().contains(event.position) && onClicked)
        onClicked();
}

// The text's padding at each end of its plate.
static constexpr double kHeaderTextPadding = 12;

HeaderTextButton::HeaderTextButton(std::string text, bool prominent)
    : m_prominent(prominent)
{
    m_label = addChild<Label>(std::move(text));
    m_label->setFontSize(metrics::points(9.5));
    m_label->setWeight(prominent ? 600 : 500);
    m_label->setElide(Label::Elide::None);
}

void HeaderTextButton::setText(std::string text)
{
    m_label->setText(std::move(text));
    requestLayout();
}

const std::string& HeaderTextButton::text() const
{
    return m_label->text();
}

SizeF HeaderTextButton::sizeHint() const
{
    return {std::ceil(m_label->sizeHint().width) + 2 * kHeaderTextPadding, HeaderButtonGroup::kSegment};
}

RectF HeaderTextButton::visualRect() const
{
    return window_controls::visualRect(localRect(), window_controls::State{});
}

bool HeaderTextButton::darkHeader() const
{
    const Window* window = this->window();
    return window ? window->headerDarkMode() : Theme::current().darkMode;
}

void HeaderTextButton::layout()
{
    const double scale = scaleOf(this);
    const SizeF text = m_label->sizeHint();
    const double baseline = snap(geometry().height / 2 + m_label->capHeight() / 2, scale);
    m_label->setGeometry({snap((geometry().width - text.width) / 2, scale), baseline - m_label->baselineOffset(),
                          text.width, text.height});
    updateColor();
}

void HeaderTextButton::paint(Painter& painter)
{
    const bool dark = darkHeader();
    window_controls::paintGroupPlate(painter, localRect(), dark);
    if (isEnabled() && (m_hovered || m_pressed)) {
        const Color overlay = dark ? kWhite : Color::rgb(0x000000);
        painter.fillRoundedRect(localRect(), geometry().height / 2, overlay.withAlpha(m_pressed ? 0.08 : 0.04));
    }
}

void HeaderTextButton::enabledChanged()
{
    updateColor();
    requestPaint();
}

void HeaderTextButton::pointerEnter()
{
    m_hovered = true;
    updateColor();
    requestPaint();
}

void HeaderTextButton::pointerLeave()
{
    m_hovered = false;
    m_pressed = false;
    updateColor();
    requestPaint();
}

void HeaderTextButton::pointerPress(const PointerEvent& event)
{
    if (event.button != MouseButton::Left || !isEnabled())
        return;
    m_pressed = true;
    updateColor();
    requestPaint();
}

void HeaderTextButton::pointerRelease(const PointerEvent& event)
{
    if (!m_pressed)
        return;
    m_pressed = false;
    updateColor();
    requestPaint();
    if (localRect().contains(event.position) && onClicked)
        onClicked();
}

// As the header's glyph buttons: full ink while the window is active or the
// pointer is on it, a third of it while disabled.
void HeaderTextButton::updateColor()
{
    const Window* window = this->window();
    const bool dark = darkHeader();
    const bool strong = (window && window->isActive()) || m_hovered;
    Color color = window_controls::inkColor(dark, strong);
    if (m_prominent) {
        const Color accent = ColorProvider::forMode(dark).get(ColorId::Highlight);
        color = accent.withAlpha(strong ? 1.0 : 0.5);
    }
    if (!isEnabled())
        color = color.withAlpha(0.35 * color.a / 255.0);
    else if (m_pressed)
        color = color.withAlpha(0.6 * color.a / 255.0);
    m_label->setColor(ColorRecipe(color));
}

Card::Card()
{
    setSpacing(0);
    setLayoutHints(fillingWidth());
}

void Card::paint(Painter& painter)
{
    const Theme& theme = Theme::current();
    painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, theme.secondBackground);
}

SectionLabel::SectionLabel(std::string text)
{
    m_label = addChild<Label>(std::move(text));
    m_label->setWeight(500);
    m_label->setColor(PasswordsColor::TitleText);
    setLayoutHints(fillingWidth());
}

SizeF SectionLabel::sizeHint() const
{
    const SizeF label = m_label->sizeHint();
    return {label.width + 2 * metrics::cardHorizontalPadding, label.height};
}

double SectionLabel::heightForWidth(double) const
{
    return m_label->sizeHint().height;
}

void SectionLabel::layout()
{
    m_label->setGeometry({metrics::cardHorizontalPadding, 0,
                          std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding),
                          m_label->sizeHint().height});
}

Footnote::Footnote(std::string text)
{
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(text));
    m_label->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
    m_label->setWrap(true);
}

void Footnote::setText(std::string text)
{
    if (text == m_label->text())
        return;
    m_label->setText(std::move(text));
    requestLayout();
}

void Footnote::setProblem(bool problem)
{
    m_problem = problem;
    requestLayout();
}

SizeF Footnote::sizeHint() const
{
    return {0, heightForWidth(0)};
}

double Footnote::heightForWidth(double width) const
{
    const double inner = std::max(1.0, width - 2 * metrics::cardHorizontalPadding);
    return std::ceil(m_label->heightForWidth(inner));
}

void Footnote::layout()
{
    const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
    m_label->setColor(m_problem ? ColorRecipe(ColorId::DestructiveAction) : ColorRecipe(ColorId::DisabledText));
    m_label->setGeometry({metrics::cardHorizontalPadding, 0, inner, std::ceil(m_label->heightForWidth(inner))});
}

EmptyState::EmptyState()
{
    m_title = addChild<Label>();
    m_title->setWeight(600);
    m_title->setFontSize(metrics::titleSize);
    m_title->setTextAlignment(Label::TextAlignment::Center);
    m_title->setColor(ColorId::DisabledText);
    m_note = addChild<Label>();
    m_note->setTextAlignment(Label::TextAlignment::Center);
    m_note->setWrap(true);
    m_note->setColor(ColorId::DisabledText);
}

void EmptyState::setTexts(std::string title, std::string note)
{
    m_title->setText(std::move(title));
    m_note->setText(std::move(note));
    m_note->setVisible(!m_note->text().empty());
    requestLayout();
}

void EmptyState::setGlyph(const std::string& name, double size)
{
    if (!m_glyph) {
        m_glyph = addChild<Icon>();
        m_glyph->setColor(ColorId::DisabledText);
    }
    m_glyph->setIconName(name);
    m_glyph->setSize(size);
    m_glyph->setVisible(!name.empty());
    requestLayout();
}

void EmptyState::setTextWidth(double width)
{
    m_textWidth = width;
    requestLayout();
}

void EmptyState::setTopInset(double inset)
{
    m_topInset = inset;
    requestLayout();
}

void EmptyState::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double inner = std::max(0.0, std::min(width - 2 * metrics::pagePadding, m_textWidth));
    const double titleHeight = m_title->heightForWidth(inner);
    const double gap = m_note->isVisible() ? 4 : 0;
    const double noteHeight = m_note->isVisible() ? m_note->heightForWidth(inner) : 0;
    const bool glyph = m_glyph && m_glyph->isVisible();
    const double glyphSize = glyph ? m_glyph->sizeHint().height : 0;
    const double glyphHeight = glyph ? glyphSize + metrics::rowSpacing : 0;
    const double room = std::max(0.0, geometry().height - m_topInset);
    double y = snap(m_topInset + (room - glyphHeight - titleHeight - gap - noteHeight) / 2, scale);
    const double left = snap((width - inner) / 2, scale);
    if (glyph) {
        m_glyph->setGeometry({snap((width - glyphSize) / 2, scale), y, glyphSize, glyphSize});
        y = snap(y + glyphHeight, scale);
    }
    m_title->setGeometry({left, y, inner, titleHeight});
    y += titleHeight + gap;
    m_note->setGeometry({left, y, inner, noteHeight});
}

LetterTile::LetterTile(double size)
{
    m_letter = addChild<Label>();
    m_letter->setWeight(600);
    m_letter->setElide(Label::Elide::None);
    m_letter->setTextAlignment(Label::TextAlignment::Center);
    setSize(size);
}

void LetterTile::setSize(double size)
{
    if (size == m_size)
        return;
    m_size = size;
    if (size >= metrics::detailTile)
        m_letter->setFontSize(metrics::welcomeTitleSize);
    else if (size < metrics::listTile)
        m_letter->setFontSize(metrics::points(7.5));
    else
        m_letter->setFontSize(0);
    requestLayout();
    requestPaint();
}

void LetterTile::setText(const std::string& title)
{
    const std::string letter = monogram(title);
    if (letter == m_letter->text())
        return;
    m_letter->setText(letter);
    requestLayout();
}

void LetterTile::setSelected(bool selected)
{
    if (selected == m_selected)
        return;
    m_selected = selected;
    requestLayout();
    requestPaint();
}

void LetterTile::layout()
{
    const double scale = scaleOf(this);
    m_letter->setColor(m_selected ? ColorRecipe(ColorId::HighlightedText) : ColorRecipe(PasswordsColor::TileText));
    // The capitals' middle on the tile's middle, the baseline on a device pixel.
    const double height = m_letter->sizeHint().height;
    const double baseline = snap(geometry().height / 2 + m_letter->capHeight() / 2, scale);
    m_letter->setGeometry({0, baseline - m_letter->baselineOffset(), geometry().width, height});
}

void LetterTile::paint(Painter& painter)
{
    const Theme& theme = Theme::current();
    // A small tile keeps the list tile's proportions rather than turning round.
    const double radius = m_size >= metrics::detailTile ? theme.bigRadius
                          : m_size < metrics::listTile  ? std::round(theme.smallRadius * m_size / metrics::listTile)
                                                        : theme.smallRadius;
    painter.drawRoundedRect(localRect(), {radius, 0, themeCorners()},
                            color(m_selected ? PasswordsColor::SelectedTile : PasswordsColor::Tile));
}

void StrengthBar::setLevel(int level, bool empty)
{
    m_level = std::clamp(level, 0, kLevels - 1);
    m_empty = empty;
    requestPaint();
}

void StrengthBar::paint(Painter& painter)
{
    const RectF rect = localRect();
    const RoundedShape shape{rect.height / 2, 0, Corners::Circular};
    painter.drawRoundedRect(rect, shape, color(PasswordsColor::CountdownTrack));
    if (m_empty)
        return;
    static constexpr PasswordsColor colors[kLevels] = {
        PasswordsColor::StrengthWeak, PasswordsColor::StrengthFair, PasswordsColor::StrengthGood,
        PasswordsColor::StrengthStrong,
    };
    const double fill = snap(rect.width * (m_level + 1) / kLevels, painter.scale());
    painter.drawRoundedRect({0, 0, fill, rect.height}, shape, color(colors[m_level]));
}

std::string strengthLevelText(int level)
{
    switch (level) {
    case 0:
        return tr("Weak");
    case 1:
        return tr("Fair");
    case 2:
        return tr("Good");
    default:
        return tr("Strong");
    }
}

} // namespace passwords::ui
