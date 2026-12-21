// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingsrows.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "base/locale.h"
#include "ui/button.h"
#include "ui/color_provider.h"
#include "ui/icon.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/scroll_bar.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>
#include <memory>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::ui {

// The Settings window's header, which pages scroll beneath.
static constexpr double kHeaderHeight = 40;
static constexpr double kDot = 8;
static constexpr double kIntroBadge = 40;

static double secondaryFontSize()
{
    return std::max(1.0, Theme::current().fontSize() - 1);
}

std::string durationText(int seconds)
{
    switch (seconds) {
    case 0:
        return tr("Never");
    case 10:
        return tr("10 seconds");
    case 30:
        return tr("30 seconds");
    case 60:
        return tr("1 minute");
    case 120:
        return tr("2 minutes");
    case 5 * 60:
        return tr("5 minutes");
    case 15 * 60:
        return tr("15 minutes");
    case 30 * 60:
        return tr("30 minutes");
    case 60 * 60:
        return tr("1 hour");
    default:
        return format(tr("{count} seconds"), {{"count", std::to_string(seconds)}});
    }
}

std::string quickUnlockLifetimeText(int minutes)
{
    switch (minutes) {
    case 0:
        return tr("Until I Log Out");
    case 60:
        return tr("1 hour");
    case 4 * 60:
        return tr("4 hours");
    case 24 * 60:
        return tr("1 day");
    case 7 * 24 * 60:
        return tr("1 week");
    default:
        return format(trn("{count} minute", "{count} minutes", minutes), {{"count", std::to_string(minutes)}});
    }
}

std::string byteSizeText(uint64_t bytes)
{
    const cutefish::base::Locale& locale = cutefish::base::Locale::system();
    if (bytes < 1000)
        return format(tr("{count} bytes"), {{"count", locale.toString(int64_t(bytes))}});
    if (bytes < 1000 * 1000)
        return format(tr("{count} KB"), {{"count", locale.toString(int64_t((bytes + 500) / 1000))}});
    return format(tr("{count} MB"), {{"count", locale.toString(double(bytes) / 1e6, 1)}});
}

void removeLater(View* card, View* row)
{
    std::shared_ptr<View> old = card->takeChild(row);
    if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
        loop->post([old] {});
}

std::string savedDateText(int64_t seconds)
{
    using cutefish::base::DateTime;
    using cutefish::base::Locale;
    return Locale::system().toString(DateTime::fromSecondsSinceEpoch(seconds), Locale::FormatType::Short);
}

Label* valueLabel(SettingRow* row, const std::string& name)
{
    auto* label = row->setControl<Label>();
    label->setName(name);
    label->setColor(ColorId::DisabledText);
    return label;
}

Badge::Badge(std::string glyph, ColorRecipe color, double size, double glyphSize)
    : m_color(std::move(color))
    , m_size(size)
    , m_glyphSize(glyphSize)
{
    m_glyph = addChild<Icon>(std::move(glyph), glyphSize);
}

void Badge::layout()
{
    const double scale = scaleOf(this);
    m_glyph->setColor(Theme::current().highlightedText);
    m_glyph->setGeometry({snap((geometry().width - m_glyphSize) / 2, scale),
                          snap((geometry().height - m_glyphSize) / 2, scale), m_glyphSize, m_glyphSize});
}

void Badge::paint(Painter& painter)
{
    const Color tint = m_color.resolve();
    // A quarter of the side, as Settings' 24 px tiles have 6.
    painter.fillRoundedRect(localRect(), m_size / 4, LinearGradient::vertical(localRect(), tint.lighter(1.15), tint),
                            themeCorners());
}

StatusRow::StatusRow(const std::string& name)
{
    setName(name + "Row");
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>();
    m_label->setElide(Label::Elide::Right);
    m_value = addChild<Label>();
    m_value->setName(name);
    m_value->setElide(Label::Elide::Right);
}

void StatusRow::setState(StatusState state, std::string text)
{
    m_state = state;
    m_value->setText(std::move(text));
    requestLayout();
    requestPaint();
}

SizeF StatusRow::sizeHint() const
{
    return {0, metrics::rowHeight};
}

void StatusRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    const double end = width - metrics::cardHorizontalPadding;
    const double baseline = rowBaseline(m_label, height, scale);
    // The value keeps its width up to half the row; the name takes the rest.
    const double room = std::max(0.0, end - metrics::cardHorizontalPadding);
    const double valueWidth = std::min(std::ceil(m_value->sizeHint().width), std::floor(room / 2));
    const double valueX = snap(end - valueWidth, scale);
    m_value->setColor(m_state == StatusState::Problem ? ColorRecipe(ColorId::DestructiveAction)
                                                      : ColorRecipe(ColorId::DisabledText));
    m_value->setGeometry({valueX, baseline - m_value->baselineOffset(), valueWidth, m_value->sizeHint().height});
    // The dot's middle on the capitals' middle.
    const double capMiddle = baseline - m_value->capHeight() / 2;
    m_dot = {snap(valueX - 6 - kDot, scale), snap(capMiddle - kDot / 2, scale), kDot, kDot};
    m_label->setColor(ColorId::Text);
    m_label->setGeometry({metrics::cardHorizontalPadding, baseline - m_label->baselineOffset(),
                          std::max(0.0, m_dot.x - metrics::rowSpacing - metrics::cardHorizontalPadding),
                          m_label->sizeHint().height});
}

void StatusRow::paint(Painter& painter)
{
    CardRow::paint(painter);
    ColorRecipe dot = PasswordsColor::StatusOff;
    switch (m_state) {
    case StatusState::Off:
        break;
    case StatusState::On:
        dot = PasswordsColor::StatusOn;
        break;
    case StatusState::Waiting:
        dot = PasswordsColor::StatusWaiting;
        break;
    case StatusState::Problem:
        dot = ColorId::DestructiveAction;
        break;
    }
    painter.drawRoundedRect(m_dot, {kDot / 2}, dot.resolve());
}

DetailRow::DetailRow(const std::string& name)
{
    setName(name + "Row");
    setLayoutHints(fillingWidth());
    m_title = addChild<Label>();
    m_title->setName(name + "Title");
    m_title->setElide(Label::Elide::Right);
    m_detail = addChild<Label>();
    m_detail->setName(name + "Detail");
    m_detail->setFontSize(secondaryFontSize());
    m_detail->setWrap(true);
    m_button = addChild<Button>();
    m_button->setName(name);
}

void DetailRow::setDetailIsPath(bool path)
{
    m_path = path;
    m_detail->setWrap(!path);
    m_detail->setElide(path ? Label::Elide::Middle : Label::Elide::None);
    requestLayout();
}

SizeF DetailRow::sizeHint() const
{
    return {0, metrics::twoLineRowHeight};
}

double DetailRow::textWidth(double width) const
{
    const bool button = m_button->isVisible();
    const double buttonWidth = button ? std::ceil(m_button->sizeHint().width) + metrics::rowSpacing : 0;
    return std::max(1.0, width - 2 * metrics::cardHorizontalPadding - buttonWidth);
}

double DetailRow::heightForWidth(double width) const
{
    const double inner = textWidth(width);
    const double detail = m_detail->text().empty() ? 0
                          : m_path                 ? std::ceil(m_detail->sizeHint().height)
                                                   : std::ceil(m_detail->heightForWidth(inner));
    const double text = std::ceil(m_title->sizeHint().height) + detail;
    return snapUp(std::max(detail > 0 ? metrics::twoLineRowHeight : metrics::rowHeight,
                           text + 2 * metrics::cardVerticalPadding),
                  scaleOf(this));
}

void DetailRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    if (m_button->isVisible()) {
        const SizeF size = m_button->sizeHint();
        const double buttonWidth = std::ceil(size.width);
        m_button->setGeometry({snap(width - metrics::cardHorizontalPadding - buttonWidth, scale),
                               snap((height - size.height) / 2, scale), buttonWidth, size.height});
    }
    const double inner = textWidth(width);
    m_title->setColor(ColorId::Text);
    m_detail->setColor(ColorId::DisabledText);
    if (m_detail->text().empty()) {
        const double baseline = rowBaseline(m_title, height, scale);
        m_title->setGeometry({metrics::cardHorizontalPadding, baseline - m_title->baselineOffset(), inner,
                              m_title->sizeHint().height});
        m_detail->setGeometry({});
        return;
    }
    const double titleHeight = std::ceil(m_title->sizeHint().height);
    const double detailHeight = m_path ? std::ceil(m_detail->sizeHint().height)
                                       : std::ceil(m_detail->heightForWidth(inner));
    const double top = snap((height - titleHeight - detailHeight) / 2, scale);
    m_title->setGeometry({metrics::cardHorizontalPadding, top, inner, titleHeight});
    m_detail->setGeometry({metrics::cardHorizontalPadding, top + titleHeight, inner, detailHeight});
}

PageIntro::PageIntro(const std::string& name, std::string glyph, ColorRecipe color)
{
    setName(name);
    setLayoutHints(fillingWidth());
    m_badge = addChild<Badge>(std::move(glyph), std::move(color), kIntroBadge, 24);
    m_title = addChild<Label>();
    m_title->setName(name + ":title");
    m_title->setWeight(600);
    m_title->setFontSize(Theme::current().fontSize() + 2);
    m_title->setElide(Label::Elide::Right);
    m_text = addChild<Label>();
    m_text->setName(name + ":text");
    m_text->setWrap(true);
    m_text->setFontSize(secondaryFontSize());
}

double PageIntro::textWidth(double width) const
{
    return std::max(1.0, width - 2 * metrics::cardHorizontalPadding - kIntroBadge - metrics::rowSpacing);
}

SizeF PageIntro::sizeHint() const
{
    return {0, heightForWidth(400)};
}

double PageIntro::heightForWidth(double width) const
{
    const double text = std::ceil(m_title->sizeHint().height) + 2 + std::ceil(m_text->heightForWidth(textWidth(width)));
    return snapUp(std::max(kIntroBadge, text) + 2 * metrics::cardHorizontalPadding, scaleOf(this));
}

void PageIntro::layout()
{
    const double scale = scaleOf(this);
    const double padding = metrics::cardHorizontalPadding;
    m_badge->setGeometry({padding, padding, kIntroBadge, kIntroBadge});
    const double x = padding + kIntroBadge + metrics::rowSpacing;
    const double inner = textWidth(geometry().width);
    const double titleHeight = std::ceil(m_title->sizeHint().height);
    const double textHeight = std::ceil(m_text->heightForWidth(inner));
    // A short text centred on the badge; a long one from the top.
    const double total = titleHeight + 2 + textHeight;
    const double top = snap(padding + std::max(0.0, (kIntroBadge - total) / 2), scale);
    m_title->setColor(ColorId::Text);
    m_text->setColor(ColorId::DisabledText);
    m_title->setGeometry({x, top, inner, titleHeight});
    m_text->setGeometry({x, top + titleHeight + 2, inner, textHeight});
}

void PageIntro::paint(Painter& painter)
{
    const Theme& theme = Theme::current();
    painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, theme.secondBackground);
}

// A note sits close under the card it is about, a section's label close
// over its card; anything else stands a section apart.
static double gapBefore(const View* previous, const View* view)
{
    if (dynamic_cast<const SectionLabel*>(previous))
        return metrics::sectionLabelSpacing;
    if (dynamic_cast<const Footnote*>(view) || dynamic_cast<const LinkLabel*>(view)) {
        if (dynamic_cast<const Footnote*>(previous) || dynamic_cast<const LinkLabel*>(previous))
            return 6;
        return metrics::sectionLabelSpacing;
    }
    return metrics::sectionSpacing;
}

static const Margins& pageMargins()
{
    static const Margins margins{metrics::pagePadding, kHeaderHeight + metrics::pageTopMargin, metrics::pagePadding,
                                 metrics::pagePadding};
    return margins;
}

SizeF PageColumn::sizeHint() const
{
    return {0, heightForWidth(480)};
}

double PageColumn::heightForWidth(double width) const
{
    const Margins& margins = pageMargins();
    const double inner = std::max(1.0, width - margins.horizontal());
    double height = margins.vertical();
    const View* previous = nullptr;
    for (const auto& child : children()) {
        if (!child->isVisible())
            continue;
        height += (previous ? gapBefore(previous, child.get()) : 0) + snapUp(child->heightForWidth(inner), scaleOf(this));
        previous = child.get();
    }
    return height;
}

void PageColumn::layout()
{
    const Margins& margins = pageMargins();
    const double scale = scaleOf(this);
    const double width = std::max(0.0, geometry().width - margins.horizontal());
    double y = margins.top;
    const View* previous = nullptr;
    for (const auto& child : children()) {
        if (!child->isVisible())
            continue;
        y += previous ? gapBefore(previous, child.get()) : 0;
        previous = child.get();
        const double height = snapUp(child->heightForWidth(width), scale);
        if (dynamic_cast<LinkLabel*>(child.get())) {
            // Lined up with the notes' text, and only as wide as its own.
            child->setGeometry({margins.left + metrics::cardHorizontalPadding, snap(y, scale),
                                std::ceil(child->sizeHint().width), height});
        } else {
            child->setGeometry({margins.left, snap(y, scale), width, height});
        }
        y += height;
    }
}

SettingsPage::SettingsPage(SettingsContext& context, const std::string& name)
    : m_context(context)
{
    setName(name);
    m_column = setContent<PageColumn>();
    m_column->setName(name + ":content");
    setVerticalBarPadding(kHeaderHeight + ScrollBar::inset, ScrollBar::inset);
    setBottomCornerRadius(Theme::current().windowRadius);
}

void SettingsPage::relayout()
{
    m_column->requestLayout();
    for (const auto& child : m_column->children())
        child->requestLayout();
    requestLayout();
}

// Opaque: only the sidebar shows the window's frosted backdrop.
void SettingsPage::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
