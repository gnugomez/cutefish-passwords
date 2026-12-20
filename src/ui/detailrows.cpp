// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/detailrows.h"

#include "ui/entrydetaildata.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/icon.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/path.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

// What a hidden value shows, whatever its length.
static constexpr int kMaskLength = 10;
static constexpr const char* kMaskCharacter = "•";

// The glyph inside a button's box is this far from the box's edge.
static double glyphInset()
{
    return (metrics::glyphButton - metrics::rowGlyph) / 2;
}

static double secondaryFontSize()
{
    return std::max(1.0, Theme::current().fontSize() - 1);
}

static std::string fixedFamily()
{
    const std::string& family = Theme::current().fixedFontFamily;
    return family.empty() ? std::string("monospace") : family;
}

// Places the buttons from the row's end leftwards, each glyph's drawing,
// not its box, ending at the card's padding; returns where the first one
// starts.
static double placeTrailing(const std::vector<View*>& buttons, double width, double height, double scale)
{
    double right = width - metrics::cardHorizontalPadding + glyphInset();
    const double top = snap((height - metrics::glyphButton) / 2, scale);
    for (View* button : buttons) {
        right -= metrics::glyphButton;
        button->setGeometry({right, top, metrics::glyphButton, metrics::glyphButton});
    }
    return right + glyphInset();
}

// Two lines of text centred in the row, each on a device pixel.
static void placeTwoLines(Label* first, Label* second, double x, double width, double height, double scale)
{
    const double firstHeight = std::ceil(first->sizeHint().height);
    const double secondHeight = std::ceil(second->sizeHint().height);
    const double top = snap((height - firstHeight - secondHeight) / 2, scale);
    first->setGeometry({x, top, width, firstHeight});
    second->setGeometry({x, top + firstHeight, width, secondHeight});
}

void CardRow::setSeparatorVisible(bool visible)
{
    if (visible == m_separatorVisible)
        return;
    m_separatorVisible = visible;
    requestPaint();
}

void CardRow::paint(Painter& painter)
{
    if (!m_separatorVisible)
        return;
    const double pixel = 1 / painter.scale();
    painter.drawHorizontalLine(metrics::cardHorizontalPadding, geometry().height - pixel,
                               std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding),
                               color(ColorId::Separator));
}

FieldRow::FieldRow(std::string name, std::string label, std::string value, bool isProtected)
    : m_key(std::move(name))
    , m_value(std::move(value))
    , m_protected(isProtected)
{
    setName("detail:field:" + m_key);
    setTracksHover(true);
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setName("detail:label:" + m_key);
    m_label->setFontSize(secondaryFontSize());
    m_label->setColor(ColorId::DisabledText);
    m_label->setElide(Label::Elide::Right);
    m_valueLabel = addChild<Label>();
    m_valueLabel->setName("detail:value:" + m_key);
    m_valueLabel->setElide(Label::Elide::Right);
    if (m_protected) {
        m_reveal = addChild<GlyphButton>("reveal");
        m_reveal->setName("detail:reveal:" + m_key);
        m_reveal->onClicked = [this] {
            setRevealed(!m_revealed);
            if (onRevealToggled)
                onRevealToggled(m_revealed);
        };
    }
    m_copy = addChild<GlyphButton>("copy");
    m_copy->setName("detail:copy:" + m_key);
    m_copy->setVisible(false);
    m_copy->onClicked = [this] {
        if (onCopy)
            onCopy();
    };
    updateValue();
}

void FieldRow::setRevealed(bool revealed)
{
    if (!m_protected || revealed == m_revealed)
        return;
    m_revealed = revealed;
    updateValue();
}

void FieldRow::setOpenable(bool openable)
{
    if (openable == (m_open != nullptr))
        return;
    if (openable) {
        m_open = addChild<GlyphButton>("open-link");
        m_open->setName("detail:open:" + m_key);
        m_open->onClicked = [this] {
            if (onOpen)
                onOpen();
        };
    } else {
        std::unique_ptr<View> gone = takeChild(m_open);
        m_open = nullptr;
    }
    requestLayout();
}

std::string FieldRow::shownValue() const
{
    return m_valueLabel->text();
}

void FieldRow::updateValue()
{
    const bool masked = m_protected && !m_revealed;
    if (masked) {
        std::string dots;
        for (int i = 0; i < kMaskLength; ++i)
            dots += kMaskCharacter;
        m_valueLabel->setText(dots);
    } else {
        m_valueLabel->setText(m_value);
    }
    m_valueLabel->setFontFamily(m_protected && m_revealed ? fixedFamily() : std::string());
    if (m_reveal) {
        m_reveal->setGlyph(m_revealed ? "conceal" : "reveal");
        m_reveal->setToolTip(m_revealed ? tr("Hide") : tr("Show"));
    }
    requestLayout();
}

SizeF FieldRow::sizeHint() const
{
    return {0, metrics::twoLineRowHeight};
}

double FieldRow::heightForWidth(double) const
{
    return metrics::twoLineRowHeight;
}

void FieldRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    std::vector<View*> trailing{m_copy};
    if (m_open)
        trailing.push_back(m_open);
    if (m_reveal)
        trailing.push_back(m_reveal);
    const double end = placeTrailing(trailing, width, height, scale) - metrics::rowSpacing;
    const double x = metrics::cardHorizontalPadding;
    m_valueLabel->setColor(ColorId::Text);
    placeTwoLines(m_label, m_valueLabel, x, std::max(0.0, end - x), height, scale);
}

void FieldRow::hoverChanged()
{
    m_copy->setVisible(isHovered());
}

void CountdownRing::setFraction(double fraction)
{
    fraction = std::clamp(fraction, 0.0, 1.0);
    if (fraction == m_fraction)
        return;
    m_fraction = fraction;
    requestPaint();
}

SizeF CountdownRing::sizeHint() const
{
    return {metrics::countdown, metrics::countdown};
}

void CountdownRing::paint(Painter& painter)
{
    // Two strokes of a 14 pixel circle, repainted only when the caller hands
    // in the time left.
    const double stroke = 2;
    const RectF rect = localRect().adjusted(stroke / 2, stroke / 2, -stroke / 2, -stroke / 2);
    Path track;
    track.addEllipse(rect);
    painter.strokePath(track, color(PasswordsColor::CountdownTrack), stroke);
    if (m_fraction <= 0)
        return;
    Path left;
    left.arcTo(rect, 90, -360 * m_fraction);
    painter.strokePath(left, color(ColorId::Highlight), stroke, m_fraction >= 1 ? LineCap::Butt : LineCap::Round);
}

CodeRow::CodeRow(std::string label)
{
    setName("detail:field:otp");
    setTracksHover(true);
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setFontSize(secondaryFontSize());
    m_label->setColor(ColorId::DisabledText);
    m_label->setElide(Label::Elide::Right);
    m_code = addChild<Label>();
    m_code->setName("detail:value:otp");
    m_code->setFontFeatures({{"tnum", 1}});
    m_code->setElide(Label::Elide::Right);
    m_ring = addChild<CountdownRing>();
    m_ring->setName("detail:countdown");
    m_copy = addChild<GlyphButton>("copy");
    m_copy->setName("detail:copy:otp");
    m_copy->setVisible(false);
    m_copy->onClicked = [this] {
        if (onCopy)
            onCopy();
    };
}

void CodeRow::setCode(const std::string& code, double fractionRemaining)
{
    const std::string grouped = code.empty() ? std::string("–") : groupedCode(code);
    if (grouped != m_code->text()) {
        m_code->setText(grouped);
        requestLayout();
    }
    m_ring->setFraction(code.empty() ? 0 : fractionRemaining);
}

std::string CodeRow::shownCode() const
{
    return m_code->text();
}

SizeF CodeRow::sizeHint() const
{
    return {0, metrics::twoLineRowHeight};
}

void CodeRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    const double copyStart = placeTrailing({m_copy}, width, height, scale);
    const double ring = metrics::countdown;
    // In the slot a reveal button takes in the rows above, so the column of
    // controls stays straight.
    const double slot = copyStart - glyphInset() - metrics::glyphButton;
    const double ringX = snap(slot + (metrics::glyphButton - ring) / 2, scale);
    m_ring->setGeometry({ringX, snap((height - ring) / 2, scale), ring, ring});
    const double x = metrics::cardHorizontalPadding;
    placeTwoLines(m_label, m_code, x, std::max(0.0, ringX - metrics::rowSpacing - x), height, scale);
}

void CodeRow::hoverChanged()
{
    m_copy->setVisible(isHovered());
}

AttachmentRow::AttachmentRow(std::string name, std::string size)
{
    setName("detail:attachment:" + name);
    setTracksHover(true);
    setLayoutHints(fillingWidth());
    auto* glyph = addChild<Icon>("attachment", metrics::rowGlyph);
    glyph->setColor(ColorId::DisabledText);
    m_glyph = glyph;
    m_name = addChild<Label>(name);
    m_name->setElide(Label::Elide::Middle);
    m_size = addChild<Label>(std::move(size));
    m_size->setColor(ColorId::DisabledText);
    m_size->setElide(Label::Elide::None);
    m_save = addChild<GlyphButton>("save");
    m_save->setName("detail:save:" + name);
    m_save->setToolTip(tr("Save"));
    m_save->setVisible(false);
    m_save->onClicked = [this] {
        if (onSave)
            onSave();
    };
}

SizeF AttachmentRow::sizeHint() const
{
    return {0, metrics::rowHeight};
}

void AttachmentRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    const double saveStart = placeTrailing({m_save}, width, height, scale);
    const double glyph = metrics::rowGlyph;
    double x = metrics::cardHorizontalPadding;
    m_glyph->setGeometry({x, snap((height - glyph) / 2, scale), glyph, glyph});
    x += glyph + Theme::current().mediumSpacing;
    const SizeF size = m_size->sizeHint();
    const double sizeWidth = std::ceil(size.width);
    const double sizeX = saveStart - metrics::rowSpacing - sizeWidth;
    const double baseline = snap(height / 2 + m_name->capHeight() / 2, scale);
    m_size->setGeometry({sizeX, baseline - m_size->baselineOffset(), sizeWidth, size.height});
    m_name->setGeometry({x, baseline - m_name->baselineOffset(), std::max(0.0, sizeX - metrics::rowSpacing - x),
                         m_name->sizeHint().height});
}

void AttachmentRow::hoverChanged()
{
    m_save->setVisible(isHovered());
}

NotesCard::NotesCard(std::string notes)
{
    setName("detail:notes");
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(notes));
    m_label->setName("detail:notes:text");
    m_label->setWrap(true);
    m_label->setWrapAnywhere(false);
}

SizeF NotesCard::sizeHint() const
{
    return {0, heightForWidth(0)};
}

double NotesCard::heightForWidth(double width) const
{
    const double inner = std::max(1.0, width - 2 * metrics::cardHorizontalPadding);
    return std::ceil(m_label->heightForWidth(inner)) + 2 * metrics::cardVerticalPadding;
}

void NotesCard::layout()
{
    const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
    m_label->setGeometry({metrics::cardHorizontalPadding, metrics::cardVerticalPadding, inner,
                          std::ceil(m_label->heightForWidth(inner))});
}

void NotesCard::paint(Painter& painter)
{
    const Theme& theme = Theme::current();
    painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, theme.secondBackground);
}

} // namespace passwords::ui
