// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/detailrows.h"

#include "ui/entrydetaildata.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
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

double glyphInset()
{
    return (metrics::glyphButton - metrics::rowGlyph) / 2;
}

double placeTrailing(const std::vector<View*>& buttons, double width, double height, double scale)
{
    double right = width - metrics::cardHorizontalPadding + glyphInset();
    const double top = snap((height - metrics::glyphButton) / 2, scale);
    for (View* button : buttons) {
        right -= metrics::glyphButton;
        button->setGeometry({right, top, metrics::glyphButton, metrics::glyphButton});
    }
    return right + glyphInset();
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

// A name at the start and a value at the end of a one-line row: the name
// keeps its width up to half the row, the value takes what is left.
static void placeNameAndValue(Label* name, Label* value, double height, double end, double scale)
{
    const double x = metrics::cardHorizontalPadding;
    const double room = std::max(0.0, end - x);
    const double nameWidth = std::min(std::ceil(name->sizeHint().width), std::floor(room / 2));
    const double baseline = snap(height / 2 + name->capHeight() / 2, scale);
    name->setGeometry({x, baseline - name->baselineOffset(), nameWidth, name->sizeHint().height});
    const double valueX = x + nameWidth + metrics::rowSpacing;
    value->setGeometry({valueX, baseline - value->baselineOffset(), std::max(0.0, end - valueX),
                        value->sizeHint().height});
}

static void paintPressed(Painter& painter, const View& row)
{
    // Inside the card's padding, so its corners stay clear of the card's.
    const double inset = metrics::cardHorizontalPadding / 2;
    const RectF rect = row.localRect().adjusted(inset, 2, -inset, -2);
    painter.drawRoundedRect(rect, {Theme::current().smallRadius, 0, themeCorners()}, color(ColorId::ItemPressed));
}

FieldRow::FieldRow(std::string name, std::string label, std::string value, bool isProtected)
    : m_key(std::move(name))
    , m_value(std::move(value))
    , m_protected(isProtected)
{
    setName("detail:field:" + m_key);
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setName("detail:label:" + m_key);
    m_label->setElide(Label::Elide::Right);
    m_valueLabel = addChild<Label>();
    m_valueLabel->setName("detail:value:" + m_key);
    m_valueLabel->setElide(Label::Elide::Right);
    m_valueLabel->setTextAlignment(Label::TextAlignment::Right);
    updateValue();
}

void FieldRow::setRevealed(bool revealed)
{
    if (!m_protected || revealed == m_revealed)
        return;
    m_revealed = revealed;
    updateValue();
}

std::string FieldRow::shownValue() const
{
    return m_valueLabel->text();
}

void FieldRow::updateValue()
{
    const bool shown = !m_protected || m_revealed;
    if (shown) {
        m_valueLabel->setText(m_value);
    } else {
        std::string dots;
        for (int i = 0; i < kMaskLength; ++i)
            dots += kMaskCharacter;
        m_valueLabel->setText(dots);
    }
    m_valueLabel->setFontFamily(m_protected && shown ? monospaceFamily() : std::string());
    requestLayout();
}

SizeF FieldRow::sizeHint() const
{
    return {0, metrics::rowHeight};
}

double FieldRow::heightForWidth(double) const
{
    return metrics::rowHeight;
}

void FieldRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    m_label->setColor(ColorId::Text);
    m_valueLabel->setColor(ColorId::DisabledText);
    placeNameAndValue(m_label, m_valueLabel, geometry().height, width - metrics::cardHorizontalPadding, scale);
}

void FieldRow::paint(Painter& painter)
{
    if (m_pressed)
        paintPressed(painter, *this);
    CardRow::paint(painter);
}

void FieldRow::pointerPress(const PointerEvent& event)
{
    if (event.button != MouseButton::Left)
        return;
    m_pressed = true;
    requestPaint();
}

void FieldRow::pointerRelease(const PointerEvent& event)
{
    if (!m_pressed)
        return;
    m_pressed = false;
    requestPaint();
    if (localRect().contains(event.position) && onClicked)
        onClicked(mapToWindow(event.position));
}

InfoRow::InfoRow(std::string name, std::string label, std::string value)
{
    setName("detail:info:" + name);
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setElide(Label::Elide::Right);
    m_value = addChild<Label>(std::move(value));
    m_value->setName("detail:info:" + name + ":value");
    m_value->setElide(Label::Elide::Right);
    m_value->setTextAlignment(Label::TextAlignment::Right);
}

SizeF InfoRow::sizeHint() const
{
    return {0, metrics::rowHeight};
}

void InfoRow::layout()
{
    const double width = geometry().width;
    m_label->setColor(ColorId::Text);
    m_value->setColor(ColorId::DisabledText);
    placeNameAndValue(m_label, m_value, geometry().height, width - metrics::cardHorizontalPadding,
                      scaleOf(this));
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
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setElide(Label::Elide::Right);
    m_code = addChild<Label>();
    m_code->setName("detail:value:otp");
    m_code->setFontFeatures({{"tnum", 1}});
    m_code->setElide(Label::Elide::Right);
    m_code->setTextAlignment(Label::TextAlignment::Right);
    m_ring = addChild<CountdownRing>();
    m_ring->setName("detail:countdown");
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
    return {0, metrics::rowHeight};
}

void CodeRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    const double ring = metrics::countdown;
    const double ringX = snap(width - metrics::cardHorizontalPadding - ring, scale);
    m_ring->setGeometry({ringX, snap((height - ring) / 2, scale), ring, ring});
    m_label->setColor(ColorId::Text);
    m_code->setColor(ColorId::DisabledText);
    placeNameAndValue(m_label, m_code, height, ringX - Theme::current().mediumSpacing, scale);
}

void CodeRow::paint(Painter& painter)
{
    if (m_pressed)
        paintPressed(painter, *this);
    CardRow::paint(painter);
}

void CodeRow::pointerPress(const PointerEvent& event)
{
    if (event.button != MouseButton::Left)
        return;
    m_pressed = true;
    requestPaint();
}

void CodeRow::pointerRelease(const PointerEvent& event)
{
    if (!m_pressed)
        return;
    m_pressed = false;
    requestPaint();
    if (localRect().contains(event.position) && onCopy)
        onCopy();
}

RecommendationCard::RecommendationCard(std::string heading, std::string text, std::string action)
{
    setName("detail:recommendation");
    setLayoutHints(fillingWidth());
    auto* glyph = addChild<Icon>("warning", 24);
    glyph->setColor(ColorId::DestructiveAction);
    m_glyph = glyph;
    m_heading = addChild<Label>(std::move(heading));
    m_heading->setName("detail:recommendation:heading");
    m_heading->setFontSize(metrics::listTitleSize);
    m_heading->setWeight(700);
    m_heading->setWrap(true);
    m_heading->setTextAlignment(Label::TextAlignment::Center);
    m_text = addChild<Label>(std::move(text));
    m_text->setName("detail:recommendation:text");
    m_text->setWrap(true);
    m_text->setWrapAnywhere(false);
    m_text->setTextAlignment(Label::TextAlignment::Center);
    auto* button = addChild<Button>(std::move(action));
    button->setName("detail:changePassword");
    button->onClicked = [this] {
        if (onAction)
            onAction();
    };
    m_button = button;
}

void RecommendationCard::setSecondaryAction(std::string text, std::function<void()> action)
{
    if (!m_secondary) {
        m_secondary = addChild<LinkLabel>();
        m_secondary->setName("detail:hideRecommendation");
    }
    m_secondary->setText(std::move(text));
    m_secondary->onClicked = std::move(action);
    requestLayout();
}

SizeF RecommendationCard::sizeHint() const
{
    return {0, heightForWidth(0)};
}

double RecommendationCard::heightForWidth(double width) const
{
    const double inner = std::max(1.0, width - 2 * metrics::cardHorizontalPadding);
    const double spacing = Theme::current().mediumSpacing;
    return 2 * metrics::cardVerticalPadding + 24 + spacing + std::ceil(m_heading->heightForWidth(inner)) + spacing / 2
           + std::ceil(m_text->heightForWidth(inner)) + spacing * 1.5 + std::ceil(m_button->sizeHint().height)
           + (m_secondary ? spacing + std::ceil(m_secondary->sizeHint().height) : 0);
}

void RecommendationCard::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double inner = std::max(0.0, width - 2 * metrics::cardHorizontalPadding);
    const double spacing = Theme::current().mediumSpacing;
    const double x = metrics::cardHorizontalPadding;
    double y = metrics::cardVerticalPadding;
    m_glyph->setGeometry({snap((width - 24) / 2, scale), y, 24, 24});
    y += 24 + spacing;
    const double headingHeight = std::ceil(m_heading->heightForWidth(inner));
    m_heading->setColor(ColorId::Text);
    m_heading->setGeometry({x, y, inner, headingHeight});
    y += headingHeight + spacing / 2;
    const double textHeight = std::ceil(m_text->heightForWidth(inner));
    m_text->setColor(ColorId::Text);
    m_text->setGeometry({x, y, inner, textHeight});
    y += textHeight + spacing * 1.5;
    const SizeF button = m_button->sizeHint();
    const double buttonWidth = std::min(inner, std::ceil(button.width));
    m_button->setGeometry({snap((width - buttonWidth) / 2, scale), snap(y, scale), buttonWidth, std::ceil(button.height)});
    if (m_secondary) {
        y += std::ceil(button.height) + spacing;
        const SizeF link = m_secondary->sizeHint();
        const double linkWidth = std::min(inner, std::ceil(link.width));
        m_secondary->setGeometry({snap((width - linkWidth) / 2, scale), snap(y, scale), linkWidth, std::ceil(link.height)});
    }
}

void RecommendationCard::paint(Painter& painter)
{
    const Theme& theme = Theme::current();
    painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, color(PasswordsColor::RecommendationBackground));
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

AppAccessRow::AppAccessRow(size_t index, std::string name, std::string detail, bool readOnly)
{
    const std::string id = "detail:app:" + std::to_string(index);
    setName(id);
    setLayoutHints(fillingWidth());
    m_name = addChild<Label>(std::move(name));
    m_name->setElide(Label::Elide::Right);
    m_detail = addChild<Label>(std::move(detail));
    m_detail->setElide(Label::Elide::Middle);
    m_detail->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
    m_detail->setVisible(!m_detail->text().empty());
    m_readOnly = addChild<Label>(tr("Read only"));
    m_readOnly->setName(id + ":readOnly");
    m_readOnly->setElide(Label::Elide::None);
    m_readOnly->setVisible(readOnly);
    m_remove = addChild<GlyphButton>("remove");
    m_remove->setName(id + ":remove");
    m_remove->setColor(ColorId::DestructiveAction);
    m_remove->setToolTip(tr("Remove Access"));
    m_remove->onClicked = [this] {
        if (onRemove)
            onRemove();
    };
}

SizeF AppAccessRow::sizeHint() const
{
    return {0, m_detail->isVisible() ? metrics::twoLineRowHeight : metrics::rowHeight};
}

void AppAccessRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    const double removeStart = placeTrailing({m_remove}, width, height, scale);
    const double x = metrics::cardHorizontalPadding;
    double textEnd = removeStart - metrics::rowSpacing;
    const double nameHeight = std::ceil(m_name->sizeHint().height);
    const double detailHeight = m_detail->isVisible() ? std::ceil(m_detail->sizeHint().height) : 0;
    const double top = snap((height - nameHeight - detailHeight) / 2, scale);
    if (m_readOnly->isVisible()) {
        const SizeF size = m_readOnly->sizeHint();
        const double readOnlyWidth = std::ceil(size.width);
        textEnd -= readOnlyWidth;
        const double baseline = top + m_name->baselineOffset();
        m_readOnly->setGeometry({textEnd, baseline - m_readOnly->baselineOffset(), readOnlyWidth, size.height});
        textEnd -= metrics::rowSpacing;
    }
    const double textWidth = std::max(0.0, textEnd - x);
    m_name->setColor(ColorId::Text);
    m_detail->setColor(ColorId::DisabledText);
    m_readOnly->setColor(ColorId::DisabledText);
    m_name->setGeometry({x, top, textWidth, nameHeight});
    m_detail->setGeometry({x, top + nameHeight, std::max(0.0, removeStart - metrics::rowSpacing - x), detailHeight});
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
