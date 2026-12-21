// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/formrows.h"

#include "ui/style.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/icon.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/menu.h"
#include "ui/painter.h"
#include "ui/row_combo_box.h"
#include "ui/switch.h"
#include "ui/text_area.h"
#include "ui/text_field.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

// The names' column takes at most this part of the card.
static constexpr double kLabelShare = 0.4;
// A custom field's name gets this much room, its text being the user's.
static constexpr double kCustomKeyWidth = 112;

double rowBaseline(const Label* label, double height, double scale)
{
    return snap(height / 2 + label->capHeight() / 2, scale);
}

// The field's text on the baseline.
static void placeField(TextField* field, double x, double width, double baseline, double scale)
{
    const double height = std::ceil(field->sizeHint().height);
    field->setGeometry({x, 0, std::max(0.0, width), height});
    field->setGeometry({x, snap(baseline - field->baseline(), scale), std::max(0.0, width), height});
}

template<typename Field = TextField>
static Field* addFramelessField(View* parent, std::string text)
{
    auto* field = parent->addChild<Field>(std::move(text));
    field->setFrameVisible(false);
    field->setTextMargins(0, 0);
    return field;
}

SecretField::SecretField(std::string text)
    : TextField(std::move(text))
{
}

SecretField::~SecretField() = default;

void SecretField::setSecret(bool secret)
{
    m_secret = secret;
    // The toolkit's copy, cut, paste, menu and primary selection, all of
    // which would pass the text by the clipboard guard.
    setClipboardEnabled(!secret);
    setContextMenuEnabled(!secret);
}

void SecretField::setMasked(bool masked)
{
    setEchoMode(masked ? EchoMode::Password : EchoMode::Normal);
    setFontFamily(masked ? std::string() : monospaceFamily());
}

bool SecretField::copySecret()
{
    if (isMasked() || !hasSelection())
        return false;
    if (onCopy)
        onCopy(selectedText());
    return true;
}

void SecretField::cutSecret()
{
    if (isReadOnly() || !copySecret())
        return;
    // The toolkit's own deletion of the selection, undoable as a cut is.
    KeyEvent erase;
    erase.key = key::BackSpace;
    TextField::keyPress(erase);
}

void SecretField::pasteText()
{
    // Pasting passes nothing out: the toolkit's own, let through once.
    setClipboardEnabled(true);
    paste();
    setClipboardEnabled(false);
}

bool SecretField::keyPress(const KeyEvent& event)
{
    const bool control = (event.modifiers & ControlModifier) && !(event.modifiers & (AltModifier | SuperModifier));
    if (m_secret && control) {
        switch (event.key) {
        case key::letter('c'):
            copySecret();
            return true;
        case key::letter('x'):
            cutSecret();
            return true;
        case key::letter('v'):
            pasteText();
            return true;
        default:
            break;
        }
    }
    return TextField::keyPress(event);
}

void SecretField::pointerPress(const PointerEvent& event)
{
    if (m_secret && event.button == MouseButton::Right) {
        showMenu(event.position);
        return;
    }
    TextField::pointerPress(event);
}

void SecretField::showMenu(PointF position)
{
    // The toolkit's text menu, with Copy and Cut by the guard.
    const bool selection = hasSelection() && !isMasked();
    const bool editable = !isReadOnly();
    m_menu = std::make_unique<Menu>();
    if (editable)
        m_menu->setItemEnabled(m_menu->addItem(tr("Cut"), [this] { cutSecret(); }), selection);
    m_menu->setItemEnabled(m_menu->addItem(tr("Copy"), [this] { copySecret(); }), selection);
    if (editable)
        m_menu->addItem(tr("Paste"), [this] { pasteText(); });
    m_menu->addSeparator();
    m_menu->setItemEnabled(m_menu->addItem(tr("Select All"), [this] { selectAll(); }), !text().empty());
    m_menu->popup(window(), mapToWindow(position));
}

double FormCard::naturalLabelWidth() const
{
    double natural = 0;
    for (const auto& child : children()) {
        if (const auto* row = dynamic_cast<const FormRow*>(child.get()); row && row->isVisible())
            natural = std::max(natural, row->naturalLabelWidth());
    }
    return natural;
}

void FormCard::setMinimumLabelWidth(double width)
{
    if (width == m_minimumLabelWidth)
        return;
    m_minimumLabelWidth = width;
    for (const auto& child : children())
        child->requestLayout();
}

double FormCard::labelWidth(double width) const
{
    const double natural = std::max(naturalLabelWidth(), m_minimumLabelWidth);
    const double inner = std::max(0.0, width - 2 * metrics::cardHorizontalPadding);
    return std::min(std::ceil(natural), std::floor(inner * kLabelShare));
}

FormRow::FormRow(std::string label)
{
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setColor(ColorId::DisabledText);
    m_label->setElide(Label::Elide::Right);
}

void FormRow::setProblem(bool problem)
{
    if (problem == m_problem)
        return;
    m_problem = problem;
    requestLayout();
}

double FormRow::naturalLabelWidth() const
{
    return m_label->sizeHint().width;
}

SizeF FormRow::sizeHint() const
{
    return {0, metrics::rowHeight};
}

double FormRow::columnWidth() const
{
    if (const auto* card = dynamic_cast<const FormCard*>(parent()))
        return card->labelWidth(geometry().width);
    return std::ceil(naturalLabelWidth());
}

void FormRow::layout()
{
    const double scale = scaleOf(this);
    const double column = columnWidth();
    m_baseline = rowBaseline(m_label, geometry().height, scale);
    m_label->setColor(m_problem ? ColorRecipe(ColorId::DestructiveAction) : ColorRecipe(ColorId::DisabledText));
    m_label->setGeometry({metrics::cardHorizontalPadding, m_baseline - m_label->baselineOffset(), column,
                          m_label->sizeHint().height});
    m_contentStart = metrics::cardHorizontalPadding + column + metrics::rowSpacing;
}

TextFormRow::TextFormRow(std::string label, std::string text)
    : FormRow(std::move(label))
{
    m_field = addFramelessField<SecretField>(this, std::move(text));
}

TextFormRow* addPasswordRow(FormCard* card, const std::string& name)
{
    auto* row = card->addChild<TextFormRow>(std::string());
    row->field()->setName(name);
    row->field()->setEchoMode(TextField::EchoMode::Password);
    row->field()->setInputPurpose(TextPurpose::Password);
    row->field()->setSecret(true);
    return row;
}

GlyphButton* TextFormRow::addTrailing(std::string glyph)
{
    GlyphButton* button = addChild<GlyphButton>(std::move(glyph));
    m_trailing.push_back(button);
    requestLayout();
    return button;
}

void TextFormRow::layout()
{
    FormRow::layout();
    const double scale = scaleOf(this);
    const double width = geometry().width;
    std::vector<View*> shown;
    for (GlyphButton* button : m_trailing) {
        if (button->isVisible())
            shown.push_back(button);
    }
    const double end = shown.empty() ? width - metrics::cardHorizontalPadding
                                     : placeTrailing(shown, width, geometry().height, scale) - metrics::rowSpacing;
    placeField(m_field, contentStart(), end - contentStart(), baseline(), scale);
}

void TextFormRow::pointerPress(const PointerEvent& event)
{
    if (event.button == MouseButton::Left)
        m_field->setFocus(FocusReason::Mouse);
}

CustomFieldRow::CustomFieldRow(std::string key, std::string value, bool isProtected)
    : FormRow({})
    , m_protected(isProtected)
{
    label()->setVisible(false);
    m_key = addFramelessField(this, std::move(key));
    m_key->setTextColor(ColorId::DisabledText);
    m_value = addFramelessField<SecretField>(this, std::move(value));
    m_protect = addChild<GlyphButton>("protect");
    m_reveal = addChild<GlyphButton>("reveal");
    m_reveal->onClicked = [this] { setRevealed(!m_revealed); };
    m_remove = addChild<GlyphButton>("remove");
    m_remove->setColor(ColorId::DestructiveAction);
    m_remove->setToolTip(tr("Remove Field"));
    m_key->onTextEdited = [this] {
        if (onChanged)
            onChanged();
    };
    m_value->onTextEdited = [this] {
        if (onChanged)
            onChanged();
    };
    m_protect->onClicked = [this] {
        setProtected(!m_protected);
        if (onChanged)
            onChanged();
    };
    m_remove->onClicked = [this] {
        if (onRemove)
            onRemove();
    };
    updateProtect();
}

void CustomFieldRow::setProtected(bool isProtected)
{
    if (isProtected == m_protected)
        return;
    m_protected = isProtected;
    m_revealed = false;
    updateProtect();
}

void CustomFieldRow::setRevealed(bool revealed)
{
    if (!m_protected || revealed == m_revealed)
        return;
    m_revealed = revealed;
    updateProtect();
}

void CustomFieldRow::updateProtect()
{
    m_protect->setGlyph(m_protected ? "protect" : "unprotect");
    m_protect->setColor(m_protected ? ColorRecipe(ColorId::Highlight) : ColorRecipe(ColorId::DisabledText));
    m_protect->setToolTip(m_protected ? tr("Protected") : tr("Not Protected"));
    m_value->setSecret(m_protected);
    m_value->setMasked(m_protected && !m_revealed);
    if (!m_protected)
        m_value->setFontFamily(std::string());
    m_reveal->setVisible(m_protected);
    m_reveal->setGlyph(m_revealed ? "conceal" : "reveal");
    m_reveal->setToolTip(m_revealed ? tr("Hide") : tr("Show"));
    requestLayout();
}

double CustomFieldRow::naturalLabelWidth() const
{
    return kCustomKeyWidth;
}

void CustomFieldRow::layout()
{
    FormRow::layout();
    const double scale = scaleOf(this);
    const double width = geometry().width;
    m_key->setTextColor(hasProblem() ? ColorRecipe(ColorId::DestructiveAction) : ColorRecipe(ColorId::DisabledText));
    placeField(m_key, metrics::cardHorizontalPadding, columnWidth(), baseline(), scale);
    std::vector<View*> trailing{m_remove, m_protect};
    if (m_reveal->isVisible())
        trailing.push_back(m_reveal);
    const double end = placeTrailing(trailing, width, geometry().height, scale) - metrics::rowSpacing;
    placeField(m_value, contentStart(), end - contentStart(), baseline(), scale);
}

ActionRow::ActionRow(std::string glyph, std::string text)
{
    setLayoutHints(fillingWidth());
    setSeparatorVisible(false);
    auto* icon = addChild<Icon>(std::move(glyph), metrics::rowGlyph);
    icon->setColor(ColorId::Highlight);
    m_glyph = icon;
    m_label = addChild<Label>(std::move(text));
    m_label->setColor(ColorId::Highlight);
    m_label->setElide(Label::Elide::Right);
}

SizeF ActionRow::sizeHint() const
{
    return {0, metrics::rowHeight};
}

void ActionRow::layout()
{
    const double scale = scaleOf(this);
    const double height = geometry().height;
    const double glyph = metrics::rowGlyph;
    double x = metrics::cardHorizontalPadding;
    m_glyph->setGeometry({x, snap((height - glyph) / 2, scale), glyph, glyph});
    x += glyph + Theme::current().smallSpacing;
    const double baseline = rowBaseline(m_label, height, scale);
    m_label->setGeometry({x, baseline - m_label->baselineOffset(),
                          std::max(0.0, geometry().width - metrics::cardHorizontalPadding - x),
                          m_label->sizeHint().height});
}

void ActionRow::pointerPress(const PointerEvent& event)
{
    if (event.button != MouseButton::Left)
        return;
    m_pressed = true;
    m_glyph->setOpacity(0.6);
    m_label->setOpacity(0.6);
}

void ActionRow::pointerRelease(const PointerEvent& event)
{
    if (!m_pressed)
        return;
    m_pressed = false;
    m_glyph->setOpacity(1);
    m_label->setOpacity(1);
    if (localRect().contains(event.position) && onClicked)
        onClicked();
}

// Three lines' room before the card grows.
static constexpr int kAreaLines = 3;

TextAreaCard::TextAreaCard(std::string text)
{
    setLayoutHints(fillingWidth());
    m_area = addChild<TextArea>(std::move(text));
    m_area->setFrameVisible(false);
    m_area->setPadding({0, 0, 0, 0});
    m_area->setWrapMode(TextArea::WrapMode::Wrap);
}

SizeF TextAreaCard::sizeHint() const
{
    return {0, heightForWidth(0)};
}

double TextAreaCard::heightForWidth(double width) const
{
    const double inner = std::max(1.0, width - 2 * metrics::cardHorizontalPadding);
    const double line = std::ceil(Theme::current().fontSize() * 1.35);
    const double text = std::max(std::ceil(m_area->heightForWidth(inner)), kAreaLines * line);
    return text + 2 * metrics::cardVerticalPadding;
}

void TextAreaCard::layout()
{
    const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
    m_area->setGeometry({metrics::cardHorizontalPadding, metrics::cardVerticalPadding, inner,
                         std::max(0.0, geometry().height - 2 * metrics::cardVerticalPadding)});
}

void TextAreaCard::paint(Painter& painter)
{
    const Theme& theme = Theme::current();
    painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, theme.secondBackground);
}

void TextAreaCard::pointerPress(const PointerEvent& event)
{
    if (event.button == MouseButton::Left)
        m_area->setFocus(FocusReason::Mouse);
}

SettingRow::SettingRow(std::string label)
{
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setElide(Label::Elide::Right);
}

void SettingRow::setDetail(std::string text)
{
    if (!m_detail) {
        if (text.empty())
            return;
        m_detail = addChild<Label>();
        m_detail->setName(name() + "Detail");
        m_detail->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        m_detail->setWrap(true);
    }
    m_detail->setText(std::move(text));
    m_detail->setVisible(!m_detail->text().empty());
    requestLayout();
}

SizeF SettingRow::sizeHint() const
{
    return {0, m_detail && m_detail->isVisible() ? metrics::twoLineRowHeight : metrics::rowHeight};
}

double SettingRow::controlWidth() const
{
    if (!m_control || !m_control->isVisible())
        return 0;
    double overhang = 0;
    if (auto* box = dynamic_cast<RowComboBox*>(m_control))
        overhang = box->trailingOverhang();
    return std::max(0.0, std::ceil(m_control->sizeHint().width) - overhang);
}

double SettingRow::textWidth(double width) const
{
    const double control = controlWidth();
    return std::max(1.0, width - 2 * metrics::cardHorizontalPadding - (control > 0 ? control + metrics::rowSpacing : 0));
}

double SettingRow::heightForWidth(double width) const
{
    if (!m_detail || !m_detail->isVisible())
        return metrics::rowHeight;
    const double text = std::ceil(m_label->sizeHint().height) + std::ceil(m_detail->heightForWidth(textWidth(width)));
    // The card's column takes whole logical pixels; the rows under this
    // one stay on the device grid only if the height is on both.
    const double scale = scaleOf(this);
    double height = std::ceil(std::max(metrics::twoLineRowHeight, text + 2 * metrics::cardVerticalPadding));
    for (int step = 0; step < 8 && std::abs(height * scale - std::round(height * scale)) > 1e-6; ++step)
        height += 1;
    return height;
}

void SettingRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    double end = width - metrics::cardHorizontalPadding;
    if (m_control) {
        // A switch's indicator flush with the padding, as Settings' rows have it.
        if (auto* toggle = dynamic_cast<Switch*>(m_control))
            toggle->setPadding({8, 0, 0, 0});
        double overhang = 0;
        if (auto* box = dynamic_cast<RowComboBox*>(m_control))
            overhang = box->trailingOverhang();
        const SizeF size = m_control->sizeHint();
        const double controlWidth = std::ceil(size.width);
        const double x = snap(end + overhang - controlWidth, scale);
        m_control->setGeometry({x, snap((height - size.height) / 2, scale), controlWidth, std::ceil(size.height)});
        end = x - metrics::rowSpacing;
    }
    m_label->setColor(ColorId::Text);
    if (m_detail && m_detail->isVisible()) {
        const double inner = textWidth(width);
        const double labelHeight = std::ceil(m_label->sizeHint().height);
        const double detailHeight = std::ceil(m_detail->heightForWidth(inner));
        const double top = snap((height - labelHeight - detailHeight) / 2, scale);
        m_detail->setColor(ColorId::DisabledText);
        m_label->setGeometry({metrics::cardHorizontalPadding, top, inner, labelHeight});
        m_detail->setGeometry({metrics::cardHorizontalPadding, top + labelHeight, inner, detailHeight});
        return;
    }
    const double baseline = rowBaseline(m_label, height, scale);
    m_label->setGeometry({metrics::cardHorizontalPadding, baseline - m_label->baselineOffset(),
                          std::max(0.0, end - metrics::cardHorizontalPadding), m_label->sizeHint().height});
}

} // namespace passwords::ui
