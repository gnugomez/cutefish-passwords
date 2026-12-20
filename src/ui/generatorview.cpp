// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/generatorview.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/drop_down_popup.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/slider.h"
#include "ui/switch.h"
#include "ui/text_area.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

// The popup's content keeps a dialog's padding from its edges.
static constexpr double kPadding = 16;
static constexpr double kBoxPadding = 10;
static constexpr double kBarHeight = 4;
static constexpr double kBarGap = 10;
static constexpr double kStrengthGap = 6;
static constexpr double kRowsGap = 8;
static constexpr double kButtonsGap = 12;
static constexpr double kControlRowHeight = 52;
static constexpr int kLevels = 4;

static double smallFontSize()
{
    return std::max(1.0, Theme::current().fontSize() - 1);
}

// How strong the password is: a track filled a quarter per level, in the
// level's colour.
class StrengthBar : public View
{
public:
    void setLevel(int level, bool empty)
    {
        m_level = std::clamp(level, 0, kLevels - 1);
        m_empty = empty;
        requestPaint();
    }

    SizeF sizeHint() const override { return {0, kBarHeight}; }

protected:
    void paint(Painter& painter) override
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

private:
    int m_level = 0;
    bool m_empty = true;
};

// "Length", the slider, and the length it is at.
class GeneratorView::LengthRow : public CardRow
{
public:
    LengthRow()
    {
        setLayoutHints(fillingWidth());
        label = addChild<Label>();
        label->setElide(Label::Elide::Right);
        slider = addChild<Slider>();
        slider->setName("generator:length");
        slider->setRange(GeneratorViewOptions::minimumLength, GeneratorViewOptions::maximumLength);
        slider->setStepSize(1);
        value = addChild<Label>();
        value->setName("generator:lengthValue");
        value->setFontFeatures({{"tnum", 1}});
        value->setTextAlignment(Label::TextAlignment::Right);
        // As wide as the longest length, so the slider does not move.
        widest = addChild<Label>(std::to_string(GeneratorViewOptions::maximumLength));
        widest->setFontFeatures({{"tnum", 1}});
        widest->setVisible(false);
    }

    Label* label;
    Slider* slider;
    Label* value;
    Label* widest;

    SizeF sizeHint() const override { return {0, kControlRowHeight}; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double height = geometry().height;
        const double baseline = snap(height / 2 + label->capHeight() / 2, scale);
        const double labelWidth = std::ceil(label->sizeHint().width);
        const double x = metrics::cardHorizontalPadding;
        label->setColor(ColorId::Text);
        label->setGeometry({x, baseline - label->baselineOffset(), labelWidth, label->sizeHint().height});
        const double valueWidth = std::ceil(widest->sizeHint().width);
        const double valueX = width - metrics::cardHorizontalPadding - valueWidth;
        value->setColor(ColorId::DisabledText);
        value->setGeometry({valueX, baseline - value->baselineOffset(), valueWidth, value->sizeHint().height});
        const double sliderX = x + labelWidth + metrics::rowSpacing;
        const SizeF size = slider->sizeHint();
        slider->setGeometry({sliderX, snap((height - size.height) / 2, scale),
                             std::max(0.0, valueX - metrics::rowSpacing - sliderX), size.height});
    }
};

GeneratorView::GeneratorView()
{
    setName("generator");
    m_text = addChild<TextArea>();
    m_text->setName("generator:password");
    m_text->setReadOnly(true);
    m_text->setFrameVisible(false);
    m_text->setPadding({0, 0, 0, 0});
    m_text->setWrapMode(TextArea::WrapMode::WrapAnywhere);
    m_text->setFont(monospaceFamily(), metrics::points(11), 400);
    m_regenerate = addChild<GlyphButton>("refresh");
    m_regenerate->setName("generator:regenerate");
    m_regenerate->onClicked = [this] { regenerateRequested.emit(); };

    m_strength = addChild<StrengthBar>();
    m_strength->setName("generator:strength");
    m_strengthLabel = addChild<Label>();
    m_strengthLabel->setName("generator:strengthLabel");
    m_strengthLabel->setFontSize(smallFontSize());
    m_strengthLabel->setWeight(500);
    m_entropyLabel = addChild<Label>();
    m_entropyLabel->setName("generator:entropy");
    m_entropyLabel->setFontSize(smallFontSize());
    m_entropyLabel->setTextAlignment(Label::TextAlignment::Right);

    m_length = addChild<LengthRow>();
    m_length->slider->onMoved = [this](double value) {
        change(withLength(m_options, int(std::lround(value))));
    };
    const auto addSwitch = [this](SettingRow*& row, Switch*& toggle, const char* name) {
        row = addChild<SettingRow>(std::string());
        toggle = row->setControl<Switch>();
        toggle->setName(name);
    };
    addSwitch(m_upperRow, m_upper, "generator:upper");
    addSwitch(m_lowerRow, m_lower, "generator:lower");
    addSwitch(m_digitsRow, m_digits, "generator:digits");
    addSwitch(m_symbolsRow, m_symbols, "generator:symbols");
    addSwitch(m_lookAlikeRow, m_lookAlike, "generator:lookAlike");
    m_lookAlikeRow->setSeparatorVisible(false);
    const auto classSwitch = [this](Switch* toggle, CharacterClass characterClass) {
        toggle->onToggled = [this, toggle, characterClass](bool on) {
            const GeneratorViewOptions next = withClass(m_options, characterClass, on);
            // The last class stays on.
            if (hasClass(next, characterClass) != on)
                toggle->setChecked(true);
            change(next);
        };
    };
    classSwitch(m_upper, CharacterClass::UpperCase);
    classSwitch(m_lower, CharacterClass::LowerCase);
    classSwitch(m_digits, CharacterClass::Digits);
    classSwitch(m_symbols, CharacterClass::Symbols);
    m_lookAlike->onToggled = [this](bool on) {
        GeneratorViewOptions next = m_options;
        next.avoidLookAlike = on;
        change(next);
    };

    m_copy = addChild<DialogButton>();
    m_copy->setName("generator:copy");
    m_copy->onClicked = [this] {
        if (!m_password.empty())
            copyRequested.emit(m_password);
    };
    m_use = addChild<DialogButton>(std::string(), true);
    m_use->setName("generator:use");
    m_use->onClicked = [this] {
        if (!m_password.empty())
            usePasswordRequested.emit(m_password);
    };

    retranslate();
    updateControls();
}

GeneratorView::~GeneratorView() = default;

void GeneratorView::setOptions(const GeneratorViewOptions& options)
{
    m_options = options;
    updateControls();
}

void GeneratorView::change(const GeneratorViewOptions& options)
{
    if (options == m_options)
        return;
    m_options = options;
    updateControls();
    optionsChanged.emit(m_options);
}

void GeneratorView::setPassword(std::string password, int strengthLevel, double entropyBits)
{
    m_password = std::move(password);
    m_level = std::clamp(strengthLevel, 0, kLevels - 1);
    m_entropy = entropyBits;
    m_text->setText(m_password);
    retranslate();
}

void GeneratorView::setUseVisible(bool visible)
{
    m_use->setVisible(visible);
    requestLayout();
}

void GeneratorView::updateControls()
{
    m_upper->setChecked(m_options.upperCase);
    m_lower->setChecked(m_options.lowerCase);
    m_digits->setChecked(m_options.digits);
    m_symbols->setChecked(m_options.symbols);
    m_lookAlike->setChecked(m_options.avoidLookAlike);
    m_length->slider->setValue(m_options.length);
    m_length->value->setText(std::to_string(m_options.length));
    m_length->requestLayout();
}

static std::string levelText(int level)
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

void GeneratorView::retranslate()
{
    const bool empty = m_password.empty();
    m_strength->setLevel(m_level, empty);
    m_strengthLabel->setText(empty ? std::string() : levelText(m_level));
    m_entropyLabel->setText(empty ? std::string()
                                  : format(tr("{bits} bits"), {{"bits", std::to_string(int(std::lround(m_entropy)))}}));
    m_regenerate->setToolTip(tr("New Password"));
    m_length->label->setText(tr("Length"));
    m_upperRow->label()->setText(tr("Upper Case (A–Z)"));
    m_lowerRow->label()->setText(tr("Lower Case (a–z)"));
    m_digitsRow->label()->setText(tr("Digits (0–9)"));
    m_symbolsRow->label()->setText(tr("Symbols (!#$…)"));
    m_lookAlikeRow->label()->setText(tr("Avoid Look-Alike Characters"));
    m_copy->setText(tr("Copy"));
    m_use->setText(tr("Use Password"));
    m_copy->setEnabled(!empty);
    m_use->setEnabled(!empty);
    requestLayout();
}

double GeneratorView::passwordHeight(double width) const
{
    const double inner = std::max(1.0, width - 2 * kPadding - 2 * kBoxPadding - metrics::glyphButton - kBoxPadding);
    const double line = std::ceil(m_text->heightForWidth(inner));
    const double one = std::ceil(metrics::points(11) * 1.4);
    return std::max(line, one) + 2 * kBoxPadding;
}

SizeF GeneratorView::sizeHint() const
{
    return {width, heightForWidth(width)};
}

double GeneratorView::heightForWidth(double width) const
{
    const double strengthLine = std::ceil(std::max(m_strengthLabel->sizeHint().height, m_entropyLabel->sizeHint().height));
    const double rows = kControlRowHeight + 5 * metrics::rowHeight;
    const double buttons = std::ceil(m_use->sizeHint().height);
    return kPadding + passwordHeight(width) + kBarGap + kBarHeight + kStrengthGap + strengthLine + kRowsGap + rows
           + kButtonsGap + buttons + kPadding;
}

void GeneratorView::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double inner = std::max(0.0, width - 2 * kPadding);
    double y = kPadding;

    const double box = passwordHeight(width);
    const double regenerateX = kPadding + inner - kBoxPadding - metrics::glyphButton + glyphInset();
    m_regenerate->setGeometry({regenerateX, y + snap((box - metrics::glyphButton) / 2, scale), metrics::glyphButton,
                               metrics::glyphButton});
    const double textX = snap(kPadding + kBoxPadding, scale);
    const double textY = snap(y + kBoxPadding, scale);
    m_text->setGeometry({textX, textY, std::max(0.0, regenerateX - kBoxPadding - textX), box - 2 * (textY - y)});
    y += box + kBarGap;

    m_strength->setGeometry({kPadding, y, inner, kBarHeight});
    y += kBarHeight + kStrengthGap;
    const double labelHeight = std::ceil(m_strengthLabel->sizeHint().height);
    m_strengthLabel->setColor(ColorId::Text);
    m_strengthLabel->setGeometry({kPadding, y, inner / 2, labelHeight});
    m_entropyLabel->setColor(ColorId::DisabledText);
    m_entropyLabel->setGeometry({kPadding + inner / 2, y, inner / 2, labelHeight});
    y = snap(y + labelHeight + kRowsGap, scale);

    m_length->setGeometry({0, y, width, kControlRowHeight});
    y += kControlRowHeight;
    for (SettingRow* row : {m_upperRow, m_lowerRow, m_digitsRow, m_symbolsRow, m_lookAlikeRow}) {
        row->setGeometry({0, y, width, metrics::rowHeight});
        y += metrics::rowHeight;
    }
    y += kButtonsGap;

    const SizeF copy = m_copy->sizeHint();
    m_copy->setGeometry({kPadding, y, std::ceil(copy.width), copy.height});
    const SizeF use = m_use->sizeHint();
    m_use->setGeometry({snap(width - kPadding - std::ceil(use.width), scale), y, std::ceil(use.width), use.height});
}

void GeneratorView::paint(Painter& painter)
{
    const double box = passwordHeight(geometry().width);
    painter.drawRoundedRect({kPadding, kPadding, std::max(0.0, geometry().width - 2 * kPadding), box},
                            {Theme::current().smallRadius, 0, themeCorners()}, color(PasswordsColor::Tile));
}

GeneratorPopup::GeneratorPopup()
    : m_popup(std::make_unique<DropDownPopup>())
{
    m_view = m_popup->setContent<GeneratorView>();
    m_used = m_view->usePasswordRequested.connect([this](const std::string&) { close(); });
    m_popup->onClosed = [this] {
        if (onClosed)
            onClosed();
    };
}

GeneratorPopup::~GeneratorPopup() = default;

void GeneratorPopup::popupFor(View* anchor)
{
    m_popup->popupFor(anchor);
    m_view->regenerateRequested.emit();
}

void GeneratorPopup::close()
{
    m_popup->close();
}

bool GeneratorPopup::isOpen() const
{
    return m_popup->isOpen();
}

Window* GeneratorPopup::window() const
{
    return m_popup->window();
}

} // namespace passwords::ui
