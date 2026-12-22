// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/generatorview.h"

#include "ui/classpicker.h"
#include "ui/formrows.h"
#include "ui/passwordtext.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/drop_down_popup.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/row_combo_box.h"
#include "ui/segmented_control.h"
#include "ui/slider.h"
#include "ui/switch.h"
#include "ui/text_field.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>
#include <initializer_list>
#include <type_traits>
#include <utility>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

// The popup's content keeps a dialog's padding from its edges.
static constexpr double kPadding = 16;
static constexpr double kBoxPadding = 10;
static constexpr double kBarHeight = StrengthBar::kHeight;
static constexpr double kBarGap = 10;
static constexpr double kStrengthGap = 6;
static constexpr double kKindGap = 12;
static constexpr double kRowsGap = 4;
static constexpr double kButtonsGap = 12;
static constexpr double kControlRowHeight = 52;
static constexpr double kFieldHeight = 30;
static constexpr double kSeparatorWidth = 110;
static constexpr double kExcludedWidth = 150;
static constexpr int kLevels = StrengthBar::kLevels;

static double smallFontSize()
{
    return std::max(1.0, Theme::current().fontSize() - 1);
}

// A row's short field, in the fixed-width font.
class RowField : public TextField
{
public:
    explicit RowField(double width)
        : m_width(width)
    {
        setFontFamily(monospaceFamily());
        setTextMargins(10, 10);
    }
    SizeF sizeHint() const override { return {m_width, kFieldHeight}; }

private:
    double m_width;
};

// A name, a slider, and the number it is at.
class GeneratorView::SliderRow : public CardRow
{
public:
    SliderRow(const char* name, int minimum, int maximum)
    {
        setLayoutHints(fillingWidth());
        label = addChild<Label>();
        label->setElide(Label::Elide::Right);
        slider = addChild<Slider>();
        slider->setName(name);
        slider->setRange(minimum, maximum);
        slider->setStepSize(1);
        value = addChild<Label>();
        value->setName(std::string(name) + "Value");
        value->setFontFeatures({{"tnum", 1}});
        value->setTextAlignment(Label::TextAlignment::Right);
        // As wide as the largest number, so the slider does not move.
        widest = addChild<Label>(std::to_string(maximum));
        widest->setFontFeatures({{"tnum", 1}});
        widest->setVisible(false);
    }

    Label* label;
    Slider* slider;
    Label* value;
    Label* widest;

    void setValue(int number)
    {
        slider->setValue(number);
        value->setText(std::to_string(number));
        requestLayout();
    }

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
    m_text = addChild<PasswordText>();
    m_text->setName("generator:password");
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

    m_kind = addChild<SegmentedControl>(std::vector<std::string>(2));
    m_kind->setName("generator:kind");
    m_kind->onCurrentChanged = [this](int index) {
        GeneratorViewOptions next = m_options;
        next.kind = index == 0 ? GeneratorViewOptions::Kind::Words : GeneratorViewOptions::Kind::Characters;
        change(next);
    };

    m_words = addChild<SliderRow>("generator:words", GeneratorViewOptions::minimumWords,
                                  GeneratorViewOptions::maximumWords);
    m_words->slider->onMoved = [this](double value) { change(withWords(m_options, int(std::lround(value)))); };
    const auto addRow = [this](SettingRow*& row, auto*& control, const char* name, auto&&... args) {
        row = addChild<SettingRow>(std::string());
        control = row->setControl<std::remove_reference_t<decltype(*control)>>(args...);
        control->setName(name);
    };
    const auto addField = [this](SettingRow*& row, TextField*& field, const char* name, double width,
                                 std::string GeneratorViewOptions::*option) {
        row = addChild<SettingRow>(std::string());
        field = row->setControl<RowField>(width);
        field->setName(name);
        field->onTextEdited = [this, field, option] {
            GeneratorViewOptions next = m_options;
            next.*option = field->text();
            change(next);
        };
    };
    // The items stand in the order of the option's values.
    const auto choose = [this](RowComboBox* box, auto GeneratorViewOptions::*option) {
        box->onActivated = [this, option](int index) {
            GeneratorViewOptions next = m_options;
            next.*option = std::remove_reference_t<decltype(next.*option)>(index);
            change(next);
        };
    };
    addRow(m_wordListRow, m_wordList, "generator:wordList");
    choose(m_wordList, &GeneratorViewOptions::wordList);
    addField(m_separatorRow, m_separator, "generator:separator", kSeparatorWidth, &GeneratorViewOptions::separator);
    m_separator->setValidator(isSeparator);
    addRow(m_casingRow, m_casing, "generator:casing");
    choose(m_casing, &GeneratorViewOptions::casing);
    addRow(m_addedRow, m_added, "generator:add", "generator:add:");
    m_added->onToggled = [this](CharacterClass characterClass, bool on) {
        change(withAdded(m_options, characterClass, on));
    };
    addRow(m_hackerifyRow, m_hackerify, "generator:hackerify");
    choose(m_hackerify, &GeneratorViewOptions::hackerify);
    addRow(m_saltRow, m_salt, "generator:salt");
    choose(m_salt, &GeneratorViewOptions::salt);
    m_saltRow->setSeparatorVisible(false);

    m_length = addChild<SliderRow>("generator:length", GeneratorViewOptions::minimumLength,
                                   GeneratorViewOptions::maximumLength);
    m_length->slider->onMoved = [this](double value) { change(withLength(m_options, int(std::lround(value)))); };
    addRow(m_classesRow, m_classes, "generator:classes", "generator:");
    // The last class stays on.
    m_classes->onToggled = [this](CharacterClass characterClass, bool on) {
        change(withClass(m_options, characterClass, on));
    };
    addRow(m_lookAlikeRow, m_lookAlike, "generator:lookAlike");
    m_lookAlike->onToggled = [this](bool on) {
        GeneratorViewOptions next = m_options;
        next.avoidLookAlike = on;
        change(next);
    };
    addField(m_excludedRow, m_excluded, "generator:excluded", kExcludedWidth, &GeneratorViewOptions::excluded);
    m_excluded->setValidator([](const std::string& text) { return excludableCharacters(text) == text; });
    m_excludedRow->setSeparatorVisible(false);

    m_copy = addChild<DialogButton>();
    m_copy->setName("generator:copy");
    m_copy->onClicked = [this] { requestCopy(); };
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

void GeneratorView::requestCopy()
{
    if (!m_password.empty())
        copyRequested.emit(m_password);
}

bool GeneratorView::keyPress(const KeyEvent& event)
{
    if (event.modifiers != ControlModifier || event.key != key::letter('c'))
        return false;
    requestCopy();
    return true;
}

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
    m_text->setPassword(m_password, m_options);
    showStrength();
    tellHeight();
}

void GeneratorView::setUseVisible(bool visible)
{
    m_use->setVisible(visible);
    requestLayout();
}

void GeneratorView::updateControls()
{
    for (const CharacterClass characterClass : kCharacterClasses) {
        m_classes->setOn(characterClass, hasClass(m_options, characterClass));
        m_added->setOn(characterClass, m_options.added.contains(characterClass));
    }
    m_lookAlike->setChecked(m_options.avoidLookAlike);
    if (m_excluded->text() != m_options.excluded)
        m_excluded->setText(m_options.excluded);
    if (m_separator->text() != m_options.separator)
        m_separator->setText(m_options.separator);
    m_wordList->setCurrentIndex(int(m_options.wordList));
    m_casing->setCurrentIndex(int(m_options.casing));
    m_hackerify->setCurrentIndex(int(m_options.hackerify));
    m_salt->setCurrentIndex(int(m_options.salt));
    m_length->setValue(m_options.length);
    m_words->setValue(m_options.words);

    const bool words = m_options.kind == GeneratorViewOptions::Kind::Words;
    m_kind->setCurrentIndex(words ? 0 : 1);
    for (View* row : std::initializer_list<View*>{m_words, m_wordListRow, m_separatorRow, m_casingRow, m_addedRow,
                                                  m_hackerifyRow, m_saltRow})
        row->setVisible(words);
    for (View* row : std::initializer_list<View*>{m_length, m_classesRow, m_lookAlikeRow, m_excludedRow})
        row->setVisible(!words);
    m_text->setPassword(m_password, m_options);
    requestLayout();
    tellHeight();
}

void GeneratorView::tellHeight()
{
    const double height = heightForWidth(width);
    if (std::exchange(m_height, height) != height && onHeightChanged)
        onHeightChanged();
}

void GeneratorView::showStrength()
{
    const bool empty = m_password.empty();
    m_strength->setLevel(m_level, empty);
    m_strengthLabel->setText(empty ? std::string() : strengthLevelText(m_level));
    m_entropyLabel->setText(empty ? std::string()
                                  : format(tr("{count} characters, {bits} bits"),
                                           {{"count", std::to_string(charactersOf(m_password).size())},
                                            {"bits", std::to_string(int(std::lround(m_entropy)))}}));
    m_copy->setEnabled(!empty);
    m_use->setEnabled(!empty);
    requestLayout();
}

void GeneratorView::retranslate()
{
    showStrength();
    m_regenerate->setToolTip(tr("New Password"));
    m_kind->setItems({tr("Words"), tr("Characters")});
    m_words->label->setText(tr("Words"));
    m_wordListRow->label()->setText(tr("Word List"));
    m_wordList->setItems(std::vector<std::string>{tr("Long Words"), tr("Short Words"), tr("Distinct Words")});
    m_separatorRow->label()->setText(tr("Separator"));
    m_separator->setPlaceholder(tr("None"));
    m_casingRow->label()->setText(tr("Casing"));
    m_casing->setItems(
        std::vector<std::string>{tr("Title Case"), tr("Lower Case"), tr("Upper Case"), tr("Random")});
    m_addedRow->label()->setText(tr("Also Add"));
    m_added->retranslate();
    m_hackerifyRow->label()->setText(tr("Hackerify"));
    m_hackerify->setItems(std::vector<std::string>{tr("No"), tr("One Word"), tr("Every Word")});
    m_saltRow->label()->setText(tr("Add Salt"));
    m_salt->setItems(std::vector<std::string>{tr("No"), tr("At the Start"), tr("At the End"), tr("Sprinkled")});
    m_length->label->setText(tr("Length"));
    m_classesRow->label()->setText(tr("Characters"));
    m_classes->retranslate();
    m_lookAlikeRow->label()->setText(tr("Avoid Look-Alike Characters"));
    m_excludedRow->label()->setText(tr("Excluded Characters"));
    m_excluded->setPlaceholder(tr("None"));
    m_copy->setText(tr("Copy"));
    m_use->setText(tr("Use Password"));
    requestLayout();
}

double GeneratorView::passwordHeight(double width) const
{
    const double inner = std::max(1.0, width - 2 * kPadding - 2 * kBoxPadding - metrics::glyphButton - kBoxPadding);
    return m_text->heightForWidth(inner) + 2 * kBoxPadding;
}

std::vector<View*> GeneratorView::shownRows() const
{
    if (m_options.kind == GeneratorViewOptions::Kind::Words)
        return {m_words, m_wordListRow, m_separatorRow, m_casingRow, m_addedRow, m_hackerifyRow, m_saltRow};
    return {m_length, m_classesRow, m_lookAlikeRow, m_excludedRow};
}

double GeneratorView::rowHeight(const View* row) const
{
    return row == m_words || row == m_length ? kControlRowHeight : metrics::rowHeight;
}

SizeF GeneratorView::sizeHint() const
{
    return {width, heightForWidth(width)};
}

double GeneratorView::heightForWidth(double width) const
{
    const double strengthLine = std::ceil(std::max(m_strengthLabel->sizeHint().height, m_entropyLabel->sizeHint().height));
    double rows = 0;
    for (const View* row : shownRows())
        rows += rowHeight(row);
    const double kind = std::ceil(m_kind->sizeHint().height);
    const double buttons = std::ceil(m_use->sizeHint().height);
    return kPadding + passwordHeight(width) + kBarGap + kBarHeight + kStrengthGap + strengthLine + kKindGap + kind
           + kRowsGap + rows + kButtonsGap + buttons + kPadding;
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
    y = snap(y + labelHeight + kKindGap, scale);

    const double kind = std::ceil(m_kind->sizeHint().height);
    m_kind->setGeometry({kPadding, y, inner, kind});
    y += kind + kRowsGap;
    for (View* row : shownRows()) {
        row->setGeometry({0, y, width, rowHeight(row)});
        y += rowHeight(row);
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
    m_view->onHeightChanged = [this] { m_popup->updateSize(); };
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
