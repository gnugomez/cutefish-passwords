// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/classpicker.h"

#include "ui/style.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"

#include <cmath>
#include <iterator>
#include <utility>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kHeight = 28;
static constexpr double kInset = 2;
static constexpr double kSegmentWidth = 42;

class ClassPicker::Segment : public View
{
public:
    Segment(ClassPicker* picker, CharacterClass characterClass)
        : characterClass(characterClass)
        , m_picker(picker)
        , m_label(addChild<Label>())
    {
        m_label->setTextAlignment(Label::TextAlignment::Center);
        m_label->setVerticallyCentered(true);
        updateColor();
    }

    void setText(std::string text) { m_label->setText(std::move(text)); }

    void setOn(bool on)
    {
        if (on == m_on)
            return;
        m_on = on;
        updateColor();
        requestPaint();
    }
    bool isOn() const { return m_on; }

    bool acceptsPointer() const override { return true; }
    bool acceptsFocus() const override { return true; }

    const CharacterClass characterClass;

protected:
    void layout() override { m_label->setGeometry(localRect()); }

    void paint(Painter& painter) override
    {
        const double radius = geometry().height / 2;
        const double opacity = m_pressed ? 0.7 : 1;
        painter.save();
        painter.multiplyOpacity(opacity);
        if (m_on)
            painter.drawRoundedRect(localRect(), {radius}, color(ColorId::Highlight));
        else if (m_pressed)
            painter.drawRoundedRect(localRect(), {radius}, color(PasswordsColor::RowHovered));
        painter.restore();
        if (hasVisibleFocus())
            painter.strokeRoundedRect(localRect(), radius, color(ColorId::ButtonFocusRing), painter.borderWidth(1));
    }

    void pointerPress(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Left)
            setPressed(true);
    }

    void pointerRelease(const PointerEvent& event) override
    {
        if (!m_pressed)
            return;
        setPressed(false);
        if (localRect().contains(event.position))
            toggle();
    }

    bool keyPress(const KeyEvent& event) override
    {
        if (event.key != key::Space || event.modifiers != NoModifier)
            return false;
        if (!event.repeat)
            toggle();
        return true;
    }

private:
    void setPressed(bool pressed)
    {
        m_pressed = pressed;
        requestPaint();
    }

    void updateColor() { m_label->setColor(m_on ? ColorId::HighlightedText : ColorId::Text); }

    void toggle()
    {
        if (m_picker->onToggled)
            m_picker->onToggled(characterClass, !m_on);
    }

    ClassPicker* m_picker;
    Label* m_label;
    bool m_on = false;
    bool m_pressed = false;
};

static const char* nameOf(CharacterClass characterClass)
{
    switch (characterClass) {
    case CharacterClass::UpperCase:
        return "upper";
    case CharacterClass::LowerCase:
        return "lower";
    case CharacterClass::Digits:
        return "digits";
    case CharacterClass::Symbols:
        return "symbols";
    case CharacterClass::Accented:
        break;
    }
    return "accented";
}

ClassPicker::ClassPicker(const std::string& prefix)
{
    for (const CharacterClass characterClass : kCharacterClasses) {
        auto* segment = addChild<Segment>(this, characterClass);
        segment->setName(prefix + nameOf(characterClass));
        m_segments.push_back(segment);
    }
    retranslate();
}

void ClassPicker::retranslate()
{
    for (Segment* segment : m_segments) {
        switch (segment->characterClass) {
        case CharacterClass::UpperCase:
            segment->setText("ABC");
            segment->setToolTip(tr("Upper Case"));
            break;
        case CharacterClass::LowerCase:
            segment->setText("abc");
            segment->setToolTip(tr("Lower Case"));
            break;
        case CharacterClass::Digits:
            segment->setText("123");
            segment->setToolTip(tr("Digits"));
            break;
        case CharacterClass::Symbols:
            segment->setText("$&#");
            segment->setToolTip(tr("Symbols"));
            break;
        case CharacterClass::Accented:
            segment->setText("àéñ");
            segment->setToolTip(tr("Accented Letters"));
            break;
        }
    }
}

void ClassPicker::setOn(CharacterClass characterClass, bool on)
{
    for (Segment* segment : m_segments) {
        if (segment->characterClass == characterClass)
            segment->setOn(on);
    }
}

bool ClassPicker::isOn(CharacterClass characterClass) const
{
    for (const Segment* segment : m_segments) {
        if (segment->characterClass == characterClass)
            return segment->isOn();
    }
    return false;
}

SizeF ClassPicker::sizeHint() const
{
    const double count = double(m_segments.size());
    return {count * kSegmentWidth + (count + 1) * kInset, kHeight};
}

void ClassPicker::layout()
{
    const double scale = scaleOf(this);
    const double inset = snap(kInset, scale);
    double x = inset;
    for (Segment* segment : m_segments) {
        segment->setGeometry({x, inset, kSegmentWidth, geometry().height - 2 * inset});
        x += kSegmentWidth + inset;
    }
}

void ClassPicker::paint(Painter& painter)
{
    painter.drawRoundedRect(localRect(), {geometry().height / 2}, color(ColorId::SegmentedControlTrack));
}

} // namespace passwords::ui
