// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/cell_layout.h"
#include "ui/color_mixer.h"
#include "ui/view.h"

#include <functional>
#include <optional>
#include <string>

namespace cutefish::ui {
class Icon;
class Label;
}

namespace passwords::ui {

// A glyph that is a button, as Settings' row buttons: it fills its box,
// in the accent colour unless set, and whitens by half while pressed.
class GlyphButton : public cutefish::ui::View
{
public:
    explicit GlyphButton(std::string glyph, double glyphSize = 16);

    void setGlyph(std::string glyph);
    const std::string& glyph() const { return m_glyph; }
    void setColor(std::optional<cutefish::ui::ColorRecipe> color);

    cutefish::ui::SizeF sizeHint() const override;
    bool acceptsPointer() const override { return true; }

    std::function<void()> onClicked;

protected:
    void layout() override;
    void enabledChanged() override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;
    void pointerMove(const cutefish::ui::PointerEvent& event) override;
    void pointerRelease(const cutefish::ui::PointerEvent& event) override;

private:
    std::string m_glyph;
    double m_glyphSize;
    cutefish::ui::Icon* m_icon;
    cutefish::ui::Icon* m_overlay;
    bool m_pressed = false;
};

// Text in the accent colour that acts when clicked, dimmed while pressed,
// as Settings' links.
class LinkLabel : public cutefish::ui::View
{
public:
    explicit LinkLabel(std::string text = {});

    void setText(std::string text);
    cutefish::ui::Label* label() const { return m_label; }

    cutefish::ui::SizeF sizeHint() const override;
    bool acceptsPointer() const override { return true; }
    cutefish::ui::CursorShape cursorShape() const override { return cutefish::ui::CursorShape::Pointer; }

    std::function<void()> onClicked;

protected:
    void layout() override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;
    void pointerRelease(const cutefish::ui::PointerEvent& event) override;

private:
    cutefish::ui::Label* m_label;
    bool m_pressed = false;
};

// A text button on a plate of the window controls' style, as the header's
// Edit, the height of a HeaderButtonGroup; a prominent one has its text in
// the accent colour, as Save.
class HeaderTextButton : public cutefish::ui::View
{
public:
    explicit HeaderTextButton(std::string text = {}, bool prominent = false);

    void setText(std::string text);
    const std::string& text() const;

    cutefish::ui::SizeF sizeHint() const override;
    cutefish::ui::RectF visualRect() const override;
    bool acceptsPointer() const override { return true; }

    std::function<void()> onClicked;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    void enabledChanged() override;
    void pointerEnter() override;
    void pointerLeave() override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;
    void pointerRelease(const cutefish::ui::PointerEvent& event) override;

private:
    bool darkHeader() const;
    void updateColor();

    cutefish::ui::Label* m_label;
    bool m_prominent;
    bool m_hovered = false;
    bool m_pressed = false;
};

// A rounded panel in the theme's second background, its rows its children,
// edge to edge.
class Card : public cutefish::ui::ColumnLayout
{
public:
    Card();

protected:
    void paint(cutefish::ui::Painter& painter) override;
};

// A section's title over its card, lined up with the card's text.
class SectionLabel : public cutefish::ui::View
{
public:
    explicit SectionLabel(std::string text = {});

    cutefish::ui::Label* label() const { return m_label; }

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;

private:
    cutefish::ui::Label* m_label;
};

// A sentence under a card, lined up with the card's text and wrapped; in
// the destructive colour for a problem.
class Footnote : public cutefish::ui::View
{
public:
    explicit Footnote(std::string text = {});

    void setText(std::string text);
    void setProblem(bool problem);
    cutefish::ui::Label* label() const { return m_label; }

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;

private:
    cutefish::ui::Label* m_label;
    bool m_problem = false;
};

// A title and a sentence in the middle of a pane, for a list or a pane with
// nothing to show, with a quiet glyph over them when given one.
class EmptyState : public cutefish::ui::View
{
public:
    EmptyState();

    void setTexts(std::string title, std::string note);
    cutefish::ui::Label* title() const { return m_title; }
    cutefish::ui::Label* note() const { return m_note; }
    // One of the glyphs, by name; empty for none.
    void setGlyph(const std::string& name, double size);
    cutefish::ui::Icon* glyph() const { return m_glyph; }
    // The widest the texts wrap at.
    void setTextWidth(double width);

    // Where the texts are centred between, from the view's top: the space
    // under a header.
    void setTopInset(double inset);

protected:
    void layout() override;

private:
    cutefish::ui::Label* m_title;
    cutefish::ui::Label* m_note;
    cutefish::ui::Icon* m_glyph = nullptr;
    double m_topInset = 0;
    double m_textWidth = 280;
};

// An entry's tile: the first letter of its title on a quiet rounded square.
class LetterTile : public cutefish::ui::View
{
public:
    explicit LetterTile(double size);

    void setSize(double size);
    void setText(const std::string& title);
    // On the selected row's accent fill.
    void setSelected(bool selected);

    cutefish::ui::SizeF sizeHint() const override { return {m_size, m_size}; }

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    double m_size = 0;
    bool m_selected = false;
    cutefish::ui::Label* m_letter;
};

// How strong a password is: a track filled a quarter per level, in the
// level's colour.
class StrengthBar : public cutefish::ui::View
{
public:
    static constexpr int kLevels = 4;
    static constexpr double kHeight = 4;

    // level: 0 weak, 1 fair, 2 good, 3 strong; empty shows the track alone.
    void setLevel(int level, bool empty);

    cutefish::ui::SizeF sizeHint() const override { return {0, kHeight}; }

protected:
    void paint(cutefish::ui::Painter& painter) override;

private:
    int m_level = 0;
    bool m_empty = true;
};

// "Weak", "Fair", "Good" or "Strong" for a StrengthBar's level.
std::string strengthLevelText(int level);

} // namespace passwords::ui
