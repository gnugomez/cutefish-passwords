// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/detailrows.h"
#include "ui/widgets.h"

#include "ui/text_field.h"

#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace cutefish::ui {
class Label;
class Menu;
class TextArea;
}

namespace passwords::ui {

class GlyphButton;

// A card of form rows, whose names share one column as wide as the widest
// of them, up to a part of the card.
class FormCard : public Card
{
public:
    // The names' column at the card's width.
    double labelWidth(double width) const;
    // What its rows need of the column; cards of one form share the widest.
    double naturalLabelWidth() const;
    void setMinimumLabelWidth(double width);

private:
    double m_minimumLabelWidth = 0;
};

// A row of a form: its name in the card's column of names, then what is
// edited, its text on the name's baseline. In a FormCard.
class FormRow : public CardRow
{
public:
    explicit FormRow(std::string label);

    cutefish::ui::Label* label() const { return m_label; }
    // The name in the destructive colour, for a value that keeps the form
    // from saving.
    void setProblem(bool problem);
    bool hasProblem() const { return m_problem; }

    // What the row's name column needs.
    virtual double naturalLabelWidth() const;

    cutefish::ui::SizeF sizeHint() const override;

protected:
    void layout() override;
    // Where what is edited starts, and the text's baseline, from the row's
    // top, after layout().
    double contentStart() const { return m_contentStart; }
    double baseline() const { return m_baseline; }
    double columnWidth() const;

private:
    cutefish::ui::Label* m_label;
    bool m_problem = false;
    double m_contentStart = 0;
    double m_baseline = 0;
};

// A text field that may hold a secret. While it does, nothing it holds
// reaches the clipboard or the primary selection by the toolkit's own
// paths: Control+C, Control+X and its menu's Copy and Cut hand the
// selection to onCopy instead, for the clipboard guard, and only while the
// text shows; masked, it copies nothing, as any password field. Pasting
// works as in any field, except a middle click's.
class SecretField : public cutefish::ui::TextField
{
public:
    explicit SecretField(std::string text = {});
    ~SecretField() override;

    void setSecret(bool secret);
    bool isSecret() const { return m_secret; }
    // Masked or shown, in the monospaced face while shown.
    void setMasked(bool masked);
    bool isMasked() const { return echoMode() == EchoMode::Password; }

    // The selection copied from a secret; the receiver wipes it.
    std::function<void(std::string text)> onCopy;

protected:
    bool keyPress(const cutefish::ui::KeyEvent& event) override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;

private:
    // False when nothing was copied: masked, or nothing selected.
    bool copySecret();
    void cutSecret();
    void pasteText();
    void showMenu(cutefish::ui::PointF position);

    bool m_secret = false;
    std::unique_ptr<cutefish::ui::Menu> m_menu;
};

// A value typed into the row: a text field without a frame, the card being
// one, and glyph buttons at the end. A press anywhere in the row goes to
// the field, a SecretField that holds a secret only when asked.
class TextFormRow : public FormRow
{
public:
    TextFormRow(std::string label, std::string text = {});

    SecretField* field() const { return m_field; }
    // At the end, in the order added from the end leftwards.
    GlyphButton* addTrailing(std::string glyph);

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;

private:
    SecretField* m_field;
    std::vector<GlyphButton*> m_trailing;
};

// A row of `card` for a password, masked and marked secret: shown, it
// still copies nowhere. Its field is named `name`; the row has no label.
TextFormRow* addPasswordRow(FormCard* card, const std::string& name);

// A custom field: its name typed where the other rows show theirs, its
// value, and buttons to protect it and to remove it. A protected value is
// a secret, masked until its reveal button, shown only then, is pressed.
class CustomFieldRow : public FormRow
{
public:
    CustomFieldRow(std::string key, std::string value, bool isProtected);

    cutefish::ui::TextField* keyField() const { return m_key; }
    SecretField* valueField() const { return m_value; }
    GlyphButton* protectButton() const { return m_protect; }
    GlyphButton* revealButton() const { return m_reveal; }
    GlyphButton* removeButton() const { return m_remove; }
    void setProtected(bool isProtected);
    bool isProtected() const { return m_protected; }
    void setRevealed(bool revealed);
    bool isRevealed() const { return m_revealed; }

    double naturalLabelWidth() const override;

    std::function<void()> onChanged;
    std::function<void()> onRemove;

protected:
    void layout() override;

private:
    void updateProtect();

    cutefish::ui::TextField* m_key;
    SecretField* m_value;
    GlyphButton* m_protect;
    GlyphButton* m_reveal;
    GlyphButton* m_remove;
    bool m_protected;
    bool m_revealed = false;
};

// Where a row's text sits: the capitals' middle on the row's middle, on a
// device pixel.
double rowBaseline(const cutefish::ui::Label* label, double height, double scale);

// A row that acts when clicked: a glyph and a text in the accent colour,
// as a list's "Add" row.
class ActionRow : public CardRow
{
public:
    ActionRow(std::string glyph, std::string text);

    cutefish::ui::Label* label() const { return m_label; }

    std::function<void()> onClicked;

    cutefish::ui::SizeF sizeHint() const override;
    bool acceptsPointer() const override { return true; }
    cutefish::ui::CursorShape cursorShape() const override { return cutefish::ui::CursorShape::Pointer; }

protected:
    void layout() override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;
    void pointerRelease(const cutefish::ui::PointerEvent& event) override;

private:
    cutefish::ui::View* m_glyph;
    cutefish::ui::Label* m_label;
    bool m_pressed = false;
};

// Text edited over several lines in a padded card, growing with it.
class TextAreaCard : public cutefish::ui::View
{
public:
    explicit TextAreaCard(std::string text = {});

    cutefish::ui::TextArea* area() const { return m_area; }

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;
    bool acceptsPointer() const override { return true; }

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;

private:
    cutefish::ui::TextArea* m_area;
};

// A setting: its name at the start and its control at the end, as the
// rows of Settings' pages. A combo box's chevron and a switch end at the
// card's padding.
class SettingRow : public CardRow
{
public:
    explicit SettingRow(std::string label);

    cutefish::ui::Label* label() const { return m_label; }

    template<typename T, typename... Args>
    T* setControl(Args&&... args)
    {
        T* control = addChild<T>(std::forward<Args>(args)...);
        m_control = control;
        requestLayout();
        return control;
    }
    cutefish::ui::View* control() const { return m_control; }

    // A sentence under the name, wrapped, for a setting that needs
    // explaining; empty for none. Named as the row's name and "Detail".
    void setDetail(std::string text);
    cutefish::ui::Label* detail() const { return m_detail; }

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;

private:
    double controlWidth() const;
    double textWidth(double width) const;

    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_detail = nullptr;
    cutefish::ui::View* m_control = nullptr;
};

} // namespace passwords::ui
