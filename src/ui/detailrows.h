// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/view.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cutefish::ui {
class Label;
}

namespace passwords::ui {

class GlyphButton;
class LinkLabel;

// The glyph inside a glyph button's box is this far from the box's edge.
double glyphInset();
// Places the buttons from the row's end leftwards, each glyph's drawing,
// not its box, ending at the card's padding; returns where the first one
// starts.
double placeTrailing(const std::vector<cutefish::ui::View*>& buttons, double width, double height, double scale);

// A row of a card: a separator under it, inset by the card's padding, unless
// it is the card's last row.
class CardRow : public cutefish::ui::View
{
public:
    void setSeparatorVisible(bool visible);

protected:
    void paint(cutefish::ui::Painter& painter) override;

private:
    bool m_separatorVisible = true;
};

// A field of the entry: its name at the start and its value at the end. A
// protected value shows as dots until setRevealed(), which the row's menu
// asks for; the pointer over it reveals nothing. A click on the row asks
// for what it offers.
class FieldRow : public CardRow
{
public:
    FieldRow(std::string name, std::string label, std::string value, bool isProtected);

    const std::string& key() const { return m_key; }
    bool isProtected() const { return m_protected; }
    void setRevealed(bool revealed);
    bool isRevealed() const { return m_revealed; }
    // The value as the row shows it now.
    std::string shownValue() const;

    // A left click, in window coordinates.
    std::function<void(cutefish::ui::PointF position)> onClicked;

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;
    bool acceptsPointer() const override { return true; }

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;
    void pointerRelease(const cutefish::ui::PointerEvent& event) override;

private:
    void updateValue();

    std::string m_key;
    std::string m_value;
    bool m_protected;
    bool m_revealed = false;
    bool m_pressed = false;
    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_valueLabel;
};

// A fact about the entry that offers nothing, its name at the start and its
// value at the end, as the group it is in.
class InfoRow : public CardRow
{
public:
    InfoRow(std::string name, std::string label, std::string value);

    cutefish::ui::SizeF sizeHint() const override;

protected:
    void layout() override;

private:
    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_value;
};

// How much of a one-time code's period is left: a ring that empties.
class CountdownRing : public cutefish::ui::View
{
public:
    // From 0 to 1.
    void setFraction(double fraction);
    double fraction() const { return m_fraction; }

    cutefish::ui::SizeF sizeHint() const override;

protected:
    void paint(cutefish::ui::Painter& painter) override;

private:
    double m_fraction = 0;
};

// The current one-time code in groups of digits at the end, with the time
// it has left; a click copies it.
class CodeRow : public CardRow
{
public:
    explicit CodeRow(std::string label);

    void setCode(const std::string& code, double fractionRemaining);
    std::string shownCode() const;
    CountdownRing* ring() const { return m_ring; }

    std::function<void()> onCopy;

    cutefish::ui::SizeF sizeHint() const override;
    bool acceptsPointer() const override { return true; }

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;
    void pointerRelease(const cutefish::ui::PointerEvent& event) override;

private:
    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_code;
    CountdownRing* m_ring;
    bool m_pressed = false;
};

// A security recommendation over the entry's fields: a glyph, a heading,
// why, and the button that starts changing the password.
class RecommendationCard : public cutefish::ui::View
{
public:
    RecommendationCard(std::string heading, std::string text, std::string action);

    // A quieter link under the button.
    void setSecondaryAction(std::string text, std::function<void()> action);

    std::function<void()> onAction;

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    cutefish::ui::View* m_glyph;
    cutefish::ui::Label* m_heading;
    cutefish::ui::Label* m_text;
    cutefish::ui::View* m_button;
    LinkLabel* m_secondary = nullptr;
};

// An attachment: its glyph, its name, its size, and the save action while
// the pointer is over it.
class AttachmentRow : public CardRow
{
public:
    AttachmentRow(std::string name, std::string size);

    std::function<void()> onSave;

    cutefish::ui::SizeF sizeHint() const override;
    bool acceptsPointer() const override { return true; }

protected:
    void layout() override;
    void hoverChanged() override;

private:
    cutefish::ui::View* m_glyph;
    cutefish::ui::Label* m_name;
    cutefish::ui::Label* m_size;
    GlyphButton* m_save;
};

// An app that may use a keyring item: its name over its path, a quiet
// "Read only" when it may not change the item, and a button that takes
// the access away.
class AppAccessRow : public CardRow
{
public:
    AppAccessRow(size_t index, std::string name, std::string detail, bool readOnly = false);

    GlyphButton* removeButton() const { return m_remove; }
    std::function<void()> onRemove;

    cutefish::ui::SizeF sizeHint() const override;

protected:
    void layout() override;

private:
    cutefish::ui::Label* m_name;
    cutefish::ui::Label* m_detail;
    cutefish::ui::Label* m_readOnly;
    GlyphButton* m_remove;
};

// The notes, wrapped, in a padded card.
class NotesCard : public cutefish::ui::View
{
public:
    explicit NotesCard(std::string notes);

    cutefish::ui::Label* label() const { return m_label; }

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    cutefish::ui::Label* m_label;
};

} // namespace passwords::ui
