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

// A field of the entry: its name over its value, and its actions at the end.
// A protected value shows as dots until revealed. The copy action shows
// while the pointer is over the row, as Settings' row actions do; the reveal
// and open actions always show.
class FieldRow : public CardRow
{
public:
    FieldRow(std::string name, std::string label, std::string value, bool isProtected);

    const std::string& key() const { return m_key; }
    void setRevealed(bool revealed);
    bool isRevealed() const { return m_revealed; }
    // An open action for a website.
    void setOpenable(bool openable);
    // The value as the row shows it now.
    std::string shownValue() const;

    std::function<void()> onCopy;
    std::function<void()> onOpen;
    std::function<void(bool revealed)> onRevealToggled;

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;
    bool acceptsPointer() const override { return true; }

protected:
    void layout() override;
    void hoverChanged() override;

private:
    void updateValue();

    std::string m_key;
    std::string m_value;
    bool m_protected;
    bool m_revealed = false;
    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_valueLabel;
    GlyphButton* m_reveal = nullptr;
    GlyphButton* m_open = nullptr;
    GlyphButton* m_copy;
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

// The current one-time code in groups of digits, the time it has left, and
// its copy action.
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
    void hoverChanged() override;

private:
    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_code;
    CountdownRing* m_ring;
    GlyphButton* m_copy;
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
