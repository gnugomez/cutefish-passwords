// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/sidebaritems.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>
#include <string>
#include <vector>

namespace cutefish::ui {
class ScrollView;
}

namespace passwords::ui {

class SidebarHeading;
class SidebarList;
class SidebarPlace;

// The window's first column: the categories as tiles two to a row, each with
// its count, then the groups as an indented tree and the tags, under section
// headings, each with its count. A tile or line is named "sidebar:" and its
// id, its glyph, label and count "sidebar:glyph:", "sidebar:label:" and
// "sidebar:count:" and the id. The Groups heading ends in a New Group
// button, "sidebar:newGroup".
// A click selects a line; Up, Down, Home and End move the selection while the
// sidebar has the keyboard.
class Sidebar : public cutefish::ui::View
{
public:
    Sidebar();
    ~Sidebar() override;

    void setItems(std::vector<SidebarItem> items);
    const std::vector<SidebarItem>& items() const { return m_items; }

    // The selected line, without telling selectionChanged; an id that is not
    // there selects nothing.
    void setCurrent(const std::string& id);
    const std::string& current() const { return m_current; }

    // Takes the fixed lines' text again after the language changed.
    void retranslate();

    // Selects the line as the user's hand does, told and brought into
    // sight, asking canSelect first.
    void selectByUser(const std::string& id);

    // Asked before the user's hand selects another line; false keeps the
    // selection as it is.
    std::function<bool(const std::string& id)> canSelect;

    // A line chosen by the user, by click or key.
    cutefish::base::Signal<std::string> selectionChanged;
    // A right press on a line or a heading, which does not select it, or
    // on the empty space around them (an empty id); in window coordinates.
    // The caller offers what fits the line, as for a group.
    cutefish::base::Signal<std::string, cutefish::ui::PointF> contextMenuRequested;
    // The Groups heading's button: a group at the top level.
    cutefish::base::Signal<> newGroupRequested;

    bool acceptsFocus() const override { return true; }
    bool acceptsPointer() const override { return true; }

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    bool keyPress(const cutefish::ui::KeyEvent& event) override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;

private:
    friend class SidebarHeading;
    friend class SidebarList;
    friend class SidebarPlace;

    void rowPressed(SidebarPlace* row);
    void select(SidebarPlace* row);

    std::vector<SidebarItem> m_items;
    std::string m_current;
    cutefish::ui::ScrollView* m_scroll;
    SidebarList* m_list;
    // The selectable lines, in order.
    std::vector<SidebarPlace*> m_rows;
};

} // namespace passwords::ui
