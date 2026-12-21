// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/entryeditdata.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>

namespace cutefish::ui {
class SidebarDivider;
}

namespace passwords::ui {

class EntryDetail;
class EntryEditor;
class EntryList;
class Sidebar;

// The unlocked database: the sidebar, the entry list and the selected entry
// side by side, the first two resized by dragging their edges, a double
// click on an edge putting back its default width. The list keeps a width of
// its own in its normal and its compact form; it grows as far as leaves the
// entry metrics::detailMinimumWidth, and in a narrowing window gives way
// down to its minimum before the entry does. While an
// entry is edited the editor takes the entry's column; the user moving the
// list's or the sidebar's selection first leaves the editor, after the
// editor's confirmation when something changed (the editor then tells
// cancelRequested), and the selection moves once it has.
class BrowserView : public cutefish::ui::View
{
public:
    BrowserView();
    ~BrowserView() override;

    Sidebar& sidebar() const { return *m_sidebar; }
    EntryList& entryList() const { return *m_list; }
    EntryDetail& entryDetail() const { return *m_detail; }
    EntryEditor& entryEditor() const { return *m_editor; }

    // The editor in place of the details, with the data, its title focused.
    void beginEditing(EntryEditData data, bool isNew = false);
    // The details again.
    void endEditing();
    bool isEditing() const { return m_editing; }

    // Widths in logical pixels, kept within their ranges.
    void setSidebarWidth(double width);
    double sidebarWidth() const { return m_sidebarWidth; }
    // The list's normal and compact widths, whichever form it shows.
    void setListWidth(double width);
    double listWidth() const { return m_listWidth; }
    void setCompactListWidth(double width);
    double compactListWidth() const { return m_compactListWidth; }
    // The list in its compact form, a table, at the compact width.
    void setCompactList(bool compact);
    // Where the columns end at the view's width, on whole device pixels: in
    // a narrow window the list gives way so the entry keeps some room.
    double sidebarEdge() const;
    double listEdge() const;

    // After the user finished dragging an edge, for a caller that keeps the widths.
    cutefish::base::Signal<> columnsResized;
    // While an edge is dragged, for the header above the columns.
    std::function<void()> onColumnsMoved;
    // The entry shown changed, editing began or ended, or the editor's
    // canSave() changed: for the header's Edit, Cancel and Save.
    std::function<void()> onEditStateChanged;

protected:
    void layout() override;

private:
    class ColumnEdge;
    class ListDivider;

    // Beyond any screen: the list's width is otherwise bound by the window's.
    static constexpr double kListWidthLimit = 10000;

    void setCurrentListWidth(double width);
    void setWidth(double& field, double width);
    double minimumListWidth() const;
    // What leaves the entry its minimum at the view's width.
    double maximumListWidth() const;

    Sidebar* m_sidebar;
    EntryList* m_list;
    EntryDetail* m_detail;
    EntryEditor* m_editor;
    bool m_editing = false;
    ColumnEdge* m_listEdge;
    cutefish::ui::SidebarDivider* m_sidebarDivider;
    ListDivider* m_listDivider;
    double m_sidebarWidth;
    double m_listWidth;
    double m_compactListWidth;
};

} // namespace passwords::ui
