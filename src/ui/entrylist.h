// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/entryrows.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class HeaderBackdrop;
class ListView;
}

namespace passwords::ui {

class EmptyState;
class EntryHeaderCell;
class EntryListRow;
class EntryTableHeader;

// The window's middle column: the entries of the sidebar's selection that
// match the search, one row each, under the header. Only the rows in sight
// have views. The list is named "entries:list", a row "entries:row:<n>" by
// its index with its "entries:title:<n>", "entries:subtitle:<n>" and
// "entries:favourite:<n>" (rows out of sight keep the name hidden until
// they are reused),
// and the empty state "entries:empty". Up, Down, Home,
// End, Page Up and Page Down move the selection; Return or a double click
// activates the selected entry.
//
// The compact list is a table: each entry on one short line, its title,
// user name, website and date modified in columns, as many as the width
// has room for (tableColumns()), every other row tinted. Over the rows, fixed
// while they scroll, the header "entries:header" holds the columns' titles
// "entries:header:<column>" (title, userName, website, modified), the sorted
// one with an arrow ("entries:header:<column>:arrow"); a click on one asks
// for the list sorted by it, the other way round when it is already. A row's
// cells are "entries:title:<n>", "entries:subtitle:<n>" (the user name, or
// the recommendation in Security, whose column is titled so),
// "entries:website:<n>" and "entries:modified:<n>".
class EntryList : public cutefish::ui::View
{
public:
    // What the empty list says.
    enum class Empty {
        // The sidebar's selection holds no entries.
        NoEntries,
        // None of them match the search.
        NoResults,
        // Codes, Security and Deleted, with nothing in them.
        NoCodes,
        NoRecommendations,
        NothingDeleted,
    };

    EntryList();
    ~EntryList() override;

    // Keeps the selected entry selected when it is still there; otherwise
    // nothing is selected and selectionChanged tells a null UUID.
    void setRows(std::vector<EntryRow> rows);
    const std::vector<EntryRow>& rows() const { return m_rows; }
    void setEmpty(Empty empty, std::string query = {});

    // Keeps the selection, brought into sight.
    void setCompact(bool compact);
    bool isCompact() const { return m_compact; }

    // The order the table's header shows, without telling sortRequested.
    void setSortOrder(SortOrder order);
    SortOrder sortOrder() const { return m_sortOrder; }

    // Selects the entry without telling selectionChanged, and brings it into
    // sight; a UUID that is not listed selects nothing.
    void setSelected(const model::Uuid& uuid);
    // Null while nothing is selected.
    model::Uuid selected() const;
    std::optional<size_t> selectedIndex() const { return m_selectedIndex; }

    // Moves the selection by rows, as the arrow keys do, from the search field.
    void moveSelection(int rows);
    // Selects the entry as the user's hand does, brought into sight and told,
    // asking canSelect first.
    void selectByUser(const model::Uuid& uuid);

    // Asked before the user's hand selects another entry; false keeps the
    // selection as it is, and the press or key does nothing more.
    std::function<bool(const model::Uuid& uuid)> canSelect;

    void retranslate();

    cutefish::ui::ListView* listView() const { return m_list; }

    // The user selected another entry, or the selected one went away (null).
    cutefish::base::Signal<model::Uuid> selectionChanged;
    cutefish::base::Signal<model::Uuid> activated;
    // A right press on a row, which selects it first; in window coordinates.
    cutefish::base::Signal<model::Uuid, cutefish::ui::PointF> contextMenuRequested;
    // A click on a column's title in the table's header: the order it asks for.
    cutefish::base::Signal<SortOrder> sortRequested;

    bool acceptsFocus() const override { return true; }

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    bool keyPress(const cutefish::ui::KeyEvent& event) override;

private:
    friend class EntryHeaderCell;
    friend class EntryListRow;

    void rowPressed(size_t index, const cutefish::ui::PointerEvent& event, cutefish::ui::PointF windowPosition);
    // Selects the row by the user's hand: brought into sight, and told;
    // false when canSelect kept it from moving.
    bool selectIndex(size_t index);
    void updateEmpty();
    void updateHeader();
    void headerClicked(int column);
    // Where the rows start: under the window's header, and in the table
    // under the column titles too.
    double topMargin() const;
    bool showsTableHeader() const;
    size_t pageRows() const;

    std::vector<EntryRow> m_rows;
    std::optional<size_t> m_selectedIndex;
    bool m_scrollPending = false;
    bool m_compact = false;
    SortOrder m_sortOrder;
    Empty m_empty = Empty::NoEntries;
    std::string m_query;
    cutefish::ui::ListView* m_list;
    cutefish::ui::HeaderBackdrop* m_backdrop;
    EntryTableHeader* m_header;
    EmptyState* m_emptyState;
};

} // namespace passwords::ui
