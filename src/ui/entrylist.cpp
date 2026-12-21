// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entrylist.h"

#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "base/locale.h"
#include "ui/color_provider.h"
#include "ui/header_backdrop.h"
#include "ui/keys.h"
#include "ui/icon.h"
#include "ui/label.h"
#include "ui/list_view.h"
#include "ui/painter.h"
#include "ui/scroll_bar.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

// A favourite's star at the end of the title's line.
static constexpr double kStar = 12;
static constexpr double kCompactStar = 10;
// The table's arrow beside the sorted column's title, as the file manager's.
static constexpr double kArrow = 12;
static constexpr double kArrowGap = 4;

static constexpr const char* kColumnNames[TableColumns::count] = {"title", "userName", "website", "modified"};

static SortOrder::Key keyOfColumn(int column)
{
    switch (column) {
    case TableColumns::UserName:
        return SortOrder::Key::UserName;
    case TableColumns::Website:
        return SortOrder::Key::Website;
    case TableColumns::Modified:
        return SortOrder::Key::DateEdited;
    default:
        return SortOrder::Key::Title;
    }
}

// Where a compact row's title starts, after its tile; the Title column's
// header starts there too.
static double tableTitleX()
{
    return metrics::listRowPadding + metrics::compactTile + Theme::current().smallSpacing + 2;
}

// The table's secondary text, and its column titles, as the file manager's:
// a step under the body text.
static double tableFontSize()
{
    return Theme::current().fontSize() - 1;
}

// As the detail's dates.
static std::string shortDate(model::Time time)
{
    using cutefish::base::DateTime;
    using cutefish::base::Locale;
    if (time == 0)
        return {};
    return Locale::system().toString(DateTime::fromSecondsSinceEpoch(time).date, Locale::FormatType::Short);
}

// One entry: its letter tile, its title and under it the user name or host,
// or in the compact list a table row of its columns.
class EntryListRow : public View
{
public:
    explicit EntryListRow(EntryList& list)
        : m_list(list)
    {
        setTracksHover(true);
        m_tile = addChild<LetterTile>(metrics::listTile);
        m_title = addChild<Label>();
        m_title->setWeight(500);
        m_title->setElide(Label::Elide::Right);
        m_subtitle = addChild<Label>();
        m_subtitle->setFontSize(Theme::current().fontSize() - 1);
        m_subtitle->setElide(Label::Elide::Right);
        m_star = addChild<Icon>("favourite-filled", kStar);
        m_star->setVisible(false);
        m_website = addChild<Label>();
        m_website->setFontSize(tableFontSize());
        m_website->setElide(Label::Elide::Right);
        m_website->setVisible(false);
        m_modified = addChild<Label>();
        m_modified->setFontSize(tableFontSize());
        m_modified->setFontFeatures({{"tnum", 1}});
        m_modified->setElide(Label::Elide::Right);
        m_modified->setVisible(false);
    }

    void bind(size_t index, const EntryRow& row, bool selected, bool compact)
    {
        // The stripes go by the index, which a reused row changes.
        if (index % 2 != m_index % 2 || compact != m_compact)
            requestPaint();
        m_index = index;
        m_compact = compact;
        m_tile->setSize(compact ? metrics::compactTile : metrics::listTile);
        setName("entries:row:" + std::to_string(index));
        m_tile->setText(row.title);
        m_title->setText(row.title.empty() ? std::string(tr("Untitled")) : row.title);
        m_subtitle->setText(compact ? userNameCell(row) : row.subtitle);
        m_subtitle->setVisible(!m_subtitle->text().empty());
        m_warning = row.subtitleIsWarning;
        m_star->setVisible(row.favourite);
        // The cells only the table shows are filled only for it, the date
        // formatted once per entry bound rather than per paint.
        if (compact) {
            m_website->setText(row.website);
            if (row.modified != m_modifiedTime || m_modified->text().empty()) {
                m_modifiedTime = row.modified;
                m_modified->setText(shortDate(row.modified));
            }
        }
        m_website->setVisible(compact && !row.website.empty());
        m_modified->setVisible(compact && !m_modified->text().empty());
        const std::string number = std::to_string(index);
        m_title->setName("entries:title:" + number);
        m_subtitle->setName("entries:subtitle:" + number);
        m_star->setName("entries:favourite:" + number);
        m_website->setName("entries:website:" + number);
        m_modified->setName("entries:modified:" + number);
        if (selected != m_selected) {
            m_selected = selected;
            requestPaint();
        }
        m_tile->setSelected(selected);
        requestLayout();
    }

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        const Theme& theme = Theme::current();
        m_title->setColor(m_selected ? theme.highlightedText : theme.text);
        m_star->setColor(m_selected ? ColorRecipe(theme.highlightedText) : ColorRecipe(PasswordsColor::CategoryFavourites));
        if (m_selected)
            m_subtitle->setColor(theme.highlightedText.withAlpha(0.8));
        else
            m_subtitle->setColor(m_warning ? ColorRecipe(ColorId::DestructiveAction) : ColorRecipe(ColorId::DisabledText));
        for (Label* cell : {m_website, m_modified}) {
            if (m_selected)
                cell->setColor(theme.highlightedText.withAlpha(0.8));
            else
                cell->setColor(ColorId::DisabledText);
        }
        if (m_compact)
            layoutCompact();
        else
            layoutTall();
    }

    void layoutTall()
    {
        const Theme& theme = Theme::current();
        const double scale = scaleOf(this);
        const double height = geometry().height;
        const double tile = metrics::listTile;
        const double padding = metrics::listRowPadding;
        m_tile->setGeometry({padding, snap((height - tile) / 2, scale), tile, tile});

        const double x = padding + tile + theme.largeSpacing - 2;
        const double width = std::max(0.0, geometry().width - x - padding);
        const double titleWidth = m_star->isVisible() ? std::max(0.0, width - kStar - theme.smallSpacing) : width;
        const double titleHeight = std::ceil(m_title->sizeHint().height);
        const double subtitleHeight = m_subtitle->isVisible() ? std::ceil(m_subtitle->sizeHint().height) : 0;
        const double top = snap((height - titleHeight - subtitleHeight) / 2, scale);
        m_title->setGeometry({x, top, titleWidth, titleHeight});
        m_subtitle->setGeometry({x, top + titleHeight, width, subtitleHeight});
        if (m_star->isVisible())
            m_star->setGeometry({snap(x + width - kStar, scale), snap(top + (titleHeight - kStar) / 2, scale), kStar, kStar});
    }

    // A table row: the tile and the title, the star at the Title column's
    // end, then the columns the width has room for, every text on the
    // title's baseline and cut short at its column's end.
    void layoutCompact()
    {
        const double scale = scaleOf(this);
        const double height = geometry().height;
        const double tile = metrics::compactTile;
        const double padding = metrics::listRowPadding;
        const TableColumns columns = tableColumns(geometry().width);
        m_tile->setGeometry({padding, snap((height - tile) / 2, scale), tile, tile});

        const double x = tableTitleX();
        const double end = std::max(x, columns.width[TableColumns::Title] - padding);
        double titleWidth = end - x;
        if (m_star->isVisible()) {
            m_star->setGeometry({snap(end - kCompactStar, scale), snap((height - kCompactStar) / 2, scale),
                                 kCompactStar, kCompactStar});
            titleWidth = std::max(0.0, titleWidth - kCompactStar - Theme::current().smallSpacing);
        }
        const double titleHeight = std::ceil(m_title->sizeHint().height);
        const double baseline = snap((height - titleHeight) / 2, scale) + m_title->baselineOffset();
        m_title->setGeometry({x, baseline - m_title->baselineOffset(), titleWidth, titleHeight});

        const std::pair<Label*, int> cells[] = {
            {m_subtitle, TableColumns::UserName},
            {m_website, TableColumns::Website},
            {m_modified, TableColumns::Modified},
        };
        for (const auto& [label, column] : cells) {
            if (!columns.shown[column] || label->text().empty()) {
                label->setVisible(false);
                continue;
            }
            label->setVisible(true);
            label->setGeometry({columns.x[column] + padding, snap(baseline - label->baselineOffset(), scale),
                                std::max(0.0, columns.width[column] - 2 * padding),
                                std::ceil(label->sizeHint().height)});
        }
    }

    void paint(Painter& painter) override
    {
        const Theme& theme = Theme::current();
        const RoundedShape shape{m_compact ? theme.smallRadius : theme.mediumRadius, 0, themeCorners()};
        if (m_selected)
            painter.drawRoundedRect(localRect(), shape, theme.highlight);
        else if (m_pressed)
            painter.drawRoundedRect(localRect(), shape, color(ColorId::ItemPressed));
        else if (isHovered())
            painter.drawRoundedRect(localRect(), shape, color(PasswordsColor::RowHovered));
        else if (m_compact && m_index % 2 == 1)
            painter.drawRoundedRect(localRect(), shape, color(PasswordsColor::AlternateRow));
    }

    void hoverChanged() override { requestPaint(); }

    void pointerPress(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Left) {
            m_pressed = true;
            requestPaint();
        }
        m_list.rowPressed(m_index, event, mapToWindow(event.position));
    }

    void pointerRelease(const PointerEvent&) override
    {
        if (!m_pressed)
            return;
        m_pressed = false;
        requestPaint();
    }

private:
    EntryList& m_list;
    size_t m_index = 0;
    bool m_selected = false;
    bool m_pressed = false;
    bool m_warning = false;
    bool m_compact = false;
    model::Time m_modifiedTime = 0;
    LetterTile* m_tile;
    Label* m_title;
    // The user name, the host or the recommendation; in the table its
    // User Name column.
    Label* m_subtitle;
    Icon* m_star;
    Label* m_website;
    Label* m_modified;
};

// One column's title in the table's header, which sorts by the column.
class EntryHeaderCell : public View
{
public:
    EntryHeaderCell(EntryList& list, int column)
        : column(column)
        , m_list(list)
    {
        setName(std::string("entries:header:") + kColumnNames[column]);
        m_title = addChild<Label>();
        m_title->setFontSize(tableFontSize());
        m_title->setElide(Label::Elide::Right);
        m_arrow = addChild<Icon>("chevron-up", kArrow);
        m_arrow->setName(std::string("entries:header:") + kColumnNames[column] + ":arrow");
        m_arrow->setVisible(false);
    }

    const int column;

    void setTitle(std::string title) { m_title->setText(std::move(title)); }
    const std::string& title() const { return m_title->text(); }

    // The title starts this far into the cell.
    void setInset(double inset)
    {
        m_inset = inset;
        requestLayout();
    }

    void setSorted(bool sorted, bool ascending)
    {
        m_arrow->setVisible(sorted);
        m_arrow->setIconName(ascending ? "chevron-up" : "chevron-down");
        const Theme& theme = Theme::current();
        m_title->setWeight(sorted ? 600 : 400);
        m_title->setColor(sorted ? theme.text : theme.disabledText);
        m_arrow->setColor(sorted ? theme.text : theme.disabledText);
        requestLayout();
    }

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double height = geometry().height;
        const double room = std::max(0.0, geometry().width - m_inset - metrics::listRowPadding);
        const double arrow = m_arrow->isVisible() ? kArrow + kArrowGap : 0;
        const SizeF hint = m_title->sizeHint();
        const double titleWidth = std::max(0.0, std::min(std::ceil(hint.width), room - arrow));
        const double titleHeight = std::ceil(hint.height);
        m_title->setGeometry({m_inset, snap((height - titleHeight) / 2, scale), titleWidth, titleHeight});
        // On the window's device pixels: the cell itself may not start on one.
        const PointF origin = mapToWindow({});
        m_arrow->setGeometry({snap(origin.x + m_inset + titleWidth + kArrowGap, scale) - origin.x,
                              snap(origin.y + (height - kArrow) / 2, scale) - origin.y, kArrow, kArrow});
    }

    void pointerPress(const PointerEvent& event) override { m_pressed = event.button == MouseButton::Left; }

    void pointerRelease(const PointerEvent& event) override
    {
        if (!m_pressed)
            return;
        m_pressed = false;
        if (localRect().contains(event.position))
            m_list.headerClicked(column);
    }

private:
    EntryList& m_list;
    Label* m_title;
    Icon* m_arrow;
    double m_inset = 0;
    bool m_pressed = false;
};

// The table's column titles over its rows, fixed while they scroll, its
// columns those of the rows beneath.
class EntryTableHeader : public View
{
public:
    explicit EntryTableHeader(EntryList& list)
    {
        setName("entries:header");
        for (int column = 0; column < TableColumns::count; ++column)
            m_cells[column] = addChild<EntryHeaderCell>(list, column);
    }

    EntryHeaderCell* cell(int column) const { return m_cells[column]; }

    void update(SortOrder order, bool warnings)
    {
        for (EntryHeaderCell* cell : m_cells)
            cell->setSorted(keyOfColumn(cell->column) == order.key, order.ascending);
        m_cells[TableColumns::Title]->setTitle(tr("Title"));
        m_cells[TableColumns::UserName]->setTitle(warnings ? tr("Recommendation") : tr("User Name"));
        m_cells[TableColumns::Website]->setTitle(tr("Website"));
        m_cells[TableColumns::Modified]->setTitle(tr("Date Edited"));
        requestLayout();
    }

protected:
    void layout() override
    {
        // The rows' own width, inside the list's margins.
        const double margin = metrics::listMargin;
        const double width = std::max(0.0, geometry().width - 2 * margin);
        const TableColumns columns = tableColumns(width);
        const double height = geometry().height;
        for (EntryHeaderCell* cell : m_cells) {
            const int column = cell->column;
            cell->setVisible(columns.shown[column]);
            cell->setInset(column == TableColumns::Title ? tableTitleX() : metrics::listRowPadding);
            cell->setGeometry({margin + columns.x[column], 0, columns.width[column], height});
        }
    }

    void paint(Painter& painter) override
    {
        const double margin = metrics::listMargin;
        paintHeaderEdge(painter, margin, geometry().height, std::max(0.0, geometry().width - 2 * margin));
    }

private:
    EntryHeaderCell* m_cells[TableColumns::count];
};

// A list that says when it has measured its rows, the first moment it can
// scroll to one.
class EntryListView : public ListView
{
public:
    std::function<void()> onLaidOut;

protected:
    void layout() override
    {
        ListView::layout();
        if (onLaidOut)
            onLaidOut();
    }
};

EntryList::EntryList()
{
    setName("entries");
    auto* list = addChild<EntryListView>();
    list->onLaidOut = [this] {
        if (m_scrollPending && m_selectedIndex) {
            m_scrollPending = false;
            m_list->scrollToRow(*m_selectedIndex);
        }
    };
    m_list = list;
    m_list->setName("entries:list");
    // The list itself takes the keyboard, for its selection.
    m_list->setClickFocusOnly(true);
    m_list->setRowHeight(metrics::listRowHeight);
    m_list->setSpacing(metrics::listRowGap);
    m_list->setMargins({metrics::listMargin, metrics::headerHeight, metrics::listMargin, metrics::listMargin});
    m_list->setVerticalBarPadding(metrics::headerHeight + ScrollBar::inset, ScrollBar::inset);
    m_list->createItem = [this] { return std::make_unique<EntryListRow>(*this); };
    m_list->bindItem = [this](View* item, size_t row) {
        if (row < m_rows.size())
            static_cast<EntryListRow*>(item)->bind(row, m_rows[row], m_selectedIndex == row, m_compact);
    };
    m_backdrop = addChild<HeaderBackdrop>(m_list);
    m_backdrop->setSeparatorVisible(false);
    m_header = addChild<EntryTableHeader>(*this);
    m_header->setVisible(false);
    m_emptyState = addChild<EmptyState>();
    m_emptyState->setName("entries:empty");
    m_emptyState->setTopInset(metrics::headerHeight);
    updateEmpty();
}

EntryList::~EntryList() = default;

void EntryList::setRows(std::vector<EntryRow> rows)
{
    const model::Uuid previous = selected();
    m_rows = std::move(rows);
    m_selectedIndex.reset();
    if (!previous.isNull()) {
        for (size_t i = 0; i < m_rows.size(); ++i) {
            if (m_rows[i].uuid == previous) {
                m_selectedIndex = i;
                break;
            }
        }
    }
    m_list->setRowCount(m_rows.size());
    m_list->reload();
    updateEmpty();
    updateHeader();
    if (!previous.isNull() && !m_selectedIndex)
        selectionChanged.emit(model::Uuid{});
}

void EntryList::setCompact(bool compact)
{
    if (compact == m_compact)
        return;
    m_compact = compact;
    // Only the rows in sight are bound again; the others take the mode
    // when they are reused.
    m_list->setSpacing(compact ? metrics::compactRowGap : metrics::listRowGap);
    m_list->setRowHeight(compact ? metrics::compactRowHeight : metrics::listRowHeight);
    const double top = topMargin();
    m_list->setMargins({metrics::listMargin, top, metrics::listMargin, metrics::listMargin});
    m_list->setVerticalBarPadding(top + ScrollBar::inset, ScrollBar::inset);
    updateHeader();
    requestLayout();
    m_list->reload();
    m_scrollPending = m_selectedIndex.has_value();
    m_list->requestLayout();
}

void EntryList::setSortOrder(SortOrder order)
{
    if (order == m_sortOrder)
        return;
    m_sortOrder = order;
    updateHeader();
}

double EntryList::topMargin() const
{
    return metrics::headerHeight + (m_compact ? metrics::tableHeaderHeight : 0);
}

bool EntryList::showsTableHeader() const
{
    return m_compact && !m_rows.empty();
}

void EntryList::updateHeader()
{
    if (m_header->isVisible() != showsTableHeader()) {
        m_header->setVisible(showsTableHeader());
        requestLayout();
    }
    if (!m_header->isVisible())
        return;
    m_header->update(m_sortOrder, m_rows.front().subtitleIsWarning);
}

void EntryList::headerClicked(int column)
{
    const SortOrder::Key key = keyOfColumn(column);
    SortOrder order{key, startsAscending(key)};
    if (m_sortOrder.key == key)
        order.ascending = !m_sortOrder.ascending;
    sortRequested.emit(order);
}

void EntryList::setEmpty(Empty empty, std::string query)
{
    m_empty = empty;
    m_query = std::move(query);
    updateEmpty();
}

void EntryList::setSelected(const model::Uuid& uuid)
{
    m_selectedIndex.reset();
    if (!uuid.isNull()) {
        for (size_t i = 0; i < m_rows.size(); ++i) {
            if (m_rows[i].uuid == uuid) {
                m_selectedIndex = i;
                break;
            }
        }
    }
    m_list->reload();
    // Before the first layout the list has no height to scroll in.
    m_scrollPending = m_selectedIndex.has_value();
    m_list->requestLayout();
}

model::Uuid EntryList::selected() const
{
    return m_selectedIndex ? m_rows[*m_selectedIndex].uuid : model::Uuid{};
}

void EntryList::moveSelection(int rows)
{
    if (m_rows.empty() || rows == 0)
        return;
    if (!m_selectedIndex) {
        selectIndex(0);
        return;
    }
    const auto target = std::clamp<int64_t>(int64_t(*m_selectedIndex) + rows, 0, int64_t(m_rows.size()) - 1);
    selectIndex(size_t(target));
}

void EntryList::retranslate()
{
    updateEmpty();
    updateHeader();
    m_list->reload();
}

void EntryList::updateEmpty()
{
    switch (m_empty) {
    case Empty::NoResults:
        m_emptyState->setTexts(tr("No Results"),
                               m_query.empty() ? std::string()
                                               : format(tr("Nothing matches “{query}”."), {{"query", m_query}}));
        break;
    case Empty::NoCodes:
        m_emptyState->setTexts(tr("No Verification Codes"),
                               tr("Set up a code in a password’s Edit to see it here."));
        break;
    case Empty::NoRecommendations:
        m_emptyState->setTexts(tr("No Security Recommendations"),
                               tr("None of your passwords are weak or used more than once."));
        break;
    case Empty::NothingDeleted:
        m_emptyState->setTexts(tr("No Deleted Items"), tr("Passwords you delete stay here until you remove them."));
        break;
    case Empty::NoEntries:
        m_emptyState->setTexts(tr("No Passwords"), tr("Passwords you add show here."));
        break;
    }
    m_emptyState->setVisible(m_rows.empty());
}

void EntryList::selectByUser(const model::Uuid& uuid)
{
    for (size_t i = 0; i < m_rows.size(); ++i) {
        if (m_rows[i].uuid == uuid) {
            selectIndex(i);
            return;
        }
    }
}

bool EntryList::selectIndex(size_t index)
{
    if (index >= m_rows.size())
        return false;
    const bool changed = m_selectedIndex != index;
    if (changed && canSelect && !canSelect(m_rows[index].uuid))
        return false;
    m_selectedIndex = index;
    m_list->reload();
    m_list->scrollToRow(index);
    if (changed)
        selectionChanged.emit(m_rows[index].uuid);
    return true;
}

void EntryList::rowPressed(size_t index, const PointerEvent& event, PointF windowPosition)
{
    if (index >= m_rows.size())
        return;
    setFocus(FocusReason::Mouse);
    if (event.button == MouseButton::Right) {
        if (!selectIndex(index))
            return;
        contextMenuRequested.emit(m_rows[index].uuid, windowPosition);
        return;
    }
    if (event.button != MouseButton::Left)
        return;
    if (!selectIndex(index))
        return;
    if (event.clickCount == 2)
        activated.emit(m_rows[index].uuid);
}

size_t EntryList::pageRows() const
{
    const double pitch = m_list->rowHeight() + (m_compact ? metrics::compactRowGap : metrics::listRowGap);
    const double visible = std::max(0.0, m_list->geometry().height - topMargin() - metrics::listMargin);
    return std::max<size_t>(1, size_t(visible / pitch));
}

bool EntryList::keyPress(const KeyEvent& event)
{
    if (event.modifiers & (ControlModifier | AltModifier | SuperModifier))
        return false;
    if (m_rows.empty())
        return false;
    const size_t last = m_rows.size() - 1;
    const bool none = !m_selectedIndex;
    const size_t current = m_selectedIndex.value_or(0);
    switch (event.key) {
    case key::Up:
        selectIndex(none ? 0 : (current == 0 ? 0 : current - 1));
        return true;
    case key::Down:
        selectIndex(none ? 0 : std::min(last, current + 1));
        return true;
    case key::Home:
        selectIndex(0);
        return true;
    case key::End:
        selectIndex(last);
        return true;
    case key::PageUp:
        selectIndex(none ? 0 : current - std::min(current, pageRows()));
        return true;
    case key::PageDown:
        selectIndex(none ? 0 : std::min(last, current + pageRows()));
        return true;
    case key::Return:
    case key::KeypadEnter:
        if (m_selectedIndex)
            activated.emit(m_rows[*m_selectedIndex].uuid);
        return true;
    default:
        return false;
    }
}

void EntryList::layout()
{
    m_backdrop->setBaseColor(ColorId::Background);
    m_list->setGeometry(localRect());
    m_emptyState->setGeometry(localRect());
    // In the table the frosted bar runs under the column titles too.
    m_backdrop->setGeometry({0, 0, geometry().width, showsTableHeader() ? topMargin() : metrics::headerHeight});
    m_header->setGeometry({0, metrics::headerHeight, geometry().width, metrics::tableHeaderHeight});
    // Its arrow keeps to the window's pixels, which a move of the list shifts.
    m_header->requestLayout();
}

void EntryList::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
