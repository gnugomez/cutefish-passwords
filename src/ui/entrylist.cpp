// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entrylist.h"

#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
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
// Between the title and the user name on a compact row's one line.
static constexpr double kCompactGap = 6;
// Narrower than this, a compact row's user name is left out.
static constexpr double kCompactSubtitleMinimum = 24;

// One entry: its letter tile, its title and under it the user name or host,
// or both on one line in the compact list.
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
    }

    void bind(size_t index, const EntryRow& row, bool selected, bool compact)
    {
        m_index = index;
        m_compact = compact;
        m_tile->setSize(compact ? metrics::compactTile : metrics::listTile);
        setName("entries:row:" + std::to_string(index));
        m_tile->setText(row.title);
        m_title->setText(row.title.empty() ? std::string(tr("Untitled")) : row.title);
        m_subtitle->setText(row.subtitle);
        m_subtitle->setVisible(!row.subtitle.empty());
        m_warning = row.subtitleIsWarning;
        m_star->setVisible(row.favourite);
        const std::string number = std::to_string(index);
        m_title->setName("entries:title:" + number);
        m_subtitle->setName("entries:subtitle:" + number);
        m_star->setName("entries:favourite:" + number);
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

    // The tile, the title, the user name after it on the same baseline, and
    // the star at the end. The title gives way to the user name only down to
    // most of the line.
    void layoutCompact()
    {
        const Theme& theme = Theme::current();
        const double scale = scaleOf(this);
        const double height = geometry().height;
        const double tile = metrics::compactTile;
        const double padding = metrics::listRowPadding;
        m_tile->setGeometry({padding, snap((height - tile) / 2, scale), tile, tile});

        const double x = padding + tile + theme.smallSpacing + 2;
        const double end = std::max(x, geometry().width - padding);
        double width = end - x;
        if (m_star->isVisible()) {
            m_star->setGeometry({snap(end - kCompactStar, scale), snap((height - kCompactStar) / 2, scale),
                                 kCompactStar, kCompactStar});
            width = std::max(0.0, width - kCompactStar - theme.smallSpacing);
        }
        const SizeF title = m_title->sizeHint();
        double titleWidth = std::min(std::ceil(title.width), width);
        double subtitleWidth = 0;
        if (!m_subtitle->text().empty()) {
            const double subtitle = std::ceil(m_subtitle->sizeHint().width);
            if (titleWidth + kCompactGap + subtitle > width)
                titleWidth = std::min(titleWidth, std::max(width * 0.6, width - kCompactGap - subtitle));
            subtitleWidth = std::min(subtitle, std::max(0.0, width - titleWidth - kCompactGap));
            if (subtitleWidth < std::min(subtitle, kCompactSubtitleMinimum)) {
                subtitleWidth = 0;
                titleWidth = std::min(std::ceil(title.width), width);
            }
        }
        const double titleHeight = std::ceil(title.height);
        const double baseline = snap((height - titleHeight) / 2, scale) + m_title->baselineOffset();
        m_title->setGeometry({x, baseline - m_title->baselineOffset(), titleWidth, titleHeight});
        m_subtitle->setVisible(subtitleWidth > 0);
        if (subtitleWidth > 0) {
            m_subtitle->setGeometry({x + titleWidth + kCompactGap, snap(baseline - m_subtitle->baselineOffset(), scale),
                                     subtitleWidth, std::ceil(m_subtitle->sizeHint().height)});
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
    LetterTile* m_tile;
    Label* m_title;
    Label* m_subtitle;
    Icon* m_star;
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
    m_list->reload();
    m_scrollPending = m_selectedIndex.has_value();
    m_list->requestLayout();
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
    const double visible = std::max(0.0, m_list->geometry().height - metrics::headerHeight - metrics::listMargin);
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
    m_backdrop->setGeometry({0, 0, geometry().width, metrics::headerHeight});
}

void EntryList::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
