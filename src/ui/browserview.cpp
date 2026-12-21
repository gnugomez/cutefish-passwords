// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/browserview.h"

#include "ui/entrydetail.h"
#include "ui/entryeditor.h"
#include "ui/entrylist.h"
#include "ui/sidebar.h"
#include "ui/style.h"

#include "ui/painter.h"
#include "ui/sidebar_divider.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;

namespace passwords::ui {

static bool isInside(const View* view, const View* ancestor)
{
    for (; view; view = view->parent()) {
        if (view == ancestor)
            return true;
    }
    return false;
}

// The list's edge, whose double click puts back the default width of the
// list's form, normal or compact, rather than one fixed width.
class BrowserView::ListDivider : public SidebarDivider
{
public:
    ListDivider()
        : SidebarDivider(0, kListWidthLimit, metrics::listWidth)
    {
    }

    std::function<void()> onReset;

protected:
    void pointerPress(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Left && event.clickCount == 2) {
            if (onReset)
                onReset();
            return;
        }
        SidebarDivider::pointerPress(event);
    }
};

// The hairline between the list and the entry, above the list's header
// backdrop.
class BrowserView::ColumnEdge : public View
{
protected:
    void paint(Painter& painter) override { paintColumnEdge(painter, geometry().width, geometry().height); }
};

BrowserView::BrowserView()
    : m_sidebarWidth(metrics::sidebarWidth)
    , m_listWidth(metrics::listWidth)
    , m_compactListWidth(metrics::compactListWidth)
{
    setName("browser");
    m_sidebar = addChild<Sidebar>();
    m_list = addChild<EntryList>();
    m_detail = addChild<EntryDetail>();
    m_editor = addChild<EntryEditor>();
    m_editor->setVisible(false);
    m_listEdge = addChild<ColumnEdge>();
    m_sidebarDivider = addChild<SidebarDivider>(metrics::sidebarMinimumWidth, metrics::sidebarMaximumWidth,
                                                metrics::sidebarWidth);
    m_sidebarDivider->setName("browser:sidebarDivider");
    m_listDivider = addChild<ListDivider>();
    m_listDivider->setName("browser:listDivider");

    m_sidebarDivider->onResized = [this](double width) { setSidebarWidth(width); };
    m_sidebarDivider->onFinished = [this](double width) {
        setSidebarWidth(width);
        columnsResized.emit();
    };
    m_list->canSelect = [this](const model::Uuid& uuid) {
        if (!m_editing)
            return true;
        m_editor->requestCancel([this, uuid] {
            endEditing();
            m_list->selectByUser(uuid);
        });
        return false;
    };
    m_sidebar->canSelect = [this](const std::string& id) {
        if (!m_editing)
            return true;
        m_editor->requestCancel([this, id] {
            endEditing();
            m_sidebar->selectByUser(id);
        });
        return false;
    };

    m_detail->onEntryChanged = [this] {
        if (onEditStateChanged)
            onEditStateChanged();
    };
    m_editor->onCanSaveChanged = m_detail->onEntryChanged;

    // Dragged, the list takes no more than leaves the entry its room, so
    // the width kept is the width seen.
    m_listDivider->onResized = [this](double width) { setCurrentListWidth(std::min(width, maximumListWidth())); };
    m_listDivider->onFinished = [this](double width) {
        setCurrentListWidth(std::min(width, maximumListWidth()));
        columnsResized.emit();
    };
    m_listDivider->onReset = [this] {
        setCurrentListWidth(m_list->isCompact() ? metrics::compactListWidth : metrics::listWidth);
        columnsResized.emit();
    };
}

BrowserView::~BrowserView() = default;

void BrowserView::beginEditing(EntryEditData data, bool isNew)
{
    m_editing = true;
    m_editor->setData(std::move(data), isNew);
    m_editor->setVisible(true);
    m_detail->setVisible(false);
    m_editor->focusTitle();
    requestLayout();
    if (onEditStateChanged)
        onEditStateChanged();
}

void BrowserView::endEditing()
{
    if (!m_editing)
        return;
    const bool focused = m_editor->window() && m_editor->window()->focusView()
                         && isInside(m_editor->window()->focusView(), m_editor);
    m_editing = false;
    m_editor->setVisible(false);
    m_detail->setVisible(true);
    if (focused)
        m_list->setFocus();
    requestLayout();
    if (onEditStateChanged)
        onEditStateChanged();
}

void BrowserView::setSidebarWidth(double width)
{
    width = std::clamp(width, metrics::sidebarMinimumWidth, metrics::sidebarMaximumWidth);
    if (width == m_sidebarWidth)
        return;
    m_sidebarWidth = width;
    requestLayout();
    if (onColumnsMoved)
        onColumnsMoved();
}

void BrowserView::setListWidth(double width)
{
    setWidth(m_listWidth, std::clamp(std::round(width), metrics::listMinimumWidth, kListWidthLimit));
}

void BrowserView::setCompactListWidth(double width)
{
    setWidth(m_compactListWidth, std::clamp(std::round(width), metrics::compactListMinimumWidth, kListWidthLimit));
}

void BrowserView::setCurrentListWidth(double width)
{
    if (m_list->isCompact())
        setCompactListWidth(width);
    else
        setListWidth(width);
}

void BrowserView::setWidth(double& field, double width)
{
    if (width == field)
        return;
    field = width;
    requestLayout();
    if (onColumnsMoved)
        onColumnsMoved();
}

void BrowserView::setCompactList(bool compact)
{
    if (compact == m_list->isCompact())
        return;
    m_list->setCompact(compact);
    requestLayout();
    if (onColumnsMoved)
        onColumnsMoved();
}

double BrowserView::minimumListWidth() const
{
    return m_list->isCompact() ? metrics::compactListMinimumWidth : metrics::listMinimumWidth;
}

double BrowserView::maximumListWidth() const
{
    if (geometry().width <= 0)
        return kListWidthLimit;
    return std::max(minimumListWidth(), geometry().width - sidebarEdge() - metrics::detailMinimumWidth);
}

double BrowserView::sidebarEdge() const
{
    return snap(m_sidebarWidth, scaleOf(this));
}

double BrowserView::listEdge() const
{
    const double scale = scaleOf(this);
    const double width = m_list->isCompact() ? m_compactListWidth : m_listWidth;
    return sidebarEdge() + snap(std::min(width, maximumListWidth()), scale);
}

void BrowserView::layout()
{
    const double width = geometry().width;
    const double height = geometry().height;
    const double sidebar = sidebarEdge();
    const double list = listEdge();
    m_sidebar->setGeometry({0, 0, sidebar, height});
    m_list->setGeometry({sidebar, 0, list - sidebar, height});
    m_detail->setGeometry({list, 0, std::max(0.0, width - list), height});
    m_editor->setGeometry({list, 0, std::max(0.0, width - list), height});
    m_listEdge->setGeometry({list - 1, 0, 1, height});

    m_sidebarDivider->setSidebarWidth(sidebar);
    m_sidebarDivider->setGeometry({sidebar - SidebarDivider::kWidth / 2, 0, SidebarDivider::kWidth, height});
    m_listDivider->setSidebarWidth(list - sidebar);
    m_listDivider->setGeometry({list - SidebarDivider::kWidth / 2, 0, SidebarDivider::kWidth, height});
}

} // namespace passwords::ui
