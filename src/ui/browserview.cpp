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
    m_listDivider = addChild<SidebarDivider>(metrics::listMinimumWidth, metrics::listMaximumWidth, metrics::listWidth);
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

    m_listDivider->onResized = [this](double width) { setListWidth(width); };
    m_listDivider->onFinished = [this](double width) {
        setListWidth(width);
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
    width = std::clamp(width, metrics::listMinimumWidth, metrics::listMaximumWidth);
    if (width == m_listWidth)
        return;
    m_listWidth = width;
    requestLayout();
    if (onColumnsMoved)
        onColumnsMoved();
}

double BrowserView::sidebarEdge() const
{
    return snap(m_sidebarWidth, scaleOf(this));
}

double BrowserView::listEdge() const
{
    const double scale = scaleOf(this);
    const double sidebar = sidebarEdge();
    const double room = std::max(0.0, geometry().width - sidebar - metrics::detailMinimumWidth);
    return sidebar + snap(std::min(m_listWidth, std::max(metrics::listMinimumWidth, room)), scale);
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
