// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/sidebar.h"

#include "ui/style.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/icon.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/scroll_view.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>
#include <memory>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static std::string shownTitle(const SidebarItem& item)
{
    switch (item.kind) {
    case SidebarItem::Kind::AllItems:
        return tr("All Items");
    case SidebarItem::Kind::OneTimeCodes:
        return tr("One-Time Codes");
    case SidebarItem::Kind::RecentlyDeleted:
        return tr("Recently Deleted");
    case SidebarItem::Kind::Section:
        if (item.id == sidebar_ids::GroupsSection)
            return tr("Groups");
        if (item.id == sidebar_ids::TagsSection)
            return tr("Tags");
        return item.title;
    case SidebarItem::Kind::Group:
    case SidebarItem::Kind::Tag:
        return item.title;
    }
    return item.title;
}

static bool windowActive(const View* view)
{
    const Window* window = view->window();
    return !window || window->isActive();
}

// 8pt text reads lighter than its colour, so the inactive grey leans towards
// the text colour, as Settings' sidebar has it.
static Color sidebarTextColor(const View* view)
{
    const Theme& theme = Theme::current();
    if (windowActive(view))
        return theme.text;
    const Color text = theme.text;
    const Color grey = theme.disabledText;
    const double weight = 0.35 * text.a / 255.0;
    const auto tint = [weight](uint8_t from, uint8_t to) { return uint8_t(std::lround(from + (to - from) * weight)); };
    return {tint(grey.r, text.r), tint(grey.g, text.g), tint(grey.b, text.b), grey.a};
}

// "Groups", "Tags".
class SidebarHeading : public View
{
public:
    SidebarHeading(const SidebarItem& item, bool first)
        : first(first)
    {
        setName("sidebar:" + item.id);
        m_label = addChild<Label>(shownTitle(item));
        m_label->setFontSize(metrics::sidebarFontSize);
        m_label->setColor(ColorId::DisabledText);
    }

    double height() const { return metrics::headingHeight + (first ? 0 : metrics::headingSpace); }

    const bool first;

protected:
    void layout() override
    {
        const double height = m_label->sizeHint().height;
        const double top = geometry().height - metrics::headingHeight
                           + std::round((metrics::headingHeight - height) / 2);
        m_label->setGeometry({8, top, std::max(0.0, geometry().width - 16), height});
    }

private:
    Label* m_label;
};

// One selectable line: its glyph and its title, indented by its depth.
class SidebarRow : public View
{
public:
    SidebarRow(Sidebar& sidebar, const SidebarItem& item)
        : id(item.id)
        , m_sidebar(sidebar)
        , m_depth(item.depth)
    {
        setName("sidebar:" + id);
        m_glyph = addChild<Icon>(item.icon, metrics::sidebarGlyph);
        m_glyph->setName("sidebar:glyph:" + id);
        m_label = addChild<Label>(shownTitle(item));
        m_label->setName("sidebar:label:" + id);
        m_label->setFontSize(metrics::sidebarFontSize);
        m_label->setElide(Label::Elide::Right);
    }

    const std::string id;

    void setCurrent(bool current)
    {
        if (current == m_current)
            return;
        m_current = current;
        requestPaint();
    }

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        const double width = geometry().width;
        const double height = geometry().height;
        const double x = 8 + m_depth * metrics::sidebarIndent;
        // In device pixels from the window's top: the glyph is drawn whole on
        // them, centred in the row, and the capitals' middle meets its middle
        // with the baseline on a pixel, as Disk Utility's rows do.
        const double scale = scaleOf(this);
        const double origin = mapToWindow({}).y * scale;
        const double side = std::max(1.0, double(std::lround(metrics::sidebarGlyph * scale)));
        const double glyphTop = std::round(origin + (height * scale - side) / 2);
        const double glyphMiddle = glyphTop + side / 2;
        const Color text = sidebarTextColor(this);
        m_glyph->setColor(text.withAlpha(text.a / 255.0 * 0.8));
        m_glyph->setGeometry({x, (glyphTop - origin) / scale, side / scale, side / scale});
        const double textX = x + metrics::sidebarGlyph + Theme::current().smallSpacing + 2;
        m_label->setColor(text);
        const double baseline = std::round(glyphMiddle + m_label->capHeight() * scale / 2);
        m_label->setGeometry({textX, (baseline - origin) / scale - m_label->baselineOffset(),
                              std::max(0.0, width - 8 - textX), m_label->sizeHint().height});
    }

    void paint(Painter& painter) override
    {
        const Theme& theme = Theme::current();
        const RoundedShape shape{theme.mediumRadius, 0, themeCorners()};
        if (m_current)
            painter.drawRoundedRect(localRect(), shape, color(PasswordsColor::SidebarItemCurrentWash));
        if (m_pressed || m_current)
            painter.drawRoundedRect(localRect(), shape,
                                    m_pressed ? color(ColorId::ItemPressed) : color(PasswordsColor::SidebarItemCurrent));
    }

    void pointerPress(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Right) {
            m_sidebar.contextMenuRequested.emit(id, mapToWindow(event.position));
            return;
        }
        if (event.button != MouseButton::Left)
            return;
        m_pressed = true;
        requestPaint();
        m_sidebar.setFocus(FocusReason::Mouse);
    }

    void pointerRelease(const PointerEvent& event) override
    {
        if (!m_pressed)
            return;
        m_pressed = false;
        requestPaint();
        if (localRect().contains(event.position))
            m_sidebar.rowPressed(this);
    }

private:
    Sidebar& m_sidebar;
    int m_depth;
    bool m_current = false;
    bool m_pressed = false;
    Icon* m_glyph;
    Label* m_label;
};

// The headings and lines, one under another.
class SidebarList : public View
{
public:
    double heightForWidth(double) const override
    {
        double height = metrics::sidebarPadding / 2;
        for (const auto& child : children())
            height += heightOf(child.get());
        return height + metrics::sidebarPadding;
    }

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

protected:
    void layout() override
    {
        // The scroll view spans the column so its bar sits at the trailing
        // edge; the lines keep the column's padding.
        const double side = metrics::sidebarPadding;
        const double width = std::max(0.0, geometry().width - 2 * side);
        double y = metrics::sidebarPadding / 2;
        for (const auto& child : children()) {
            const double before = child->geometry().y;
            if (auto* heading = dynamic_cast<SidebarHeading*>(child.get())) {
                heading->setGeometry({side, y, width, heading->height()});
            } else {
                child->setGeometry({side, y, width, metrics::sidebarRowHeight});
                // A line places its glyph and text on its device pixels,
                // which a move changes.
                if (before != y)
                    child->requestLayout();
            }
            y += heightOf(child.get());
        }
    }

private:
    static double heightOf(const View* child)
    {
        if (auto* heading = dynamic_cast<const SidebarHeading*>(child))
            return heading->height();
        return metrics::sidebarRowHeight + metrics::sidebarRowGap;
    }
};

Sidebar::Sidebar()
{
    setName("sidebar");
    m_scroll = addChild<ScrollView>();
    m_scroll->setName("sidebar:scroll");
    m_list = m_scroll->setContent<SidebarList>();
}

Sidebar::~Sidebar() = default;

void Sidebar::setItems(std::vector<SidebarItem> items)
{
    m_items = std::move(items);
    // A line's own press may be what changed the items; the old lines go once
    // it is done.
    std::vector<std::shared_ptr<View>> old;
    while (!m_list->children().empty())
        old.push_back(m_list->takeChild(m_list->children().front().get()));
    if (!old.empty()) {
        if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
            loop->post([old = std::move(old)] {});
    }
    m_rows.clear();

    for (const SidebarItem& item : m_items) {
        if (item.kind == SidebarItem::Kind::Section) {
            m_list->addChild<SidebarHeading>(item, m_list->children().empty());
            continue;
        }
        SidebarRow* row = m_list->addChild<SidebarRow>(*this, item);
        row->setCurrent(item.id == m_current);
        m_rows.push_back(row);
    }
    m_list->requestLayout();
    m_scroll->requestLayout();
    requestLayout();
}

void Sidebar::setCurrent(const std::string& id)
{
    m_current = id;
    for (SidebarRow* row : m_rows)
        row->setCurrent(row->id == id);
}

void Sidebar::retranslate()
{
    setItems(m_items);
}

void Sidebar::rowPressed(SidebarRow* row)
{
    select(row);
}

void Sidebar::selectByUser(const std::string& id)
{
    for (SidebarRow* row : m_rows) {
        if (row->id == id) {
            select(row);
            return;
        }
    }
}

void Sidebar::select(SidebarRow* row)
{
    if (!row)
        return;
    if (row->id != m_current && canSelect && !canSelect(row->id))
        return;
    m_scroll->ensureVisible(row->geometry());
    if (row->id == m_current)
        return;
    setCurrent(row->id);
    selectionChanged.emit(row->id);
}

bool Sidebar::keyPress(const KeyEvent& event)
{
    if (event.modifiers & (ControlModifier | AltModifier | SuperModifier))
        return false;
    if (m_rows.empty())
        return false;
    const auto current = std::find_if(m_rows.begin(), m_rows.end(),
                                      [this](const SidebarRow* row) { return row->id == m_current; });
    const bool none = current == m_rows.end();
    switch (event.key) {
    case key::Up:
        select(none ? m_rows.front() : *(current == m_rows.begin() ? current : current - 1));
        return true;
    case key::Down:
        select(none ? m_rows.front() : *(current + 1 == m_rows.end() ? current : current + 1));
        return true;
    case key::Home:
        select(m_rows.front());
        return true;
    case key::End:
        select(m_rows.back());
        return true;
    default:
        return false;
    }
}

void Sidebar::layout()
{
    const double top = metrics::headerHeight;
    m_scroll->setGeometry({0, top, geometry().width, std::max(0.0, geometry().height - top)});
}

void Sidebar::paint(Painter& painter)
{
    painter.fillRect(localRect(), color(PasswordsColor::SidebarBackground));
    paintColumnEdge(painter, geometry().width, geometry().height);
}

} // namespace passwords::ui
