// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/sidebar.h"

#include "ui/style.h"
#include "ui/widgets.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "base/locale.h"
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
        return tr("All");
    case SidebarItem::Kind::Favourites:
        return tr("Favorites");
    case SidebarItem::Kind::Passkeys:
        return tr("Passkeys");
    case SidebarItem::Kind::OneTimeCodes:
        return tr("Codes");
    case SidebarItem::Kind::Security:
        return tr("Security");
    case SidebarItem::Kind::RecentlyDeleted:
        return tr("Deleted");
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

static std::string countText(const SidebarItem& item)
{
    return item.count ? cutefish::base::Locale::system().toString(int64_t(*item.count)) : std::string();
}

// The badge's and the selected tile's colour.
static ColorRecipe categoryColor(const SidebarItem& item)
{
    switch (item.kind) {
    case SidebarItem::Kind::Favourites:
        return PasswordsColor::CategoryFavourites;
    case SidebarItem::Kind::Passkeys:
        return PasswordsColor::CategoryPasskeys;
    case SidebarItem::Kind::OneTimeCodes:
        return PasswordsColor::CategoryCodes;
    case SidebarItem::Kind::Security:
        return item.count.value_or(0) > 0 ? PasswordsColor::CategorySecurity : PasswordsColor::CategorySecurityClear;
    case SidebarItem::Kind::RecentlyDeleted:
        return PasswordsColor::CategoryDeleted;
    default:
        return PasswordsColor::CategoryAll;
    }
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

// The Groups heading's New Group button: its glyph and the box around it.
static constexpr double kAddGlyph = 12;
static constexpr double kAddBox = 20;

// "Groups", "Tags"; Groups with a quiet New Group button at its end. A right
// press asks for the heading's menu.
class SidebarHeading : public View
{
public:
    SidebarHeading(Sidebar& sidebar, const SidebarItem& item, bool first)
        : first(first)
        , m_sidebar(sidebar)
        , m_id(item.id)
    {
        setName("sidebar:" + item.id);
        m_label = addChild<Label>(shownTitle(item));
        m_label->setFontSize(metrics::sidebarFontSize);
        m_label->setColor(ColorId::DisabledText);
        if (item.id == sidebar_ids::GroupsSection) {
            m_add = addChild<GlyphButton>("add", kAddGlyph);
            m_add->setName("sidebar:newGroup");
            m_add->setColor(ColorId::DisabledText);
            m_add->setToolTip(tr("New Group"));
            m_add->onClicked = [this] { m_sidebar.newGroupRequested.emit(); };
        }
    }

    double height() const { return metrics::headingHeight + (first ? 0 : metrics::headingSpace); }

    const bool first;

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double height = m_label->sizeHint().height;
        const double lineTop = geometry().height - metrics::headingHeight;
        const double top = lineTop + std::round((metrics::headingHeight - height) / 2);
        double end = geometry().width - 8;
        if (m_add) {
            // The glyph's end on the lines' counts.
            const double inset = (kAddBox - kAddGlyph) / 2;
            m_add->setGeometry({snap(end + inset - kAddBox, scale),
                                snap(lineTop + (metrics::headingHeight - kAddBox) / 2, scale), kAddBox, kAddBox});
            end -= kAddBox;
        }
        m_label->setGeometry({8, top, std::max(0.0, end - 8), height});
    }

    void pointerPress(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Right)
            m_sidebar.contextMenuRequested.emit(m_id, mapToWindow(event.position));
    }

private:
    Sidebar& m_sidebar;
    const std::string m_id;
    Label* m_label;
    GlyphButton* m_add = nullptr;
};

// A selectable place, a tile or a line.
class SidebarPlace : public View
{
public:
    SidebarPlace(Sidebar& sidebar, const SidebarItem& item)
        : id(item.id)
        , m_sidebar(sidebar)
    {
        setName("sidebar:" + id);
    }

    const std::string id;

    void setCurrent(bool current)
    {
        if (current == m_current)
            return;
        m_current = current;
        currentChanged();
        requestPaint();
    }

    bool acceptsPointer() const override { return true; }

protected:
    virtual void currentChanged() {}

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

    Sidebar& m_sidebar;
    bool m_current = false;
    bool m_pressed = false;
};

// A category: its badge and count over its name, filled with the category's
// colour while selected.
class SidebarTile : public SidebarPlace
{
public:
    SidebarTile(Sidebar& sidebar, const SidebarItem& item)
        : SidebarPlace(sidebar, item)
        , m_color(categoryColor(item))
    {
        const Theme& theme = Theme::current();
        m_glyph = addChild<Icon>(item.icon, metrics::tileGlyph);
        m_glyph->setName("sidebar:glyph:" + id);
        m_count = addChild<Label>(countText(item));
        m_count->setName("sidebar:count:" + id);
        m_count->setFontSize(theme.fontSize() + 3);
        m_count->setWeight(600);
        m_count->setFontFeatures({{"tnum", 1}});
        m_count->setElide(Label::Elide::None);
        m_label = addChild<Label>(shownTitle(item));
        m_label->setName("sidebar:label:" + id);
        m_label->setWeight(600);
        m_label->setElide(Label::Elide::Right);
    }

protected:
    void currentChanged() override { requestLayout(); }

    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double height = geometry().height;
        const double padding = metrics::tilePadding;
        const double badge = metrics::tileBadge;
        const double glyph = metrics::tileGlyph;
        const double badgeX = padding;
        const double badgeY = padding;
        const Color onFill = Theme::current().highlightedText;
        // A badge is its colour under a white glyph; selected, the tile takes
        // the colour and the badge and glyph swap.
        m_glyph->setColor(m_current ? selectedFill(m_color.resolve()) : onFill);
        m_glyph->setGeometry({snap(badgeX + (badge - glyph) / 2, scale), snap(badgeY + (badge - glyph) / 2, scale),
                              glyph, glyph});
        const Color text = m_current ? onFill : sidebarTextColor(this);
        // The count's capitals centred on the badge, its end at the padding.
        const SizeF count = m_count->sizeHint();
        const double countWidth = std::ceil(count.width);
        const double countBaseline = snap(badgeY + badge / 2 + m_count->capHeight() / 2, scale);
        m_count->setColor(m_current ? onFill : color(PasswordsColor::CategoryCount));
        m_count->setGeometry({std::max(badgeX + badge, width - padding - countWidth),
                              countBaseline - m_count->baselineOffset(), countWidth, count.height});
        m_label->setColor(text);
        const double labelHeight = std::ceil(m_label->sizeHint().height);
        m_label->setGeometry({padding, snap(height - padding + 2 - labelHeight, scale),
                              std::max(0.0, width - 2 * padding), labelHeight});
    }

    void paint(Painter& painter) override
    {
        const Theme& theme = Theme::current();
        const RoundedShape tile{theme.bigRadius, 0, themeCorners()};
        painter.drawRoundedRect(localRect(), tile, m_current ? selectedFill(m_color.resolve()) : color(PasswordsColor::CategoryTile));
        if (m_pressed)
            painter.drawRoundedRect(localRect(), tile, color(ColorId::ItemPressed));
        const double badge = metrics::tileBadge;
        painter.drawRoundedRect({metrics::tilePadding, metrics::tilePadding, badge, badge}, {badge / 2},
                                m_current ? Theme::current().highlightedText : m_color.resolve());
    }

private:
    ColorRecipe m_color;
    Icon* m_glyph;
    Label* m_count;
    Label* m_label;
};

// A group or a tag: its glyph, its title indented by its depth, and its count.
class SidebarRow : public SidebarPlace
{
public:
    SidebarRow(Sidebar& sidebar, const SidebarItem& item)
        : SidebarPlace(sidebar, item)
        , m_depth(item.depth)
    {
        m_glyph = addChild<Icon>(item.icon, metrics::sidebarGlyph);
        m_glyph->setName("sidebar:glyph:" + id);
        m_label = addChild<Label>(shownTitle(item));
        m_label->setName("sidebar:label:" + id);
        m_label->setFontSize(metrics::sidebarFontSize);
        m_label->setElide(Label::Elide::Right);
        m_count = addChild<Label>(countText(item));
        m_count->setName("sidebar:count:" + id);
        m_count->setFontSize(metrics::sidebarFontSize - 1);
        m_count->setFontFeatures({{"tnum", 1}});
        m_count->setElide(Label::Elide::None);
        m_count->setVisible(!m_count->text().empty());
    }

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
        double end = width - 8;
        if (m_count->isVisible()) {
            const SizeF count = m_count->sizeHint();
            const double countWidth = std::ceil(count.width);
            const double baseline = std::round(glyphMiddle + m_count->capHeight() * scale / 2);
            m_count->setColor(ColorId::DisabledText);
            m_count->setGeometry({end - countWidth, (baseline - origin) / scale - m_count->baselineOffset(),
                                  countWidth, count.height});
            end -= countWidth + Theme::current().smallSpacing;
        }
        const double textX = x + metrics::sidebarGlyph + Theme::current().smallSpacing + 2;
        m_label->setColor(text);
        const double baseline = std::round(glyphMiddle + m_label->capHeight() * scale / 2);
        m_label->setGeometry({textX, (baseline - origin) / scale - m_label->baselineOffset(),
                              std::max(0.0, end - textX), m_label->sizeHint().height});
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

private:
    int m_depth;
    Icon* m_glyph;
    Label* m_label;
    Label* m_count;
};

// The tiles two to a row, then the headings and lines, one under another.
// A right press between them asks for the sidebar's own menu.
class SidebarList : public View
{
public:
    explicit SidebarList(Sidebar& sidebar)
        : m_sidebar(sidebar)
    {
    }

    bool acceptsPointer() const override { return true; }

    double heightForWidth(double) const override
    {
        double height = metrics::sidebarPadding / 2;
        size_t tiles = 0;
        for (const auto& child : children()) {
            if (dynamic_cast<const SidebarTile*>(child.get()))
                ++tiles;
            else
                height += heightOf(child.get());
        }
        const size_t tileRows = (tiles + 1) / 2;
        if (tileRows > 0)
            height += tileRows * (metrics::tileHeight + metrics::tileGap);
        return height + metrics::sidebarPadding;
    }

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

protected:
    void layout() override
    {
        // The scroll view spans the column so its bar sits at the trailing
        // edge; the lines keep the column's padding.
        const double scale = scaleOf(this);
        const double side = metrics::sidebarPadding;
        const double width = std::max(0.0, geometry().width - 2 * side);
        const double tileWidth = std::max(0.0, snap((width - metrics::tileGap) / 2, scale));
        double y = metrics::sidebarPadding / 2;
        size_t tile = 0;
        for (const auto& child : children()) {
            const double before = child->geometry().y;
            if (dynamic_cast<SidebarTile*>(child.get())) {
                const double x = tile % 2 == 0 ? side : side + width - tileWidth;
                child->setGeometry({x, y, tileWidth, metrics::tileHeight});
                if (tile % 2 == 1)
                    y += metrics::tileHeight + metrics::tileGap;
                ++tile;
                continue;
            }
            if (tile % 2 == 1) {
                y += metrics::tileHeight + metrics::tileGap;
                ++tile;
            }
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

    void pointerPress(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Right)
            m_sidebar.contextMenuRequested.emit(std::string(), mapToWindow(event.position));
    }

private:
    Sidebar& m_sidebar;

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
    m_list = m_scroll->setContent<SidebarList>(*this);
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

    bool firstHeading = true;
    for (const SidebarItem& item : m_items) {
        if (item.kind == SidebarItem::Kind::Section) {
            // Under the tiles, a heading keeps a line's gap above it.
            m_list->addChild<SidebarHeading>(*this, item, firstHeading);
            firstHeading = false;
            continue;
        }
        SidebarPlace* place = isCategory(item.kind) ? static_cast<SidebarPlace*>(m_list->addChild<SidebarTile>(*this, item))
                                                    : m_list->addChild<SidebarRow>(*this, item);
        place->setCurrent(item.id == m_current);
        m_rows.push_back(place);
    }
    m_list->requestLayout();
    m_scroll->requestLayout();
    requestLayout();
}

void Sidebar::setCurrent(const std::string& id)
{
    m_current = id;
    for (SidebarPlace* row : m_rows)
        row->setCurrent(row->id == id);
}

void Sidebar::retranslate()
{
    setItems(m_items);
}

void Sidebar::rowPressed(SidebarPlace* row)
{
    select(row);
}

void Sidebar::selectByUser(const std::string& id)
{
    for (SidebarPlace* row : m_rows) {
        if (row->id == id) {
            select(row);
            return;
        }
    }
}

void Sidebar::select(SidebarPlace* row)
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
                                      [this](const SidebarPlace* row) { return row->id == m_current; });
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

void Sidebar::pointerPress(const PointerEvent& event)
{
    if (event.button == MouseButton::Right)
        contextMenuRequested.emit(std::string(), mapToWindow(event.position));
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
