// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/quickaccess.h"

#include "ui/style.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/application.h"
#include "ui/icon.h"
#include "ui/menu.h"
#include "ui/painter.h"
#include "ui/popup_glass.h"
#include "ui/status_item.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

// Menus, panels and tooltips keep this far from the bar.
static constexpr double kBarGap = 6;
static constexpr double kItemWidth = 26;
static constexpr double kGlyph = 16;
static constexpr double kAttentionDot = 6;

// The item's artwork: a key in the bar's own colour. A primary press opens
// the popup, a secondary one the menu.
class QuickAccess::Glyph : public View
{
public:
    explicit Glyph(QuickAccess& owner)
        : m_owner(owner)
    {
        setName("quick:item");
        m_icon = addChild<Icon>("key", kGlyph);
        m_dot = addChild<Dot>();
        m_dot->setName("quick:attention");
    }

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        if (StatusItem* item = m_owner.statusItem())
            m_icon->setColor(item->foregroundColor());
        m_icon->setGeometry({snap((geometry().width - kGlyph) / 2, scale), snap((geometry().height - kGlyph) / 2, scale),
                             kGlyph, kGlyph});
        const RectF icon = m_icon->geometry();
        m_dot->setVisible(m_owner.hasAttention());
        m_dot->setGeometry({snap(icon.x + icon.width - kAttentionDot * 0.6, scale), snap(icon.y - kAttentionDot * 0.3, scale),
                            kAttentionDot, kAttentionDot});
    }

    void pointerPress(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Left && m_owner.hasAttention())
            m_owner.attentionRequested.emit();
        else if (event.button == MouseButton::Left)
            m_owner.toggle();
        else if (event.button == MouseButton::Right)
            m_owner.openMenu();
    }

private:
    // The pending question's mark, in the accent colour.
    class Dot : public View
    {
    protected:
        void paint(Painter& painter) override
        {
            painter.fillRoundedRect(localRect(), kAttentionDot / 2, Theme::current().highlight);
        }
    };

    QuickAccess& m_owner;
    Icon* m_icon;
    Dot* m_dot;
};

// The popup's body: the menus' glass, or an opaque fill without it, and
// the content over it, kept as tall as the content.
class QuickAccess::Surface : public View
{
public:
    explicit Surface(QuickAccess& owner)
        : m_owner(owner)
    {
    }

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        for (const auto& child : children())
            child->setGeometry(localRect());
        const SizeF wanted = m_owner.contentSize();
        if (wanted != geometry().size() && !m_resizePosted) {
            // The content changed its height; the window follows outside the layout pass.
            m_resizePosted = true;
            std::weak_ptr<bool> alive = m_alive;
            Application::instance()->loop().post([this, alive] {
                if (alive.expired())
                    return;
                m_resizePosted = false;
                m_owner.updateSize();
            });
        }
    }

    void paint(Painter& painter) override
    {
        if (m_glass.update(*window()))
            return;
        const Theme& theme = Theme::current();
        painter.fillRoundedRect(localRect(), theme.windowRadius, theme.secondBackground);
    }

private:
    QuickAccess& m_owner;
    PopupGlass m_glass;
    bool m_resizePosted = false;
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
};

QuickAccess::QuickAccess()
    : QuickAccess(StatusItem::isSupported())
{
}

QuickAccess::QuickAccess(bool statusItems)
    : m_statusItems(statusItems)
    , m_ownedView(std::make_unique<QuickAccessView>())
    , m_view(m_ownedView.get())
{
    registerGlyphs();
    m_closeRequested = m_view->closeRequested.connect([this] { close(); });
    m_openRequested = m_view->openApplicationRequested.connect([this] { openApplicationRequested.emit(); });
}

QuickAccess::~QuickAccess()
{
    m_closeRequested.reset();
    m_openRequested.reset();
    m_menu.reset();
    m_window.reset();
    m_item.reset();
}

void QuickAccess::setState(QuickAccessView::State state)
{
    m_view->setState(state);
    updateSize();
}

void QuickAccess::setRows(std::vector<EntryRow> rows)
{
    m_view->setRows(std::move(rows));
    updateSize();
}

void QuickAccess::setStatusItemVisible(bool visible)
{
    if (visible == (m_item != nullptr) || (visible && !m_statusItems))
        return;
    if (!visible) {
        if (m_fromItem)
            close();
        m_menu.reset();
        m_item.reset();
        return;
    }
    m_item = std::make_unique<StatusItem>();
    m_item->setIdentifier(identifier);
    m_item->setContentView(std::make_unique<Glyph>(*this));
    m_item->setWidth(kItemWidth);
    m_item->window().setTitle(tr("Passwords"));
    m_item->onAppearanceChanged = [this] { m_item->window().requestLayout(); };
    m_item->show();
}

SizeF QuickAccess::contentSize() const
{
    const double width = std::ceil(m_view->sizeHint().width);
    return {width, std::ceil(m_view->heightForWidth(width))};
}

void QuickAccess::updateSize()
{
    if (!m_window)
        return;
    const SizeF size = contentSize();
    if (size == m_window->size())
        return;
    m_window->resize(size);
    m_window->setBackgroundBlur({0, 0, size.width, size.height}, Theme::current().windowRadius);
    if (m_fromItem && m_item)
        m_window->setPopupPlacement(m_item->popupPlacement(kBarGap));
}

void QuickAccess::open()
{
    show(false);
}

void QuickAccess::openCentred()
{
    if (m_window && m_fromItem)
        close();
    show(true);
}

void QuickAccess::setAttention(bool attention)
{
    if (attention == m_attention)
        return;
    m_attention = attention;
    if (m_item)
        m_item->window().requestLayout();
}

void QuickAccess::show(bool centred)
{
    aboutToOpen.emit();
    if (m_window) {
        m_view->prepare();
        if (!m_fromItem)
            m_window->activate();
        return;
    }
    m_menu.reset();
    m_fromItem = m_item != nullptr && !centred;
    if (m_fromItem) {
        m_window = Window::createPopup(&m_item->window(), m_item->popupPlacement(kBarGap), true);
    } else {
        m_window = std::make_unique<Window>();
        m_window->setTitle(tr("Passwords"));
        m_window->setSkipTaskbar(true);
        m_window->setAlwaysOnTop(true);
        m_window->setUserResizable(false);
        const std::vector<Application::Screen> screens = Application::instance()->screens();
        const auto primary = std::find_if(screens.begin(), screens.end(),
                                          [](const Application::Screen& screen) { return screen.primary; });
        if (primary != screens.end())
            m_window->setPlacementAnchor(PlacementAnchor{primary->workArea, PopupAnchor::Center, PopupAnchor::Center});
        // A stand-in for a popup goes as one does when the user turns elsewhere.
        m_window->onActiveChanged = [this] {
            if (m_window && !m_window->isActive())
                close();
        };
    }
    auto surface = std::make_unique<Surface>(*this);
    m_surface = surface.get();
    m_surface->addChild(std::move(m_ownedView));
    m_window->setContentView(std::move(surface));
    PopupGlass::prepare(*m_window);
    m_window->onCloseRequested = [this] { close(); };
    m_view->prepare();
    const SizeF size = contentSize();
    m_window->resize(size);
    m_window->setBackgroundBlur({0, 0, size.width, size.height}, Theme::current().windowRadius);
    m_window->show();
    m_view->focus();
    opened.emit();
}

void QuickAccess::close()
{
    if (!m_window)
        return;
    // The content may be closing it from its own event handling: it stays
    // alive here, and the window goes once that is over, off screen now.
    std::unique_ptr<View> view = m_surface->takeChild(m_view);
    m_ownedView.reset(static_cast<QuickAccessView*>(view.release()));
    m_surface = nullptr;
    std::shared_ptr<Window> window(std::move(m_window));
    window->onActiveChanged = nullptr;
    window->hide();
    Application::instance()->loop().post([window] {});
    if (m_item)
        m_item->setHighlighted(false);
}

void QuickAccess::toggle()
{
    if (m_window)
        close();
    else
        open();
}

void QuickAccess::openMenu()
{
    if (!m_item)
        return;
    close();
    m_menu = std::make_unique<Menu>();
    m_menu->addItem(tr("Open Passwords"), [this] { openApplicationRequested.emit(); });
    m_menu->addSeparator();
    const size_t lock = m_menu->addItem(tr("Lock"), [this] { lockRequested.emit(); });
    m_menu->setItemEnabled(lock, m_view->state() == QuickAccessView::State::Unlocked);
    m_menu->addSeparator();
    m_menu->addItem(tr("Quit Passwords"), [this] { quitRequested.emit(); });
    m_item->setHighlighted(true);
    m_menu->onClosed = [this] {
        if (m_item && !m_window)
            m_item->setHighlighted(false);
    };
    m_menu->popupAt(&m_item->window(), {0, m_item->height() + kBarGap});
}

} // namespace passwords::ui
