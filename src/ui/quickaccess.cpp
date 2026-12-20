// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/quickaccess.h"

#include "ui/style.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/application.h"
#include "ui/painter.h"
#include "ui/popup_glass.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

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
    : m_ownedView(std::make_unique<QuickAccessView>())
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
    m_window.reset();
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
}

void QuickAccess::open()
{
    aboutToOpen.emit();
    if (m_window) {
        m_view->prepare();
        m_window->activate();
        return;
    }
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
    // It goes as a popup does when the user turns elsewhere.
    m_window->onActiveChanged = [this] {
        if (m_window && !m_window->isActive())
            close();
    };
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
    closed.emit();
}

} // namespace passwords::ui
