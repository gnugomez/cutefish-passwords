// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/quickaccessview.h"

#include "base/signal.h"

#include <functional>
#include <memory>

namespace cutefish::ui {
class Window;
}

namespace passwords::ui {

// The quick access popup: a small window of its own in the middle of the
// screen, above other windows, opened from a keyboard shortcut. Turning
// to another window closes it. Its content stays between openings, laid
// out only while open, and nothing runs while it is closed.
class QuickAccess
{
public:
    QuickAccess();
    ~QuickAccess();

    QuickAccess(const QuickAccess&) = delete;
    QuickAccess& operator=(const QuickAccess&) = delete;

    QuickAccessView& view() const { return *m_view; }
    void setState(QuickAccessView::State state);
    void setRows(std::vector<EntryRow> rows);

    // Open already, it comes to the front and starts over.
    void open();
    void close();
    bool isOpen() const { return m_window != nullptr; }
    // The window while open.
    cutefish::ui::Window* window() const { return m_window.get(); }

    // Before each opening, also of one already open, while the content can
    // still change without being seen.
    cutefish::base::Signal<> aboutToOpen;
    // Once the window shows.
    cutefish::base::Signal<> opened;
    // Once it closed, by whatever means.
    cutefish::base::Signal<> closed;
    cutefish::base::Signal<> openApplicationRequested;

private:
    class Surface;

    void updateSize();
    cutefish::ui::SizeF contentSize() const;

    std::unique_ptr<cutefish::ui::Window> m_window;
    // The content while closed; while open it lives in the surface.
    std::unique_ptr<QuickAccessView> m_ownedView;
    QuickAccessView* m_view;
    Surface* m_surface = nullptr;
    cutefish::base::Subscription m_closeRequested;
    cutefish::base::Subscription m_openRequested;
};

} // namespace passwords::ui
