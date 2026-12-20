// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/quickaccessview.h"

#include "base/signal.h"

#include <functional>
#include <memory>

namespace cutefish::ui {
class Menu;
class StatusItem;
class Window;
}

namespace passwords::ui {

// The application in the menu bar: a key glyph in the bar's colour that
// opens the quick access popup under it, and a menu on a secondary press
// (Open Passwords, Lock, Quit). open() shows the same popup from a
// keyboard shortcut; where the compositor shows no status items, or the
// item is hidden, it is a small window of its own in the middle of the
// screen instead. The popup's content stays between openings, laid out
// only while open, and nothing runs while it is closed.
class QuickAccess
{
public:
    // The bar's item identifier, the same each run so it keeps its place.
    static constexpr const char* identifier = "org.cutefish.Passwords";

    // Whether to hang the popup from a status item; true only where the
    // compositor shows them, or for a test that makes one headless.
    explicit QuickAccess(bool statusItems);
    QuickAccess();
    ~QuickAccess();

    QuickAccess(const QuickAccess&) = delete;
    QuickAccess& operator=(const QuickAccess&) = delete;

    QuickAccessView& view() const { return *m_view; }
    void setState(QuickAccessView::State state);
    void setRows(std::vector<EntryRow> rows);

    // Made and shown, or taken out of the bar, as the preference has it.
    void setStatusItemVisible(bool visible);
    bool isStatusItemVisible() const { return m_item != nullptr; }
    cutefish::ui::StatusItem* statusItem() const { return m_item.get(); }

    // Under the item while it shows, else centred; open already, it comes
    // to the front and starts over.
    void open();
    // A small window of its own in the middle of the screen even while the
    // item shows: a new window takes the focus as it maps, where a popup
    // needs the user's press. Open under the item, it moves there.
    void openCentred();
    void close();
    // Open when closed, as a press on the item does.
    void toggle();
    bool isOpen() const { return m_window != nullptr; }
    // The popup, or the window standing in for it, while open.
    cutefish::ui::Window* window() const { return m_window.get(); }
    // The item's menu while open.
    cutefish::ui::Menu* menu() const { return m_menu.get(); }
    void openMenu();

    // A dot on the item while something waits for the user, as a browser's
    // question; a press then asks for it instead of opening the popup.
    void setAttention(bool attention);
    bool hasAttention() const { return m_attention; }
    cutefish::base::Signal<> attentionRequested;

    // Before each opening, also of one already open, while the content can
    // still change without being seen.
    cutefish::base::Signal<> aboutToOpen;
    // Once the popup, or the window standing in for it, shows.
    cutefish::base::Signal<> opened;

    // The item's menu.
    cutefish::base::Signal<> openApplicationRequested;
    cutefish::base::Signal<> lockRequested;
    cutefish::base::Signal<> quitRequested;

private:
    class Glyph;
    class Surface;

    void show(bool centred);
    void updateSize();
    cutefish::ui::SizeF contentSize() const;

    bool m_statusItems;
    std::unique_ptr<cutefish::ui::StatusItem> m_item;
    std::unique_ptr<cutefish::ui::Window> m_window;
    std::unique_ptr<cutefish::ui::Menu> m_menu;
    // The content while closed; while open it lives in the surface.
    std::unique_ptr<QuickAccessView> m_ownedView;
    QuickAccessView* m_view;
    Surface* m_surface = nullptr;
    bool m_fromItem = false;
    bool m_attention = false;
    cutefish::base::Subscription m_closeRequested;
    cutefish::base::Subscription m_openRequested;
};

} // namespace passwords::ui
