// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "app/session.h"
#include "model/model.h"
#include "vault/search.h"
#include "vault/security.h"
#include "ui/entryrows.h"

#include "base/signal.h"
#include "ui/geometry.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class ConfirmDialog;
class Menu;
}

namespace passwords::ui {
struct SidebarItem;
class GroupNameDialog;
class PasswordsWindow;
}

namespace passwords::shell {

struct Services;

// The unlocked database in the window's three columns: the sidebar's
// selection as search options, refined by the header's search text, gives
// the entry list's rows from the session, in the order chosen from Sort By
// while nothing is searched for; the selected entry fills the detail. The
// security analysis (weak and reused passwords, from the database alone)
// runs on the event loop once per change of the database, for the Security
// category, its count and the details' recommendation. A change to the database refreshes them all, keeping the
// selections where they still exist. Copying, opening the website, saving
// attachments, the context menus, the recycle bin and the groups'
// operations start here: a group at the top level from the Groups heading's
// button, or the menu of All, of the heading or of the sidebar's empty space. Locking empties every view, so no secret stays in
// a hidden one.
//
// The one-time code shown is updated once a second by a timer that runs
// only while an entry with a code is shown in an unlocked window: when this
// goes with its window, the timer goes too.
class BrowserController
{
public:
    BrowserController(ui::PasswordsWindow& window, Services& services);
    ~BrowserController();

    BrowserController(const BrowserController&) = delete;
    BrowserController& operator=(const BrowserController&) = delete;

    // Shows the entry in the list of all entries, the search cleared.
    void showEntry(const model::Uuid& uuid);
    // Selects the entry if the list shows it, else shows it in all entries.
    void selectEntry(const model::Uuid& uuid);
    // Where a new entry goes: the group selected in the sidebar, else the root.
    model::Uuid groupForNewEntry() const;

    // The search options the sidebar's selection stands for; nullopt for a
    // selection that holds no entries (Recently Deleted without a bin).
    std::optional<vault::SearchOptions> searchOptions() const;
    bool isTickerRunning() const;
    const vault::SecurityReport& securityReport() const { return m_security; }

    // Delete Password in the editor: asks, then leaves the editor and
    // removes the entry.
    void deleteFromEditor(const model::Uuid& uuid);

    // The detail's Edit, or the context menu's: the editing controller
    // starts the editor.
    cutefish::base::Signal<model::Uuid> editRequested;

    // Whether the keyring serves the entry: its detail lists the apps with
    // access. Null: none does.
    std::function<bool(const model::Uuid&)> keyringItem;

private:
    void stateChanged(app::State state);
    void unlocked();
    void clear();
    void refresh();
    void refreshRows();
    void updateHeading(size_t count);
    std::vector<ui::SidebarItem> sidebarItems() const;
    void showSelected();
    void updateTicker();
    void tick();
    void toast(const std::string& text);

    void copyField(const model::Uuid& uuid, const std::string& key);
    void copyCode(const model::Uuid& uuid);
    void openWebsite(const model::Uuid& uuid);
    void openAddress(const std::string& url);
    void setFavourite(const model::Uuid& uuid, bool favourite);
    void setQualityCheck(const model::Uuid& uuid, bool check);
    void deletePasskey(const model::Uuid& uuid);
    void removeAppAccess(const model::Uuid& uuid, const std::string& key);
    // The sidebar's categories and tags the search options cannot express.
    bool matchesSelection(const model::Entry& entry) const;
    void saveAttachment(const std::string& name);
    void removeEntry(const model::Uuid& uuid);
    void recycleEntry(const model::Uuid& uuid);
    void recoverEntry(const model::Uuid& uuid);
    void deletePermanently(const model::Uuid& uuid);
    void emptyRecentlyDeleted();
    void entryMenu(const model::Uuid& uuid, cutefish::ui::PointF position);
    void sidebarMenu(const std::string& id, cutefish::ui::PointF position);
    void newGroup(const model::Uuid& parent);
    void renameGroup(const model::Uuid& uuid);
    void deleteGroup(const model::Uuid& uuid);
    void showConfirmation(std::unique_ptr<cutefish::ui::ConfirmDialog> dialog, std::function<void()> accepted);
    void saveColumnWidths();

    ui::PasswordsWindow& m_window;
    Services& m_services;
    std::string m_search;
    ui::SortOrder m_sort;
    vault::SecurityReport m_security;
    std::unique_ptr<app::Timer> m_ticker;
    std::unique_ptr<cutefish::ui::Menu> m_menu;
    std::unique_ptr<cutefish::ui::ConfirmDialog> m_confirmation;
    std::unique_ptr<ui::GroupNameDialog> m_groupDialog;
    cutefish::base::Subscription m_groupAccepted;
    // Gone with this, so a file dialog answering later finds it gone.
    std::shared_ptr<char> m_alive = std::make_shared<char>();
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
