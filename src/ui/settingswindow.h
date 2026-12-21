// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/keyringview.h"
#include "ui/preferencesdata.h"
#include "ui/settingsrows.h"

#include "base/signal.h"

#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class Window;
}

namespace passwords::ui {

class DatabaseSecurityPage;
class SettingsRoot;

// A Settings window, as the desktop's Settings: a sidebar of sections,
// each with its coloured badge, and the section's page beside it under a
// header with its title. The application's (General, Files, Browsers,
// Keyring) works locked or unlocked; the database's (General, Security,
// Sync, Browsers, Import & Export) names the database over its sections and
// in its title. A page with pages of its own (the Keyring's report and
// hand-over steps) shows them in place, with a back button in the header.
// Each change is told at once through the context's signals. Escape goes
// back a page, or closes the window. It is kept over the main window
// without blocking it, and opens at the section last shown.
// Names: "settings:sidebar", "settings:caption", "settings:section:<id>"
// (as settingsSectionId), "settings:back", "settings:title", and each page
// as "page:<id>".
class SettingsWindow
{
public:
    explicit SettingsWindow(cutefish::ui::Window* parent, SettingsKind kind = SettingsKind::Application);
    ~SettingsWindow();

    SettingsWindow(const SettingsWindow&) = delete;
    SettingsWindow& operator=(const SettingsWindow&) = delete;

    SettingsKind kind() const { return m_kind; }
    // The window's title: Settings, or the database's name with Database
    // Settings.
    std::string title() const;

    // Also while shown.
    void setData(const PreferencesData& data);
    const PreferencesData& data() const { return m_context.data; }
    // The signals the pages raise.
    SettingsContext& context() { return m_context; }

    // Brought to the front when already shown.
    void show();
    void close();
    bool isOpen() const;
    // While shown.
    cutefish::ui::Window* window() const { return m_window.get(); }

    // The sections the sidebar offers, the kind's: the application's
    // Browsers and Keyring and the database's Sync only when the data says
    // they are available.
    std::vector<SettingsSection> sections() const;
    // Shows the section, or the first when it is not offered; without
    // telling sectionChanged.
    void setSection(SettingsSection section);
    SettingsSection section() const { return m_section; }
    // The page shown, while open.
    SettingsPage* currentPage() const;
    // The Keyring page at one of its pages, while open.
    KeyringView* keyringView() const;
    void showKeyring(KeyringView::Page page);
    // The database's Security page, while open.
    DatabaseSecurityPage* securityPage() const;
    // One page back within the section; false when on its first page.
    bool back();

    // The user chose another section.
    cutefish::base::Signal<SettingsSection> sectionChanged;

private:
    void build();
    void select(SettingsSection section, bool told);
    void updateTitle();
    void updateHeader();
    void updateBackground();

    cutefish::ui::Window* m_parent;
    SettingsKind m_kind;
    SettingsContext m_context;
    SettingsSection m_section;
    std::unique_ptr<cutefish::ui::Window> m_window;
    SettingsRoot* m_root = nullptr;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::ui
