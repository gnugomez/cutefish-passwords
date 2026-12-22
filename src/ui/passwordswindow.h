// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/entryrows.h"

#include "base/signal.h"
#include "ui/window.h"

#include <memory>
#include <string>

namespace cutefish::ui {
class AboutDialog;
class Menu;
class SearchField;
class Toast;
}

namespace passwords::ui {

class BrowserView;
class EntryDetail;
class EntryEditor;
class EntryList;
class GeneratorPopup;
class Sidebar;
class UnlockView;
class WelcomeView;

// The application's one window. Its header holds, over the entry list, the
// list's heading (the sidebar selection's name and count), Password
// Generator, Sort By and New Password; at its end Edit for the entry shown
// (Recover for one in Deleted, Cancel and Save while editing), the search
// field and Lock. The header is empty until the database is unlocked. Under
// it the window shows one content at a time. Names:
// "header:listTitle", "header:listCount", "header:generator", "header:sort",
// "header:add", "header:edit", "header:recover", "header:cancel",
// "header:save", "header:search", "header:lock".
class PasswordsWindow
{
public:
    enum class Content {
        Welcome,
        Unlock,
        Browser,
    };

    struct Options
    {
        // Opens at the size the user last left it at, kept in the toolkit's
        // settings file under the user's configuration; off for tests and
        // tools, which must not read or write it.
        bool restoresSize = false;
    };

    PasswordsWindow();
    explicit PasswordsWindow(Options options);
    ~PasswordsWindow();

    cutefish::ui::Window& window() { return m_window; }

    void showContent(Content content);
    Content content() const { return m_content; }

    WelcomeView& welcomeView() const;
    UnlockView& unlockView() const;
    BrowserView& browserView() const;
    Sidebar& sidebar() const;
    EntryList& entryList() const;
    EntryDetail& entryDetail() const;
    EntryEditor& entryEditor() const;
    // The password generator, which opens itself under the editor's
    // generate button or the header's; the caller answers its signals. A
    // password it is told to use goes into the editor.
    GeneratorPopup& generator() const { return *m_generator; }
    // Under the editor's generate button while editing, else under the
    // header's without Use Password.
    void openGenerator();
    cutefish::ui::Toast& toast() const { return *m_toast; }

    // Over the entry list: the selection's name and how many entries it lists.
    void setListHeading(std::string title, std::string count);
    // "Search", or "Search" and the selection's name, for what the search
    // looks through.
    void setSearchPlaceholder(std::string text);
    const std::string& searchPlaceholder() const { return m_searchPlaceholder; }

    // The order the Sort By menus and the table's header show as chosen,
    // without telling sortOrderChanged. A click on a column's title in the
    // table chooses as the menu does.
    void setSortOrder(SortOrder order);
    SortOrder sortOrder() const { return m_sortOrder; }
    // Under the header's sort button.
    void openSortMenu();
    cutefish::ui::Menu* sortMenu() const { return m_sortMenu.get(); }

    const std::string& searchText() const;
    // Without telling searchTextChanged.
    void setSearchText(std::string text);
    void focusSearch();

    cutefish::base::Signal<std::string> searchTextChanged;
    // The user chose another order from a Sort By menu.
    cutefish::base::Signal<SortOrder> sortOrderChanged;
    cutefish::base::Signal<> newEntryRequested;
    cutefish::base::Signal<> lockRequested;
    cutefish::base::Signal<> preferencesRequested;
    // Only while the database is unlocked.
    cutefish::base::Signal<> databaseSettingsRequested;
    // File > Import Passwords… and Save a Copy…, while browsing.
    cutefish::base::Signal<> importRequested;
    cutefish::base::Signal<> saveCopyRequested;
    // Quit from the menu or Control+Q; without a connection the application
    // quits at once.
    cutefish::base::Signal<> quitRequested;

    // The application's icon in the About dialog, a themed icon's name.
    void setIconSource(std::string source);

private:
    class HeaderBar;
    class Root;

    void bindShortcuts();
    void buildMainMenu();
    // Under the header's button, with Use Password while editing.
    void openHeaderGenerator();
    void fillSortMenu(cutefish::ui::Menu& menu);
    void chooseSortOrder(SortOrder order);
    void openAbout();
    void retranslate();
    void updateBackground();
    // The shown entry's field, through the detail's signal, when it has one.
    void copyField(const std::string& key);
    void copyVerificationCode();
    void quit();

    cutefish::ui::Window m_window;
    Root* m_root;
    Content m_content = Content::Welcome;
    std::unique_ptr<cutefish::ui::Toast> m_toast;
    std::unique_ptr<GeneratorPopup> m_generator;
    cutefish::base::Subscription m_generatorUse;
    cutefish::base::Subscription m_generateRequested;
    cutefish::base::Subscription m_sortRequested;
    std::unique_ptr<cutefish::ui::Menu> m_mainMenu;
    std::unique_ptr<cutefish::ui::Menu> m_sortMenu;
    SortOrder m_sortOrder;
    std::string m_searchPlaceholder;
    std::unique_ptr<cutefish::ui::AboutDialog> m_about;
    bool m_settingSearch = false;
    std::string m_iconSource = "cutefish-passwords";
    cutefish::base::Subscription m_languageChanged;
    cutefish::base::Subscription m_themeChanged;
};

} // namespace passwords::ui
