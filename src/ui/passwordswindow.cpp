// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/passwordswindow.h"

#include "ui/browserview.h"
#include "ui/entrydetail.h"
#include "ui/entryeditor.h"
#include "ui/generatorview.h"
#include "ui/entrylist.h"
#include "ui/sidebar.h"
#include "ui/style.h"
#include "ui/unlockview.h"
#include "ui/welcomeview.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/about_dialog.h"
#include "ui/application.h"
#include "ui/color_provider.h"
#include "ui/header_button.h"
#include "ui/header_button_group.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/menu.h"
#include "ui/search_field.h"
#include "ui/theme.h"
#include "ui/toast.h"
#include "ui/window_controls.h"
#include "ui/window_header.h"

#include <algorithm>
#include <cmath>
#include <utility>
#include <vector>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

// The header's tools over the window buttons' line: the list's heading,
// Sort By and New Password over the entry list; over the entry, Edit (Recover
// for an entry in Deleted, Cancel and Save while editing), the search field
// and the main menu's button at the end. It lies in a WindowHeader, under its
// buttons.
class PasswordsWindow::HeaderBar : public View
{
public:
    explicit HeaderBar(BrowserView* browser)
        : m_browser(browser)
    {
        listTitle = addChild<Label>();
        listTitle->setName("header:listTitle");
        listTitle->setFontSize(metrics::listTitleSize);
        listTitle->setWeight(700);
        listTitle->setElide(Label::Elide::Right);
        listCount = addChild<Label>();
        listCount->setName("header:listCount");
        listCount->setFontSize(metrics::subtitleSize - 1);
        listCount->setElide(Label::Elide::Right);
        listPlate = addChild<HeaderButtonGroup>();
        sort = listPlate->addButton("sort");
        sort->setName("header:sort");
        add = listPlate->addButton("add");
        add->setName("header:add");
        edit = addChild<HeaderTextButton>();
        cancel = addChild<HeaderTextButton>();
        cancel->setName("header:cancel");
        save = addChild<HeaderTextButton>(std::string(), true);
        save->setName("header:save");
        search = addChild<SearchField>();
        search->setName("header:search");
        // Settings' search field: its glyphs 8 from the ends and 4 from the text.
        search->setIconMetrics(8, 4, 4);
        menuPlate = addChild<HeaderButtonGroup>();
        menu = menuPlate->addButton("main-menu");
        menu->setName("header:menu");
    }

    void setBrowsing(bool browsing)
    {
        m_browsing = browsing;
        search->setVisible(browsing);
        listPlate->setVisible(browsing);
        listTitle->setVisible(browsing);
        listCount->setVisible(browsing);
        updateEditing();
    }

    // Edit for the entry shown, or Cancel and Save while it is edited.
    void updateEditing()
    {
        const bool editing = m_browsing && m_browser->isEditing();
        const auto& entry = m_browser->entryDetail().entry();
        const bool deleted = entry && entry->inRecentlyDeleted;
        edit->setVisible(m_browsing && !editing && entry.has_value());
        edit->setName(deleted ? "header:recover" : "header:edit");
        edit->setText(deleted ? tr("Recover") : tr("Edit"));
        cancel->setVisible(editing);
        save->setVisible(editing);
        save->setEnabled(m_browser->entryEditor().canSave());
        requestLayout();
    }

    Label* listTitle;
    Label* listCount;
    HeaderButtonGroup* listPlate;
    HeaderButton* sort;
    HeaderButton* add;
    HeaderTextButton* edit;
    HeaderTextButton* cancel;
    HeaderTextButton* save;
    SearchField* search;
    HeaderButtonGroup* menuPlate;
    HeaderButton* menu;

    // Up and Down in the search field, which move the list's selection.
    std::function<void(int rows)> onStep;
    std::function<void()> onLeaveSearch;

protected:
    bool keyPress(const KeyEvent& event) override
    {
        if (!search->hasFocus() || (event.modifiers & (ControlModifier | AltModifier | SuperModifier)))
            return false;
        switch (event.key) {
        case key::Down:
        case key::Up:
            if (onStep)
                onStep(event.key == key::Down ? 1 : -1);
            return true;
        case key::Escape:
            if (!search->text().empty())
                search->setText({});
            else if (onLeaveSearch)
                onLeaveSearch();
            return true;
        default:
            return false;
        }
    }

    void layout() override
    {
        const auto* header = static_cast<const WindowHeader*>(parent());
        const double scale = scaleOf(this);
        const double width = geometry().width;
        // Centred on the window buttons, and as far from the end as from the top.
        const double centre = header->buttonsTop() + window_controls::kButton / 2;
        const double plate = HeaderButtonGroup::kSegment;
        const double plateTop = snap(centre - plate / 2, scale);
        double right = width - plateTop;
        const SizeF menuSize = menuPlate->sizeHint();
        right -= menuSize.width;
        menuPlate->setGeometry({snap(right, scale), plateTop, menuSize.width, plate});
        if (!m_browsing)
            return;

        const double listLeft = m_browser->sidebarEdge();
        const double listRight = m_browser->listEdge();
        const SizeF listSize = listPlate->sizeHint();
        const double plateX = snap(listRight - metrics::listMargin - listSize.width, scale);
        listPlate->setGeometry({plateX, plateTop, listSize.width, plate});
        // The heading lines up with the rows' text.
        const double textX = snap(listLeft + metrics::listMargin + metrics::listRowPadding, scale);
        const double textWidth = std::max(0.0, plateX - metrics::plateGap - textX);
        const double titleHeight = std::ceil(listTitle->sizeHint().height);
        const double countHeight = listCount->text().empty() ? 0 : std::ceil(listCount->sizeHint().height);
        const double top = snap((metrics::headerHeight - titleHeight - countHeight) / 2, scale);
        listTitle->setColor(PasswordsColor::TitleText);
        listTitle->setGeometry({textX, top, textWidth, titleHeight});
        listCount->setColor(ColorId::DisabledText);
        listCount->setGeometry({textX, top + titleHeight, textWidth, countHeight});

        // Edit, or Cancel and Save, at the start of the entry pane; the search
        // field gives way to them first in a narrow window.
        // Whole device pixels wide, so the gaps between them stay whole.
        std::vector<std::pair<HeaderTextButton*, double>> actions;
        double actionsWidth = 0;
        for (HeaderTextButton* button : {edit, cancel, save}) {
            if (!button->isVisible())
                continue;
            const double buttonWidth = std::ceil(button->sizeHint().width * scale) / scale;
            actions.emplace_back(button, buttonWidth);
            actionsWidth += buttonWidth + metrics::plateGap;
        }
        const double searchRight = snap(right - metrics::plateGap, scale);
        const double searchLeft =
            snap(std::max(listRight + metrics::pagePadding + actionsWidth, searchRight - metrics::searchMaximumWidth),
                 scale);
        search->setGeometry({searchLeft, snap(centre - metrics::searchHeight / 2, scale),
                             std::max(0.0, searchRight - searchLeft), metrics::searchHeight});
        // In line with the entry pane's cards.
        double x = snap(listRight + metrics::pagePadding, scale);
        for (const auto& [button, buttonWidth] : actions) {
            button->setGeometry({x, plateTop, buttonWidth, plate});
            x = snap(x + buttonWidth + metrics::plateGap, scale);
        }
    }

private:
    BrowserView* m_browser;
    bool m_browsing = false;
};

class PasswordsWindow::Root : public View
{
public:
    Root()
    {
        welcome = addChild<WelcomeView>();
        unlock = addChild<UnlockView>();
        browser = addChild<BrowserView>();
        header = addChild<WindowHeader>(metrics::headerHeight);
        header->setName("header");
        header->setContentUnderButtons(true);
        bar = header->setContent<HeaderBar>(browser);
        browser->onColumnsMoved = [this] { bar->requestLayout(); };
        browser->onEditStateChanged = [this] { bar->updateEditing(); };
    }

    bool acceptsPointer() const override { return false; }
    bool acceptsFocus() const override { return true; }

    WelcomeView* welcome;
    UnlockView* unlock;
    BrowserView* browser;
    WindowHeader* header;
    HeaderBar* bar;
    std::function<void()> onLayout;

protected:
    void layout() override
    {
        const RectF rect = localRect();
        welcome->setGeometry(rect);
        unlock->setGeometry(rect);
        browser->setGeometry(rect);
        header->setGeometry({0, 0, rect.width, metrics::headerHeight});
        bar->requestLayout();
        if (onLayout)
            onLayout();
    }
};

PasswordsWindow::PasswordsWindow()
    : PasswordsWindow(Options{})
{
}

PasswordsWindow::PasswordsWindow(Options options)
{
    registerGlyphs();
    m_window.resize({metrics::windowWidth, metrics::windowHeight});
    m_window.setMinimumSize({metrics::windowMinimumWidth, metrics::windowMinimumHeight});
    if (options.restoresSize)
        m_window.setRestoresSize("Main");
    auto root = std::make_unique<Root>();
    m_root = root.get();
    m_window.setContentView(std::move(root));
    m_toast = std::make_unique<Toast>(&m_window);
    m_generator = std::make_unique<GeneratorPopup>();
    m_generatorUse = m_generator->view().usePasswordRequested.connect([this](const std::string& password) {
        if (browserView().isEditing())
            entryEditor().setPassword(password);
    });
    m_generateRequested = entryEditor().generateRequested.connect([this] { openGenerator(); });
    m_sortRequested = entryList().sortRequested.connect([this](SortOrder order) { chooseSortOrder(order); });

    m_root->onLayout = [this] { updateBackground(); };
    m_window.onActiveChanged = [this] {
        updateBackground();
        // Views colour their text by it as they lay out.
        m_window.requestLayout();
        m_root->requestPaint();
    };
    m_window.onStatesChanged = [this] {
        updateBackground();
        m_root->requestLayout();
    };
    m_themeChanged = Theme::changed().connect([this] { updateBackground(); });

    HeaderBar* bar = m_root->bar;
    bar->search->onTextChanged = [this] {
        if (!m_settingSearch)
            searchTextChanged.emit(m_root->bar->search->text());
    };
    bar->onStep = [this](int rows) { entryList().moveSelection(rows); };
    bar->onLeaveSearch = [this] { entryList().setFocus(FocusReason::Keyboard); };
    bar->add->onClicked = [this] { newEntryRequested.emit(); };
    bar->sort->onClicked = [this] { openSortMenu(); };
    bar->menu->onClicked = [this] { openHeaderMenu(); };
    bar->edit->onClicked = [this] { entryDetail().requestEdit(); };
    bar->cancel->onClicked = [this] { entryEditor().requestCancel(); };
    bar->save->onClicked = [this] { entryEditor().save(); };

    bindShortcuts();
    retranslate();
    m_languageChanged = Application::instance()->languageChanged.connect([this] { retranslate(); });
    showContent(Content::Welcome);
}

PasswordsWindow::~PasswordsWindow() = default;

WelcomeView& PasswordsWindow::welcomeView() const
{
    return *m_root->welcome;
}

UnlockView& PasswordsWindow::unlockView() const
{
    return *m_root->unlock;
}

BrowserView& PasswordsWindow::browserView() const
{
    return *m_root->browser;
}

Sidebar& PasswordsWindow::sidebar() const
{
    return m_root->browser->sidebar();
}

EntryList& PasswordsWindow::entryList() const
{
    return m_root->browser->entryList();
}

EntryDetail& PasswordsWindow::entryDetail() const
{
    return m_root->browser->entryDetail();
}

EntryEditor& PasswordsWindow::entryEditor() const
{
    return m_root->browser->entryEditor();
}

void PasswordsWindow::openGenerator()
{
    if (m_content != Content::Browser)
        return;
    const bool editing = browserView().isEditing();
    m_generator->view().setUseVisible(editing);
    View* anchor = editing ? static_cast<View*>(entryEditor().generateButton()) : m_root->bar->menuPlate;
    m_generator->popupFor(anchor);
}

void PasswordsWindow::showContent(Content content)
{
    m_content = content;
    m_root->welcome->setVisible(content == Content::Welcome);
    m_root->unlock->setVisible(content == Content::Unlock);
    m_root->browser->setVisible(content == Content::Browser);
    m_root->bar->setBrowsing(content == Content::Browser);
    switch (content) {
    case Content::Welcome:
        m_root->setFocus();
        break;
    case Content::Unlock:
        m_root->unlock->focusPassword();
        break;
    case Content::Browser:
        entryList().setFocus();
        break;
    }
    m_root->requestLayout();
}

void PasswordsWindow::setListHeading(std::string title, std::string count)
{
    m_root->bar->listTitle->setText(std::move(title));
    m_root->bar->listCount->setText(std::move(count));
    m_root->bar->requestLayout();
}

void PasswordsWindow::setSearchPlaceholder(std::string text)
{
    m_searchPlaceholder = std::move(text);
    m_root->bar->search->setPlaceholder(m_searchPlaceholder.empty() ? std::string(tr("Search")) : m_searchPlaceholder);
}

void PasswordsWindow::setSortOrder(SortOrder order)
{
    m_sortOrder = order;
    entryList().setSortOrder(order);
}

void PasswordsWindow::chooseSortOrder(SortOrder order)
{
    if (order == m_sortOrder)
        return;
    setSortOrder(order);
    sortOrderChanged.emit(order);
}

void PasswordsWindow::fillSortMenu(Menu& menu)
{
    using Key = SortOrder::Key;
    const auto addKey = [this, &menu](std::string text, Key key) {
        const size_t index = menu.addItem(std::move(text), [this, key] {
            SortOrder order = m_sortOrder;
            order.key = key;
            chooseSortOrder(order);
        });
        menu.setItemChecked(index, m_sortOrder.key == key);
    };
    addKey(tr("Title"), Key::Title);
    addKey(tr("User Name"), Key::UserName);
    addKey(tr("Website"), Key::Website);
    addKey(tr("Date Created"), Key::DateCreated);
    addKey(tr("Date Edited"), Key::DateEdited);
    menu.addSeparator();
    const auto addDirection = [this, &menu](std::string text, bool ascending) {
        const size_t index = menu.addItem(std::move(text), [this, ascending] {
            SortOrder order = m_sortOrder;
            order.ascending = ascending;
            chooseSortOrder(order);
        });
        menu.setItemChecked(index, m_sortOrder.ascending == ascending);
    };
    addDirection(tr("Ascending"), true);
    addDirection(tr("Descending"), false);
}

void PasswordsWindow::openSortMenu()
{
    if (m_content != Content::Browser)
        return;
    m_sortMenu = std::make_unique<Menu>();
    fillSortMenu(*m_sortMenu);
    HeaderButton* button = m_root->bar->sort;
    button->setChecked(true);
    m_sortMenu->onClosed = [button] { button->setChecked(false); };
    m_sortMenu->popupFor(m_root->bar->listPlate);
}

const std::string& PasswordsWindow::searchText() const
{
    return m_root->bar->search->text();
}

void PasswordsWindow::setSearchText(std::string text)
{
    m_settingSearch = true;
    m_root->bar->search->setText(std::move(text));
    m_settingSearch = false;
}

void PasswordsWindow::focusSearch()
{
    if (m_content != Content::Browser)
        return;
    m_root->bar->search->setFocus(FocusReason::Keyboard);
    m_root->bar->search->selectAll();
}

void PasswordsWindow::copyField(const std::string& key)
{
    if (m_content != Content::Browser || browserView().isEditing())
        return;
    const auto& entry = entryDetail().entry();
    if (!entry)
        return;
    for (const EntryDetailData::Field& field : entry->fields) {
        if (field.key == key) {
            entryDetail().copyRequested.emit(key);
            return;
        }
    }
}

void PasswordsWindow::copyVerificationCode()
{
    if (m_content != Content::Browser || browserView().isEditing())
        return;
    const auto& entry = entryDetail().entry();
    if (entry && entry->hasVerificationCode)
        entryDetail().copyVerificationCodeRequested.emit();
}

void PasswordsWindow::quit()
{
    if (quitRequested.isEmpty())
        Application::instance()->quit();
    else
        quitRequested.emit();
}

void PasswordsWindow::setIconSource(std::string source)
{
    m_iconSource = std::move(source);
    m_root->unlock->setIconSource(m_iconSource);
    m_about.reset();
}

void PasswordsWindow::bindShortcuts()
{
    const auto browsing = [this] { return m_content == Content::Browser; };
    m_window.addShortcut(ControlModifier, key::letter('f'), [this] { focusSearch(); });
    m_window.addShortcut(ControlModifier, key::letter('n'), [this, browsing] {
        if (browsing())
            newEntryRequested.emit();
    });
    m_window.addShortcut(ControlModifier, key::letter('l'), [this, browsing] {
        if (browsing())
            lockRequested.emit();
    });
    // Copy goes to the window only while no text field claims it.
    m_window.addShortcut(ControlModifier, key::letter('b'), [this] { copyField(std::string(model::fields::UserName)); });
    m_window.addShortcut(ControlModifier, key::letter('c'), [this] { copyField(std::string(model::fields::Password)); });
    m_window.addShortcut(ControlModifier, key::letter('t'), [this] { copyVerificationCode(); });
    m_window.addShortcut(ControlModifier, key::letter('s'), [this, browsing] {
        if (browsing() && browserView().isEditing())
            entryEditor().save();
    });
    // The editor takes Escape itself while it has focus, which a click on the
    // header's Cancel or Save leaves.
    m_window.addShortcut(NoModifier, key::Escape, [this, browsing] {
        if (browsing() && browserView().isEditing())
            entryEditor().requestCancel();
    });
    m_window.addShortcut(ControlModifier, ',', [this] { preferencesRequested.emit(); });
    // Shift turns the comma into another character on some layouts.
    for (const uint32_t key : {uint32_t(','), uint32_t('<')}) {
        m_window.addShortcut(ControlModifier | ShiftModifier, key, [this, browsing] {
            if (browsing())
                databaseSettingsRequested.emit();
        });
    }
    m_window.addShortcut(ControlModifier, key::letter('q'), [this] { quit(); });
}

void PasswordsWindow::buildMainMenu()
{
    m_window.setMainMenu(nullptr);
    m_mainMenu = std::make_unique<Menu>();
    const uint32_t ctrl = ControlModifier;
    const auto browsing = [this] { return m_content == Content::Browser; };

    Menu* application = m_mainMenu->addSubmenu(tr("Passwords"));
    application->setRole(MenuRole::Application);
    application->addItem(tr("About Passwords"), [this] { openAbout(); });
    application->addSeparator();
    const size_t preferences = application->addItem(tr("Settings…"), [this] { preferencesRequested.emit(); });
    application->setItemKeyEquivalent(preferences, ",", ctrl);
    const size_t databaseSettings =
        application->addItem(tr("Database Settings…"), [this] { databaseSettingsRequested.emit(); });
    application->setItemKeyEquivalent(databaseSettings, ",", ctrl | ShiftModifier);
    application->onAboutToShow = [application, databaseSettings, browsing] {
        application->setItemEnabled(databaseSettings, browsing());
    };
    application->addSeparator();
    application->addItem(tr("Hide Passwords"), [this] { m_window.hideApplication(); });
    application->addSeparator();
    const size_t quitItem = application->addItem(tr("Quit Passwords"), [this] { quit(); });
    application->setItemKeyEquivalent(quitItem, "q", ctrl);

    Menu* file = m_mainMenu->addSubmenu(tr("File"));
    const size_t newEntry = file->addItem(tr("New Password"), [this] { newEntryRequested.emit(); });
    file->setItemKeyEquivalent(newEntry, "n", ctrl);
    file->addSeparator();
    const size_t importItem = file->addItem(tr("Import Passwords…"), [this] { importRequested.emit(); });
    const size_t saveCopy = file->addItem(tr("Save a Copy…"), [this] { saveCopyRequested.emit(); });
    file->addSeparator();
    const size_t lock = file->addItem(tr("Lock"), [this] { lockRequested.emit(); });
    file->setItemKeyEquivalent(lock, "l", ctrl);
    file->onAboutToShow = [file, newEntry, importItem, saveCopy, lock, browsing] {
        file->setItemEnabled(newEntry, browsing());
        file->setItemEnabled(importItem, browsing());
        file->setItemEnabled(saveCopy, browsing());
        file->setItemEnabled(lock, browsing());
    };

    Menu* edit = m_mainMenu->addSubmenu(tr("Edit"));
    const size_t userName = edit->addItem(tr("Copy User Name"),
                                          [this] { copyField(std::string(model::fields::UserName)); });
    edit->setItemKeyEquivalent(userName, "b", ctrl);
    const size_t password = edit->addItem(tr("Copy Password"),
                                          [this] { copyField(std::string(model::fields::Password)); });
    edit->setItemKeyEquivalent(password, "c", ctrl);
    const size_t code = edit->addItem(tr("Copy Verification Code"), [this] { copyVerificationCode(); });
    edit->setItemKeyEquivalent(code, "t", ctrl);
    edit->addSeparator();
    const size_t find = edit->addItem(tr("Find"), [this] { focusSearch(); });
    edit->setItemKeyEquivalent(find, "f", ctrl);
    edit->onAboutToShow = [this, edit, userName, password, code, find, browsing] {
        const auto& entry = entryDetail().entry();
        const auto has = [&entry](std::string_view key) {
            if (!entry)
                return false;
            return std::any_of(entry->fields.begin(), entry->fields.end(),
                               [key](const EntryDetailData::Field& field) { return field.key == key; });
        };
        edit->setItemEnabled(userName, browsing() && has(model::fields::UserName));
        edit->setItemEnabled(password, browsing() && has(model::fields::Password));
        edit->setItemEnabled(code, browsing() && entry && entry->hasVerificationCode);
        edit->setItemEnabled(find, browsing());
    };

    Menu* view = m_mainMenu->addSubmenu(tr("View"));
    Menu* sortBy = view->addSubmenu(tr("Sort By"));
    // Made again as it opens, to show the order chosen since.
    sortBy->onAboutToShow = [this, sortBy] {
        sortBy->clear();
        fillSortMenu(*sortBy);
    };
    fillSortMenu(*sortBy);

    Menu* windowMenu = m_mainMenu->addSubmenu(tr("Window"));
    windowMenu->setRole(MenuRole::Windows);
    windowMenu->addItem(tr("Minimize"), [this] { m_window.minimize(); });
    windowMenu->addItem(tr("Zoom"), [this] { m_window.setMaximized(!m_window.states().maximized); });

    m_window.setMainMenu(m_mainMenu.get());
}

void PasswordsWindow::openHeaderMenu()
{
    m_headerMenu = std::make_unique<Menu>();
    const bool browsing = m_content == Content::Browser;
    const size_t newEntry = m_headerMenu->addItem(tr("New Password"), [this] { newEntryRequested.emit(); });
    m_headerMenu->setItemKeyEquivalent(newEntry, "n", ControlModifier);
    m_headerMenu->setItemEnabled(newEntry, browsing);
    const size_t lock = m_headerMenu->addItem(tr("Lock"), [this] { lockRequested.emit(); });
    m_headerMenu->setItemKeyEquivalent(lock, "l", ControlModifier);
    m_headerMenu->setItemEnabled(lock, browsing);
    const size_t generator = m_headerMenu->addItem(tr("Password Generator"), [this] { openGenerator(); });
    m_headerMenu->setItemEnabled(generator, browsing);
    m_headerMenu->addSeparator();
    const size_t preferences = m_headerMenu->addItem(tr("Settings…"), [this] { preferencesRequested.emit(); });
    m_headerMenu->setItemKeyEquivalent(preferences, ",", ControlModifier);
    const size_t databaseSettings =
        m_headerMenu->addItem(tr("Database Settings…"), [this] { databaseSettingsRequested.emit(); });
    m_headerMenu->setItemKeyEquivalent(databaseSettings, ",", ControlModifier | ShiftModifier);
    m_headerMenu->setItemEnabled(databaseSettings, browsing);
    m_headerMenu->addItem(tr("About Passwords"), [this] { openAbout(); });
    HeaderButton* button = m_root->bar->menu;
    button->setChecked(true);
    m_headerMenu->onClosed = [button] { button->setChecked(false); };
    m_headerMenu->popupFor(m_root->bar->menuPlate);
}

void PasswordsWindow::openAbout()
{
    if (!m_about) {
        m_about = std::make_unique<AboutDialog>(&m_window);
        m_about->setName(tr("Passwords"));
        m_about->setDescription(tr("Keeps your passwords in an encrypted file that belongs to you."));
        m_about->setIconSource(m_iconSource);
    }
    m_about->show();
}

// The menus and an open About dialog are made again in the new language.
void PasswordsWindow::retranslate()
{
    m_window.setTitle(tr("Passwords"));
    m_root->bar->search->setPlaceholder(m_searchPlaceholder.empty() ? std::string(tr("Search")) : m_searchPlaceholder);
    m_root->bar->add->setToolTip(tr("New Password"));
    m_root->bar->sort->setToolTip(tr("Sort By"));
    m_root->bar->menu->setToolTip(tr("Menu"));
    m_root->bar->cancel->setText(tr("Cancel"));
    m_root->bar->save->setText(tr("Save"));
    m_root->bar->updateEditing();
    m_root->welcome->retranslate();
    m_root->unlock->retranslate();
    sidebar().retranslate();
    entryList().retranslate();
    entryDetail().retranslate();
    entryEditor().retranslate();
    m_generator->view().retranslate();
    buildMainMenu();
    const bool about = m_about && m_about->isShown();
    m_about.reset();
    if (about)
        openAbout();
}

void PasswordsWindow::updateBackground()
{
    m_window.setBackgroundColor(
        color(m_window.isActive() ? ColorId::TranslucentWindowBackground : ColorId::TranslucentWindowBackgroundInactive));
    const SizeF size = m_window.size();
    m_window.setBackgroundBlur({0, 0, size.width, size.height}, Theme::current().windowRadius);
}

} // namespace passwords::ui
