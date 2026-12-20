// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/browsercontroller.h"

#include "shell/copying.h"
#include "shell/privatefile.h"
#include "shell/services.h"

#include "app/preferences.h"
#include "ui/browserview.h"
#include "ui/dialogs.h"
#include "ui/entrydetail.h"
#include "ui/entrydetaildata.h"
#include "ui/entryeditor.h"
#include "ui/entrylist.h"
#include "ui/entryrows.h"
#include "ui/passwordswindow.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"

#include "base/i18n.h"
#include "ui/dialog_window.h"
#include "ui/menu.h"
#include "ui/toast.h"

#include <algorithm>
#include <chrono>

using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::ui::PointF;

namespace passwords::shell {

namespace ids = ui::sidebar_ids;

static constexpr std::chrono::seconds kTickInterval{1};

static bool isSelectable(const std::vector<ui::SidebarItem>& items, const std::string& id)
{
    return std::any_of(items.begin(), items.end(), [&id](const ui::SidebarItem& item) {
        return item.id == id && item.kind != ui::SidebarItem::Kind::Section;
    });
}

BrowserController::BrowserController(ui::PasswordsWindow& window, Services& services)
    : m_window(window)
    , m_services(services)
{
    app::Session& session = m_services.session;
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State state) { stateChanged(state); }));
    m_subscriptions.push_back(session.databaseChanged.connect([this](const app::DatabaseChange&) { refresh(); }));

    m_subscriptions.push_back(m_window.searchTextChanged.connect([this](std::string text) {
        m_search = std::move(text);
        refreshRows();
    }));
    m_subscriptions.push_back(m_window.sidebar().selectionChanged.connect([this](std::string id) {
        m_services.preferences.setLastSidebarItem(id);
        refreshRows();
    }));
    m_subscriptions.push_back(m_window.sidebar().contextMenuRequested.connect(
        [this](std::string id, PointF position) { sidebarMenu(id, position); }));

    ui::EntryList& list = m_window.entryList();
    m_subscriptions.push_back(list.selectionChanged.connect([this](model::Uuid) { showSelected(); }));
    m_subscriptions.push_back(list.activated.connect([this](model::Uuid uuid) {
        if (!m_services.session.isInRecycleBin(uuid))
            editRequested.emit(uuid);
    }));
    m_subscriptions.push_back(
        list.contextMenuRequested.connect([this](model::Uuid uuid, PointF position) { entryMenu(uuid, position); }));

    ui::EntryDetail& detail = m_window.entryDetail();
    const auto shown = [this] { return m_window.entryList().selected(); };
    m_subscriptions.push_back(
        detail.copyRequested.connect([this, shown](std::string key) { copyField(shown(), key); }));
    m_subscriptions.push_back(detail.copyVerificationCodeRequested.connect([this, shown] { copyCode(shown()); }));
    m_subscriptions.push_back(detail.openUrlRequested.connect([this, shown](std::string) { openWebsite(shown()); }));
    m_subscriptions.push_back(
        detail.saveAttachmentRequested.connect([this](std::string name) { saveAttachment(name); }));
    m_subscriptions.push_back(detail.editRequested.connect([this, shown] {
        const model::Uuid uuid = shown();
        if (!uuid.isNull() && !m_services.session.isInRecycleBin(uuid))
            editRequested.emit(uuid);
    }));
    m_subscriptions.push_back(detail.deleteRequested.connect([this, shown] { removeEntry(shown()); }));

    m_subscriptions.push_back(m_window.browserView().columnsResized.connect([this] { saveColumnWidths(); }));
    const std::vector<int> widths = m_services.preferences.columnWidths();
    if (widths.size() == 2) {
        m_window.browserView().setSidebarWidth(widths[0]);
        m_window.browserView().setListWidth(widths[1]);
    }

    stateChanged(session.state());
}

BrowserController::~BrowserController() = default;

void BrowserController::stateChanged(app::State state)
{
    if (state == app::State::Unlocked)
        unlocked();
    else
        clear();
}

void BrowserController::unlocked()
{
    m_search.clear();
    m_window.setSearchText({});
    const std::vector<ui::SidebarItem> items = ui::buildSidebarItems(m_services.session.database());
    const std::string last = m_services.preferences.lastSidebarItem();
    m_window.sidebar().setItems(items);
    m_window.sidebar().setCurrent(isSelectable(items, last) ? last : std::string(ids::AllItems));
    m_window.entryList().setSelected({});
    refresh();
}

void BrowserController::clear()
{
    if (m_ticker)
        m_ticker->stop();
    if (m_menu)
        m_menu->close();
    m_confirmation.reset();
    m_groupDialog.reset();
    m_search.clear();
    m_window.setSearchText({});
    m_window.sidebar().setItems({});
    m_window.entryList().setRows({});
    m_window.entryList().setEmpty(ui::EntryList::Empty::NoEntries);
    m_window.entryDetail().setEntry(std::nullopt);
}

void BrowserController::refresh()
{
    if (m_services.session.state() != app::State::Unlocked)
        return;
    const std::vector<ui::SidebarItem> items = ui::buildSidebarItems(m_services.session.database());
    std::string current = m_window.sidebar().current();
    if (!isSelectable(items, current))
        current = std::string(ids::AllItems);
    if (items != m_window.sidebar().items())
        m_window.sidebar().setItems(items);
    m_window.sidebar().setCurrent(current);
    refreshRows();
}

std::optional<vault::SearchOptions> BrowserController::searchOptions() const
{
    const std::string& id = m_window.sidebar().current();
    vault::SearchOptions options;
    if (id == ids::OneTimeCodes) {
        options.onlyWithOtp = true;
    } else if (id == ids::RecentlyDeleted) {
        const model::Uuid& bin = m_services.session.database().meta.recycleBinUuid;
        if (bin.isNull() || !m_services.session.findGroup(bin))
            return std::nullopt;
        options.group = bin;
        options.includeRecycleBin = true;
    } else if (const std::optional<model::Uuid> group = ui::groupOfItemId(id)) {
        options.group = *group;
    } else if (const std::optional<std::string> tag = ui::tagOfItemId(id)) {
        options.tag = *tag;
    }
    return options;
}

void BrowserController::refreshRows()
{
    if (m_services.session.state() != app::State::Unlocked)
        return;
    std::vector<ui::EntryRow> rows;
    if (const std::optional<vault::SearchOptions> options = searchOptions()) {
        for (const model::Entry* entry : m_services.session.search(m_search, *options))
            rows.push_back(ui::entryRowFor(*entry));
    }
    ui::EntryList& list = m_window.entryList();
    list.setRows(std::move(rows));
    list.setEmpty(m_search.empty() ? ui::EntryList::Empty::NoEntries : ui::EntryList::Empty::NoResults, m_search);
    showSelected();
}

void BrowserController::showSelected()
{
    const model::Uuid uuid = m_window.entryList().selected();
    const model::Entry* entry = uuid.isNull() ? nullptr : m_services.session.findEntry(uuid);
    if (entry)
        m_window.entryDetail().setEntry(ui::entryDetailData(*entry));
    else
        m_window.entryDetail().setEntry(std::nullopt);
    updateTicker();
}

bool BrowserController::isTickerRunning() const
{
    return m_ticker && m_ticker->isActive();
}

void BrowserController::updateTicker()
{
    const auto& entry = m_window.entryDetail().entry();
    if (m_services.session.state() == app::State::Unlocked && entry && entry->hasVerificationCode) {
        tick();
        return;
    }
    if (m_ticker)
        m_ticker->stop();
}

void BrowserController::tick()
{
    const auto& entry = m_window.entryDetail().entry();
    const std::optional<app::OneTimeCode> code =
        entry && m_services.session.state() == app::State::Unlocked ? m_services.session.oneTimeCode(entry->uuid)
                                                                     : std::nullopt;
    if (!code) {
        if (m_ticker)
            m_ticker->stop();
        return;
    }
    m_window.entryDetail().setVerificationCode(code->code, double(code->secondsRemaining) / std::max(1, code->period));
    if (!m_ticker) {
        m_ticker = m_services.timers();
        m_ticker->onTimeout = [this] { tick(); };
    }
    m_ticker->start(kTickInterval);
}

void BrowserController::toast(const std::string& text)
{
    m_window.toast().show(text);
}

void BrowserController::copyField(const model::Uuid& uuid, const std::string& key)
{
    if (const std::optional<std::string> text = copyEntryField(m_services, uuid, key))
        toast(*text);
}

void BrowserController::copyCode(const model::Uuid& uuid)
{
    if (const std::optional<std::string> text = copyVerificationCode(m_services, uuid))
        toast(*text);
}

void BrowserController::openWebsite(const model::Uuid& uuid)
{
    const model::Entry* entry = m_services.session.findEntry(uuid);
    if (!entry)
        return;
    if (const std::optional<std::string> address = websiteAddress(std::string(entry->value(model::fields::Url))))
        m_services.urls.open(*address);
    else
        toast(tr("Only web addresses can be opened."));
}

void BrowserController::saveAttachment(const std::string& name)
{
    const model::Uuid uuid = m_window.entryList().selected();
    if (uuid.isNull())
        return;
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::SaveAttachment;
    request.suggestedName = name;
    request.parent = &m_window.window();
    std::weak_ptr<char> alive = m_alive;
    // The bytes are looked up again once a place is chosen, so a lock in
    // the meantime leaves nothing to write.
    m_services.files.choose(request, [this, alive, uuid, name](std::optional<std::string> path) {
        if (!alive.lock() || !path)
            return;
        const model::Entry* entry = m_services.session.findEntry(uuid);
        if (!entry)
            return;
        const auto attachment = std::find_if(entry->attachments.begin(), entry->attachments.end(),
                                             [&name](const model::Attachment& item) { return item.name == name; });
        if (attachment == entry->attachments.end())
            return;
        const std::string_view bytes = attachment->data ? std::string_view(*attachment->data) : std::string_view();
        if (writePrivateFile(*path, bytes))
            toast(format(tr("“{name}” saved."), {{"name", name}}));
        else
            toast(format(tr("“{name}” can’t be saved there."), {{"name", name}}));
    });
}

void BrowserController::removeEntry(const model::Uuid& uuid)
{
    if (uuid.isNull())
        return;
    if (m_services.session.isInRecycleBin(uuid))
        deletePermanently(uuid);
    else
        recycleEntry(uuid);
}

void BrowserController::recycleEntry(const model::Uuid& uuid)
{
    switch (m_services.session.recycleEntry(uuid)) {
    case vault::Removal::Recycled:
        toast(tr("Moved to Recently Deleted."));
        break;
    case vault::Removal::Deleted:
        toast(tr("Deleted."));
        break;
    case vault::Removal::Refused:
        break;
    }
}

void BrowserController::showConfirmation(std::unique_ptr<cutefish::ui::ConfirmDialog> dialog,
                                         std::function<void()> accepted)
{
    m_confirmation = std::move(dialog);
    m_confirmation->onAccepted = std::move(accepted);
    m_confirmation->show();
}

void BrowserController::deletePermanently(const model::Uuid& uuid)
{
    const model::Entry* entry = m_services.session.findEntry(uuid);
    if (!entry)
        return;
    showConfirmation(ui::deleteEntryConfirmation(&m_window.window(), std::string(entry->value(model::fields::Title))),
                     [this, uuid] { m_services.session.deleteEntryPermanently(uuid); });
}

void BrowserController::emptyRecentlyDeleted()
{
    const model::Uuid& bin = m_services.session.database().meta.recycleBinUuid;
    if (bin.isNull())
        return;
    vault::SearchOptions options;
    options.group = bin;
    options.includeRecycleBin = true;
    const size_t count = m_services.session.search({}, options).size();
    showConfirmation(ui::emptyRecentlyDeletedConfirmation(&m_window.window(), count),
                     [this] { m_services.session.emptyRecycleBin(); });
}

void BrowserController::entryMenu(const model::Uuid& uuid, PointF position)
{
    const model::Entry* entry = m_services.session.findEntry(uuid);
    if (!entry)
        return;
    ui::EntryMenuOptions options;
    options.hasUserName = !entry->value(model::fields::UserName).empty();
    options.hasPassword = !entry->value(model::fields::Password).empty();
    options.hasVerificationCode = m_services.session.oneTimeCode(uuid).has_value();
    options.hasUrl = websiteAddress(std::string(entry->value(model::fields::Url))).has_value();
    options.inRecentlyDeleted = m_services.session.isInRecycleBin(uuid);
    options.copyUserName = [this, uuid] { copyField(uuid, std::string(model::fields::UserName)); };
    options.copyPassword = [this, uuid] { copyField(uuid, std::string(model::fields::Password)); };
    options.copyVerificationCode = [this, uuid] { copyCode(uuid); };
    options.openWebsite = [this, uuid] { openWebsite(uuid); };
    options.edit = [this, uuid] { editRequested.emit(uuid); };
    options.moveToRecentlyDeleted = [this, uuid] { recycleEntry(uuid); };
    options.putBack = [this, uuid] {
        if (m_services.session.restoreEntry(uuid))
            toast(tr("Put back."));
    };
    options.deletePermanently = [this, uuid] { deletePermanently(uuid); };
    m_menu = ui::entryContextMenu(std::move(options));
    m_menu->popupAt(&m_window.window(), position);
}

void BrowserController::sidebarMenu(const std::string& id, PointF position)
{
    if (m_services.session.state() != app::State::Unlocked)
        return;
    const model::Uuid root = m_services.session.database().root.uuid;
    if (const std::optional<model::Uuid> group = ui::groupOfItemId(id)) {
        const model::Uuid uuid = *group;
        ui::GroupMenuOptions options;
        options.newGroup = [this, uuid] { newGroup(uuid); };
        options.rename = [this, uuid] { renameGroup(uuid); };
        options.remove = [this, uuid] { deleteGroup(uuid); };
        m_menu = ui::groupContextMenu(std::move(options));
    } else if (id == ids::RecentlyDeleted) {
        const std::optional<vault::SearchOptions> options = searchOptions();
        const bool isEmpty = !options || m_services.session.search({}, *options).empty();
        m_menu = ui::recentlyDeletedContextMenu(isEmpty, [this] { emptyRecentlyDeleted(); });
    } else if (id == ids::AllItems || id == ids::GroupsSection) {
        ui::GroupMenuOptions options;
        options.canRename = false;
        options.canDelete = false;
        options.newGroup = [this, root] { newGroup(root); };
        m_menu = ui::groupContextMenu(std::move(options));
    } else {
        return;
    }
    m_menu->popupAt(&m_window.window(), position);
}

void BrowserController::newGroup(const model::Uuid& parent)
{
    const model::Group* group = m_services.session.findGroup(parent);
    if (!group)
        return;
    const bool isRoot = parent == m_services.session.database().root.uuid;
    m_groupDialog = std::make_unique<ui::GroupNameDialog>(&m_window.window(), ui::GroupNameDialog::Mode::New,
                                                          std::string(), isRoot ? std::string() : group->name);
    m_groupAccepted = m_groupDialog->accepted.connect([this, parent](std::string name) {
        if (m_services.session.state() != app::State::Unlocked)
            return;
        model::Group draft;
        draft.name = std::move(name);
        if (const std::optional<model::Uuid> added = m_services.session.addGroup(parent, std::move(draft))) {
            const std::string id = ui::groupItemId(*added);
            m_window.sidebar().setCurrent(id);
            m_services.preferences.setLastSidebarItem(id);
            refreshRows();
        }
    });
    m_groupDialog->show();
}

void BrowserController::renameGroup(const model::Uuid& uuid)
{
    const model::Group* group = m_services.session.findGroup(uuid);
    if (!group)
        return;
    m_groupDialog = std::make_unique<ui::GroupNameDialog>(&m_window.window(), ui::GroupNameDialog::Mode::Rename,
                                                          group->name);
    m_groupAccepted = m_groupDialog->accepted.connect([this, uuid](std::string name) {
        if (m_services.session.state() == app::State::Unlocked)
            m_services.session.renameGroup(uuid, std::move(name));
    });
    m_groupDialog->show();
}

void BrowserController::deleteGroup(const model::Uuid& uuid)
{
    const model::Group* group = m_services.session.findGroup(uuid);
    if (!group)
        return;
    showConfirmation(ui::deleteGroupConfirmation(&m_window.window(), group->name),
                     [this, uuid] { m_services.session.recycleGroup(uuid); });
}

void BrowserController::saveColumnWidths()
{
    const ui::BrowserView& browser = m_window.browserView();
    m_services.preferences.setColumnWidths({int(browser.sidebarWidth()), int(browser.listWidth())});
}

void BrowserController::showEntry(const model::Uuid& uuid)
{
    if (m_services.session.state() != app::State::Unlocked || !m_services.session.findEntry(uuid))
        return;
    if (m_window.browserView().isEditing()) {
        m_window.entryEditor().requestCancel([this, uuid] {
            m_window.browserView().endEditing();
            showEntry(uuid);
        });
        return;
    }
    m_search.clear();
    m_window.setSearchText({});
    const std::string all(ids::AllItems);
    if (m_window.sidebar().current() != all) {
        m_window.sidebar().setCurrent(all);
        m_services.preferences.setLastSidebarItem(all);
    }
    refreshRows();
    m_window.entryList().setSelected(uuid);
    showSelected();
}

void BrowserController::selectEntry(const model::Uuid& uuid)
{
    const auto& rows = m_window.entryList().rows();
    const bool listed =
        std::any_of(rows.begin(), rows.end(), [&uuid](const ui::EntryRow& row) { return row.uuid == uuid; });
    if (!listed) {
        showEntry(uuid);
        return;
    }
    m_window.entryList().setSelected(uuid);
    showSelected();
}

model::Uuid BrowserController::groupForNewEntry() const
{
    if (m_services.session.state() != app::State::Unlocked)
        return {};
    if (const std::optional<model::Uuid> group = ui::groupOfItemId(m_window.sidebar().current())) {
        if (m_services.session.findGroup(*group))
            return *group;
    }
    return m_services.session.database().root.uuid;
}

} // namespace passwords::shell
