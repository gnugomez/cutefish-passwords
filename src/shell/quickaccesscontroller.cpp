// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/quickaccesscontroller.h"

#include "shell/copying.h"
#include "shell/services.h"
#include "shell/texts.h"

#include "app/preferences.h"
#include "ui/entryrows.h"
#include "ui/quickaccess.h"

#include "base/i18n.h"

#include <algorithm>

using cutefish::i18n::tr;

namespace passwords::shell {

QuickAccessController::QuickAccessController(ui::QuickAccess& quick, Services& services)
    : m_quick(quick)
    , m_services(services)
{
    app::Session& session = m_services.session;
    ui::QuickAccessView& view = m_quick.view();
    m_subscriptions.push_back(m_quick.aboutToOpen.connect([this] {
        updateState();
        // The search is emptied as the popup opens.
        updateRows({});
    }));
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State) {
        updateState();
        if (m_quick.isOpen())
            updateRows(m_quick.view().searchText());
        else
            m_quick.setRows({});
    }));
    m_subscriptions.push_back(m_services.preferences.changed.connect([this] { updateState(); }));
    m_subscriptions.push_back(session.databaseChanged.connect([this](const app::DatabaseChange&) {
        if (m_quick.isOpen())
            updateRows(m_quick.view().searchText());
    }));
    m_subscriptions.push_back(session.unlockFailed.connect([this](app::UnlockError error) {
        m_quick.view().setBusy(false);
        if (!m_quick.isOpen())
            return;
        const bool hardwareKey = m_services.preferences.hardwareKey(m_services.session.databasePath()).has_value();
        // Nothing was wrong with the password: it stays for another try.
        if (app::isHardwareKeyError(error) && error != app::UnlockError::HardwareKeyOther)
            m_quick.view().showNotice(unlockErrorText(error, hardwareKey));
        else
            m_quick.view().showError(unlockErrorText(error, hardwareKey));
    }));
    m_subscriptions.push_back(session.touchChanged.connect([this](bool waiting) {
        if (m_services.session.state() == app::State::Unlocking)
            m_quick.view().showNotice(waiting ? touchKeyText() : std::string());
    }));
    m_subscriptions.push_back(view.searchTextChanged.connect([this](std::string text) { updateRows(text); }));
    m_subscriptions.push_back(view.copyPasswordRequested.connect(
        [this](model::Uuid uuid) { copyEntryField(m_services, uuid, std::string(model::fields::Password)); }));
    m_subscriptions.push_back(view.copyUserNameRequested.connect(
        [this](model::Uuid uuid) { copyEntryField(m_services, uuid, std::string(model::fields::UserName)); }));
    m_subscriptions.push_back(
        view.copyVerificationCodeRequested.connect([this](model::Uuid uuid) { copyVerificationCode(m_services, uuid); }));
    m_subscriptions.push_back(view.showEntryRequested.connect([this](model::Uuid uuid) {
        if (onShowEntry)
            onShowEntry(uuid);
    }));
    m_subscriptions.push_back(view.openApplicationRequested.connect([this] {
        if (onOpenApplication)
            onOpenApplication();
    }));
    m_subscriptions.push_back(view.newEntryRequested.connect([this] {
        if (onNewEntry)
            onNewEntry();
    }));
    m_subscriptions.push_back(view.closeRequested.connect([this] { m_quick.close(); }));
    m_subscriptions.push_back(view.unlockRequested.connect([this](std::string password) {
        m_services.session.unlock(rememberedCredentials(m_services, std::move(password)));
    }));
    updateState();
}

QuickAccessController::~QuickAccessController() = default;

void QuickAccessController::updateState()
{
    app::Session& session = m_services.session;
    ui::QuickAccessView& view = m_quick.view();
    switch (session.state()) {
    case app::State::NoDatabase:
        m_quick.setState(ui::QuickAccessView::State::NoDatabase);
        view.setBusy(false);
        break;
    case app::State::Locked:
        view.setDatabaseName(session.fileName());
        m_quick.setState(ui::QuickAccessView::State::Locked);
        view.setBusy(false);
        break;
    case app::State::Unlocking:
        view.setDatabaseName(session.fileName());
        m_quick.setState(ui::QuickAccessView::State::Locked);
        view.setBusy(true);
        break;
    case app::State::Unlocked:
        view.setBusy(false);
        m_quick.setState(ui::QuickAccessView::State::Unlocked);
        break;
    }
}

void QuickAccessController::updateRows(const std::string& query)
{
    std::vector<ui::EntryRow> rows;
    const size_t limit = ui::QuickAccessView::maximumRows;
    if (m_services.session.state() == app::State::Unlocked && query.empty()) {
        // Before a search, the newest entries first; ties keep title order.
        const std::vector<const model::Entry*> entries = m_services.session.search(query);
        std::vector<size_t> order(entries.size());
        for (size_t i = 0; i < order.size(); ++i)
            order[i] = i;
        const auto newest = order.begin() + std::ptrdiff_t(std::min(limit, order.size()));
        std::partial_sort(order.begin(), newest, order.end(), [&entries](size_t a, size_t b) {
            const model::Time first = entries[a]->times.creation;
            const model::Time second = entries[b]->times.creation;
            return first != second ? first > second : a < b;
        });
        for (auto index = order.begin(); index != newest; ++index)
            rows.push_back(ui::entryRowFor(*entries[*index]));
    } else if (m_services.session.state() == app::State::Unlocked) {
        for (const model::Entry* entry : m_services.session.search(query)) {
            rows.push_back(ui::entryRowFor(*entry));
            if (rows.size() == limit)
                break;
        }
    }
    if (m_services.session.state() == app::State::Unlocked) {
        // The flag is worked out from the field alone; the session knows
        // whether the entry really gives a code.
        for (ui::EntryRow& row : rows)
            row.hasVerificationCode = row.hasVerificationCode && m_services.session.oneTimeCode(row.uuid).has_value();
    }
    m_quick.view().setSectionTitle(query.empty() ? std::string(tr("Recently Created")) : std::string());
    m_quick.setRows(std::move(rows));
}

} // namespace passwords::shell
