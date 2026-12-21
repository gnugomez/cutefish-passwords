// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "model/model.h"

#include "base/signal.h"

#include <functional>
#include <string>
#include <vector>

namespace passwords::ui {
class QuickAccess;
}

namespace passwords::shell {

struct Services;

// The quick access window over the session: its own search over the whole
// database, whatever the window's filter, copying as the window does, and
// unlocking with the key file remembered for the database. Its rows are
// worked out only while it is open.
class QuickAccessController
{
public:
    QuickAccessController(ui::QuickAccess& quick, Services& services);
    ~QuickAccessController();

    QuickAccessController(const QuickAccessController&) = delete;
    QuickAccessController& operator=(const QuickAccessController&) = delete;

    // "Show in Passwords": the window, raised, with the entry selected.
    std::function<void(const model::Uuid&)> onShowEntry;
    std::function<void()> onOpenApplication;
    // Quick access's New Password: the window, with a new entry in its
    // editor.
    std::function<void()> onNewEntry;

private:
    void updateState();
    void updateRows(const std::string& query);

    ui::QuickAccess& m_quick;
    Services& m_services;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
