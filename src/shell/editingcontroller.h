// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "model/model.h"
#include "ui/entryeditdata.h"
#include "ui/generatoroptions.h"

#include "base/signal.h"

#include <string>
#include <vector>

namespace passwords::ui {
class PasswordsWindow;
}

namespace passwords::shell {

class BrowserController;
struct Services;

// The entry editor and the password generator: a new entry (in the group
// selected in the sidebar, else the root) or an edit of the selected one,
// saved through the session and moved to the group chosen, and passwords
// from the generator. Locking leaves the editor without saving its draft,
// as the screen is going away, and forgets the draft.
class EditingController
{
public:
    EditingController(ui::PasswordsWindow& window, Services& services, BrowserController& browser);
    ~EditingController();

    EditingController(const EditingController&) = delete;
    EditingController& operator=(const EditingController&) = delete;

    void newEntry();
    void editEntry(const model::Uuid& uuid);

private:
    void save(const ui::EntryEditData& data);
    void stateChanged(app::State state);
    void generate();

    ui::PasswordsWindow& m_window;
    Services& m_services;
    BrowserController& m_browser;
    ui::GeneratorViewOptions m_options;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

// Whether the editor's text is a one-time password: an otpauth:// URI, or
// a bare base 32 secret; empty counts as none, which is valid.
bool isValidOtpText(const std::string& text);
// The URI to store for the text: as typed when it is one, else a URI
// holding the bare secret, labelled with the entry's title.
std::string otpUriFor(const std::string& text, const std::string& title);
// A new entry's fields before the editor's values: the five every entry has,
// the password protected.
model::Entry newEntryDraft();

} // namespace passwords::shell
