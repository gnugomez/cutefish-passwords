// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/editingcontroller.h"

#include "shell/browsercontroller.h"
#include "shell/services.h"
#include "shell/texts.h"

#include "app/clipboard_guard.h"
#include "ui/browserview.h"
#include "ui/entryeditor.h"
#include "ui/generatorview.h"
#include "ui/passwordswindow.h"
#include "vault/generator.h"
#include "vault/passphrase.h"
#include "vault/search.h"
#include "vault/totp.h"

#include "base/i18n.h"
#include "ui/toast.h"

#include <algorithm>

using cutefish::i18n::tr;

namespace passwords::shell {

static std::string withoutSpaces(const std::string& text)
{
    std::string result;
    for (char c : text) {
        if (c != ' ' && c != '\t' && c != '-')
            result.push_back(c);
    }
    return result;
}

static std::optional<std::string> bareSecret(const std::string& text)
{
    const std::string compact = withoutSpaces(text);
    if (compact.empty())
        return std::nullopt;
    std::optional<std::string> secret = vault::base32Decode(compact);
    if (!secret || secret->empty())
        return std::nullopt;
    return secret;
}

bool isValidOtpText(const std::string& text)
{
    if (text.empty())
        return true;
    return vault::parseOtpAuthUri(text).has_value() || bareSecret(text).has_value();
}

std::string otpUriFor(const std::string& text, const std::string& title)
{
    if (vault::parseOtpAuthUri(text))
        return text;
    const std::optional<std::string> secret = bareSecret(text);
    if (!secret)
        return text;
    vault::TotpConfig config;
    config.secret = *secret;
    config.account = title;
    return vault::toOtpAuthUri(config);
}

model::Entry newEntryDraft()
{
    model::Entry entry;
    entry.setValue(model::fields::Title, {});
    entry.setValue(model::fields::UserName, {});
    entry.setValue(model::fields::Password, {}, true);
    entry.setValue(model::fields::Url, {});
    entry.setValue(model::fields::Notes, {});
    return entry;
}

static vault::GeneratorOptions generatorOptions(const ui::GeneratorViewOptions& options)
{
    vault::GeneratorOptions result;
    result.length = options.length;
    result.upper = options.upperCase;
    result.lower = options.lowerCase;
    result.digits = options.digits;
    result.symbols = options.symbols;
    result.excludeAmbiguous = options.avoidLookAlike;
    result.accented = options.accented;
    result.excluded = options.excluded;
    if (options.avoidLookAlike)
        result.excluded += vault::kSmallMarks;
    return result;
}

static vault::PassphraseOptions passphraseOptions(const ui::GeneratorViewOptions& options)
{
    vault::PassphraseOptions result;
    result.words = options.words;
    result.separator = options.separator;
    switch (options.wordList) {
    case ui::GeneratorViewOptions::WordList::Long:
        result.list = vault::WordList::Long;
        break;
    case ui::GeneratorViewOptions::WordList::Short:
        result.list = vault::WordList::Short;
        break;
    case ui::GeneratorViewOptions::WordList::Distinct:
        result.list = vault::WordList::Distinct;
        break;
    }
    switch (options.casing) {
    case ui::GeneratorViewOptions::Casing::Title:
        result.casing = vault::Casing::Title;
        break;
    case ui::GeneratorViewOptions::Casing::Lower:
        result.casing = vault::Casing::Lower;
        break;
    case ui::GeneratorViewOptions::Casing::Upper:
        result.casing = vault::Casing::Upper;
        break;
    case ui::GeneratorViewOptions::Casing::Random:
        result.casing = vault::Casing::Random;
        break;
    }
    switch (options.hackerify) {
    case ui::GeneratorViewOptions::Hackerify::None:
        result.hackerify = vault::Hackerify::None;
        break;
    case ui::GeneratorViewOptions::Hackerify::OneWord:
        result.hackerify = vault::Hackerify::OneWord;
        break;
    case ui::GeneratorViewOptions::Hackerify::EveryWord:
        result.hackerify = vault::Hackerify::EveryWord;
        break;
    }
    switch (options.salt) {
    case ui::GeneratorViewOptions::Salt::None:
        result.salt = vault::Salt::None;
        break;
    case ui::GeneratorViewOptions::Salt::Start:
        result.salt = vault::Salt::Start;
        break;
    case ui::GeneratorViewOptions::Salt::End:
        result.salt = vault::Salt::End;
        break;
    case ui::GeneratorViewOptions::Salt::Sprinkled:
        result.salt = vault::Salt::Sprinkled;
        break;
    }
    result.addUpper = options.added.contains(ui::CharacterClass::UpperCase);
    result.addLower = options.added.contains(ui::CharacterClass::LowerCase);
    result.addDigit = options.added.contains(ui::CharacterClass::Digits);
    result.addSymbol = options.added.contains(ui::CharacterClass::Symbols);
    result.addAccented = options.added.contains(ui::CharacterClass::Accented);
    return result;
}

EditingController::EditingController(ui::PasswordsWindow& window, Services& services, BrowserController& browser)
    : m_window(window)
    , m_services(services)
    , m_browser(browser)
{
    m_subscriptions.push_back(m_window.newEntryRequested.connect([this] { newEntry(); }));
    m_subscriptions.push_back(m_browser.editRequested.connect([this](model::Uuid uuid) { editEntry(uuid); }));

    ui::EntryEditor& editor = m_window.entryEditor();
    m_subscriptions.push_back(editor.saveRequested.connect([this](ui::EntryEditData data) { save(data); }));
    m_subscriptions.push_back(editor.cancelRequested.connect([this] { m_window.browserView().endEditing(); }));
    m_subscriptions.push_back(editor.deleteRequested.connect(
        [this] { m_browser.deleteFromEditor(m_window.entryEditor().original().uuid); }));
    m_subscriptions.push_back(editor.otpTextChanged.connect(
        [this](std::string text) { m_window.entryEditor().setOtpValid(isValidOtpText(text)); }));
    m_subscriptions.push_back(editor.secretCopied.connect([this](std::string text) {
        if (!text.empty())
            m_services.clipboard.copySecret(std::move(text));
    }));

    ui::GeneratorView& generator = m_window.generator().view();
    m_options = ui::generatorOptionsFromPreference(m_services.preferences.generatorOptions());
    generator.setOptions(m_options);
    m_subscriptions.push_back(generator.regenerateRequested.connect([this] { generate(); }));
    m_subscriptions.push_back(generator.optionsChanged.connect([this](ui::GeneratorViewOptions options) {
        m_options = std::move(options);
        m_services.preferences.setGeneratorOptions(ui::generatorPreference(m_options));
        generate();
    }));
    m_subscriptions.push_back(generator.copyRequested.connect([this](std::string password) {
        if (password.empty())
            return;
        m_services.clipboard.copySecret(std::move(password));
        m_window.toast().show(
            copiedText(model::fields::Password, true, m_services.clipboard.clearAfterSeconds()));
    }));

    m_subscriptions.push_back(
        m_services.session.stateChanged.connect([this](app::State state) { stateChanged(state); }));
}

EditingController::~EditingController() = default;

void EditingController::stateChanged(app::State state)
{
    if (state == app::State::Unlocked)
        return;
    m_window.browserView().endEditing();
    m_window.entryEditor().setData({});
    m_window.generator().close();
    m_window.generator().view().setPassword({}, 0, 0);
}

void EditingController::generate()
{
    std::string password;
    double bits = 0;
    if (m_options.kind == ui::GeneratorViewOptions::Kind::Words) {
        const vault::PassphraseOptions options = passphraseOptions(m_options);
        password = vault::generatePassphrase(options);
        bits = vault::entropyBits(options);
    } else {
        const vault::GeneratorOptions options = generatorOptions(m_options);
        password = vault::generatePassword(options);
        bits = vault::entropyBits(options);
    }
    m_window.generator().view().setPassword(std::move(password), int(vault::strengthForBits(bits)), bits);
}

void EditingController::newEntry()
{
    if (m_services.session.state() != app::State::Unlocked)
        return;
    if (m_window.browserView().isEditing()) {
        m_window.entryEditor().requestCancel([this] {
            m_window.browserView().endEditing();
            newEntry();
        });
        return;
    }
    ui::EntryEditData data;
    data.group = m_browser.groupForNewEntry();
    data.groups = ui::editGroups(m_services.session.database());
    m_window.browserView().beginEditing(std::move(data), true);
}

void EditingController::editEntry(const model::Uuid& uuid)
{
    if (m_services.session.state() != app::State::Unlocked)
        return;
    if (m_window.browserView().isEditing()) {
        m_window.entryEditor().requestCancel([this, uuid] {
            m_window.browserView().endEditing();
            editEntry(uuid);
        });
        return;
    }
    const model::Database& database = m_services.session.database();
    const vault::ConstEntryLocation location = vault::findEntry(database, uuid);
    if (!location || !location.parent || m_services.session.isInRecycleBin(uuid))
        return;
    m_browser.selectEntry(uuid);
    m_window.browserView().beginEditing(
        ui::entryEditData(*location.item, location.parent->uuid, ui::editGroups(database)));
}

void EditingController::save(const ui::EntryEditData& data)
{
    app::Session& session = m_services.session;
    if (session.state() != app::State::Unlocked)
        return;
    ui::EntryEditor& editor = m_window.entryEditor();
    if (!isValidOtpText(data.otp)) {
        editor.setOtpValid(false);
        return;
    }
    ui::EntryEditData edited = data;
    if (!data.otp.empty() && data.otp != editor.original().otp)
        edited.otp = otpUriFor(data.otp, data.title);

    if (data.uuid.isNull()) {
        const model::Uuid group = data.group.isNull() ? m_browser.groupForNewEntry() : data.group;
        const std::optional<model::Uuid> added = session.addEntry(group, ui::applyEntryEdit(edited, newEntryDraft()));
        if (!added) {
            m_window.toast().show(tr("The entry can’t be added: its group is gone."));
            return;
        }
        m_window.browserView().endEditing();
        m_browser.selectEntry(*added);
        return;
    }

    const model::Entry* entry = session.findEntry(data.uuid);
    if (!entry) {
        m_window.browserView().endEditing();
        m_window.toast().show(tr("The entry was deleted elsewhere, so the changes can’t be saved."));
        return;
    }
    const model::Uuid uuid = data.uuid;
    session.updateEntry(uuid, ui::applyEntryEdit(edited, *entry));
    const vault::ConstEntryLocation location = vault::findEntry(session.database(), uuid);
    if (location && location.parent && !data.group.isNull() && location.parent->uuid != data.group)
        session.moveEntry(uuid, data.group);
    m_window.browserView().endEditing();
    m_browser.selectEntry(uuid);
}

} // namespace passwords::shell
