// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/label.h"
#include "ui/switch.h"

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

BrowsersPage::BrowsersPage(SettingsContext& context)
    : SettingsPage(context, "page:browsers")
{
    m_intro = add<PageIntro>("preferences:browserIntro", "settings-browsers", PasswordsColor::SettingsBrowsers);
    m_intro->text()->setName("preferences:browserNote");
    auto* card = add<Card>();
    card->setName("preferences:browsers");
    m_switchRow = card->addChild<SettingRow>(std::string());
    m_switch = m_switchRow->setControl<Switch>();
    m_switch->setName("preferences:browserIntegration");
    m_switch->onToggled = [this](bool on) {
        data().browserIntegration = on;
        m_context.commit();
    };
    m_state = card->addChild<StatusRow>("preferences:browserState");
    m_state->setSeparatorVisible(false);
    m_status = add<Footnote>();
    m_status->setName("preferences:browserStatus");

    m_browsersLabel = add<SectionLabel>();
    m_browsersCard = add<Card>();
    m_browsersCard->setName("preferences:browserList");
    retranslate();
}

std::string BrowsersPage::title() const
{
    return tr("Browsers");
}

static std::string browserState(const PreferencesData::Browser& browser)
{
    if (browser.connected)
        return tr("Can reach Passwords");
    if (browser.ownedByAnother)
        return tr("Used by another app");
    return tr("Not connected");
}

void BrowsersPage::rebuildBrowsers()
{
    for (SettingRow* row : m_browserRows)
        removeLater(m_browsersCard, row);
    m_browserRows.clear();
    m_browserSwitches.clear();
    m_shownBrowsers = data().browsers;
    for (size_t i = 0; i < m_shownBrowsers.size(); ++i) {
        const PreferencesData::Browser& browser = m_shownBrowsers[i];
        auto* row = m_browsersCard->addChild<SettingRow>(browser.name);
        row->setName("preferences:browserRow:" + browser.id);
        row->setSeparatorVisible(i + 1 < m_shownBrowsers.size());
        Switch* control = row->setControl<Switch>();
        control->setName("preferences:browser:" + browser.id);
        const std::string id = browser.id;
        control->onToggled = [this, id](bool on) { m_context.browserToggled.emit(id, on); };
        m_browserRows.push_back(row);
        m_browserSwitches.push_back(control);
    }
}

void BrowsersPage::update()
{
    const PreferencesData& data = m_context.data;
    const bool on = data.browserIntegration;
    m_switch->setChecked(on);
    m_intro->text()->setText(format(tr("Fill in logins and passkeys on websites. Install the “{extension}” "
                                       "extension in your browser, then pair it with Passwords; each site asks you "
                                       "before it gets a login. While this is on, Passwords keeps running after its "
                                       "window closes, to answer the browser."),
                                    {{"extension", data.extensionName}}));
    if (data.browsers != m_shownBrowsers || m_browserRows.size() != data.browsers.size())
        rebuildBrowsers();
    for (size_t i = 0; i < m_browserRows.size(); ++i) {
        m_browserSwitches[i]->setChecked(data.browsers[i].connected);
        m_browserRows[i]->setDetail(browserState(data.browsers[i]));
    }
    size_t connected = 0;
    for (const PreferencesData::Browser& browser : data.browsers)
        connected += browser.connected ? 1 : 0;

    std::string status;
    if (on && !data.browserError.empty()) {
        m_state->setState(StatusState::Problem, tr("Not Working"));
        status = format(tr("Browsers can’t connect: {reason}"), {{"reason", data.browserError}});
    } else if (on && data.browsers.empty()) {
        m_state->setState(StatusState::Waiting, tr("No Browser Found"));
        status = tr("No supported browser was found.");
    } else if (on && connected == 0) {
        m_state->setState(StatusState::Waiting, tr("No Browser Connected"));
    } else if (on) {
        m_state->setState(StatusState::On, connected == 1 ? std::string(tr("1 browser connected"))
                                                          : format(tr("{count} browsers connected"),
                                                                   {{"count", std::to_string(connected)}}));
    } else {
        m_state->setState(StatusState::Off, tr("Off"));
    }
    if (on && data.browserError.empty() && data.missingSuffixList)
        status = tr("Install the package “publicsuffix-list” so that logins also match the other addresses of the "
                    "same site.");
    m_status->setText(status);
    m_status->setProblem(on && !data.browserError.empty());
    m_status->setVisible(!status.empty());

    const bool listed = on && !data.browsers.empty();
    m_browsersLabel->setVisible(listed);
    m_browsersCard->setVisible(listed);
    m_browsersCard->requestLayout();
    relayout();
}

void BrowsersPage::retranslate()
{
    m_intro->title()->setText(tr("Browser Integration"));
    m_switchRow->label()->setText(tr("Browser Integration"));
    m_state->label()->setText(tr("Status"));
    m_browsersLabel->label()->setText(tr("Browsers on This Computer"));
    m_shownBrowsers.clear();
    update();
}

} // namespace passwords::ui
