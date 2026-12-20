// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/unlockform.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/label.h"
#include "ui/progress_bar.h"
#include "ui/text_field.h"

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

UnlockForm::UnlockForm(View& parent, const std::string& prefix)
{
    m_password = parent.addChild<TextField>();
    m_password->setName(prefix + ":password");
    m_password->setEchoMode(TextField::EchoMode::Password);
    m_password->setInputPurpose(TextPurpose::Password);
    m_password->onAccepted = [this] { submitIfReady(); };
    m_password->onTextChanged = [this] { update(); };

    m_error = parent.addChild<Label>();
    m_error->setName(prefix + ":error");
    m_error->setColor(ColorId::DestructiveAction);
    m_error->setTextAlignment(Label::TextAlignment::Center);
    m_error->setVisible(false);
    m_busy = parent.addChild<BusyIndicator>();
    m_busy->setName(prefix + ":busy");
    m_busy->setRunning(false);
    m_busy->setVisible(false);

    m_submit = parent.addChild<DialogButton>(std::string(), true);
    m_submit->setName(prefix + ":submit");
    m_submit->onClicked = [this] { submitIfReady(); };
}

void UnlockForm::setAllowsEmpty(bool allows)
{
    m_allowsEmpty = allows;
    update();
}

void UnlockForm::setBusy(bool busy)
{
    if (busy == m_isBusy)
        return;
    m_isBusy = busy;
    if (busy)
        m_error->setVisible(false);
    update();
}

void UnlockForm::showError(std::string message)
{
    m_notice.clear();
    setBusy(false);
    m_password->clear();
    m_error->setText(std::move(message));
    m_error->setVisible(true);
    focus();
    update();
}

void UnlockForm::showNotice(std::string message)
{
    m_notice = std::move(message);
    update();
}

void UnlockForm::clearNotice()
{
    if (m_notice.empty())
        return;
    m_notice.clear();
    m_error->setVisible(false);
    update();
}

void UnlockForm::reset()
{
    m_notice.clear();
    setBusy(false);
    m_password->clear();
    m_error->setText({});
    m_error->setVisible(false);
    update();
}

void UnlockForm::focus()
{
    m_password->setFocus(FocusReason::Other);
}

void UnlockForm::retranslate()
{
    m_password->setPlaceholder(tr("Enter password"));
    update();
}

void UnlockForm::submitIfReady()
{
    if (m_isBusy || (m_password->text().empty() && !m_allowsEmpty))
        return;
    if (onSubmit)
        onSubmit(m_password->text());
}

void UnlockForm::update()
{
    m_password->setEnabled(!m_isBusy);
    m_submit->setText(m_isBusy ? tr("Unlocking…") : tr("Unlock"));
    m_submit->setEnabled(!m_isBusy && (!m_password->text().empty() || m_allowsEmpty));
    const bool notice = !m_notice.empty();
    m_busy->setVisible(m_isBusy && !notice);
    m_busy->setRunning(m_isBusy && !notice);
    if (notice) {
        m_error->setText(m_notice);
        m_error->setColor(ColorId::Text);
        m_error->setVisible(true);
    } else {
        m_error->setColor(ColorId::DestructiveAction);
        if (m_isBusy)
            m_error->setVisible(false);
    }
    if (onStateChanged)
        onStateChanged();
}

} // namespace passwords::ui
