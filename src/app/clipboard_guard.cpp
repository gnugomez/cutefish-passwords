// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/clipboard_guard.h"

#include "app/wipe.h"

namespace passwords::app {

ClipboardGuard::ClipboardGuard(ClipboardAccess& access, const TimerFactory& timers)
    : m_access(access)
    , m_timer(timers())
{
    m_timer->onTimeout = [this] { clearSecret(); };
}

ClipboardGuard::~ClipboardGuard() = default;

void ClipboardGuard::setClearAfterSeconds(int seconds)
{
    m_clearAfterSeconds = seconds < 0 ? 0 : seconds;
}

void ClipboardGuard::copySecret(std::string text)
{
    m_access.setText(text, true);
    wipe(text);
    m_holdsSecret = true;
    if (m_clearAfterSeconds > 0)
        m_timer->start(std::chrono::seconds(m_clearAfterSeconds));
    else
        m_timer->stop();
}

void ClipboardGuard::copyPlain(const std::string& text)
{
    m_access.setText(text, false);
    m_holdsSecret = false;
    m_timer->stop();
}

void ClipboardGuard::clearSecret()
{
    m_timer->stop();
    if (m_holdsSecret && m_access.ownsData())
        m_access.clear();
    m_holdsSecret = false;
}

} // namespace passwords::app
