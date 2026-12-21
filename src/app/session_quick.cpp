// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session.h"

#include "app/wipe.h"

#include <utility>

namespace passwords::app {

bool Session::keptKeysAvailable() const
{
    return m_environment.keptKeys && m_environment.keptKeys->isAvailable();
}

bool Session::systemAuthorizationAvailable() const
{
    return m_environment.authorizer && m_environment.authorizer->isAvailable();
}

bool Session::quickUnlockAsksNobody() const
{
    return m_asksNobody;
}

void Session::checkAuthorizationPolicy(std::function<void()> then)
{
    if (!m_environment.authorizer)
        return;
    std::weak_ptr<char> alive = m_alive;
    m_environment.authorizer->checkPolicy([this, alive, then = std::move(then)](AuthorizationPolicy policy) {
        if (!alive.lock())
            return;
        if (policy != AuthorizationPolicy::Unknown) {
            const bool asksNobody = policy == AuthorizationPolicy::AsksNobody;
            const bool changed = asksNobody != std::exchange(m_asksNobody, asksNobody);
            // Nobody would be asked: a kept key would open at anyone's call.
            if (asksNobody)
                forgetKeptKey();
            if (changed)
                quickUnlockChanged.emit();
        }
        if (then)
            then();
    });
}

void Session::setQuickUnlock(bool enabled, QuickUnlockLifetime lifetime)
{
    const bool turnedOn = enabled && !m_quickUnlockEnabled;
    m_quickUnlockEnabled = enabled;
    m_quickUnlockLifetime = lifetime;
    if (!enabled) {
        forgetQuickUnlock();
        return;
    }
    if (quickUnlockExpired())
        forgetQuickUnlock();
    else
        restartQuickUnlockTimer();
    if (turnedOn)
        checkAuthorizationPolicy();
}

bool Session::canQuickUnlock() const
{
    return m_state == State::Locked && m_environment.keptKeys && m_environment.keptKeys->holdsSecret()
           && !quickUnlockExpired();
}

bool Session::isAuthorizing() const
{
    return m_checkingBeforeAsking || (m_environment.authorizer && m_environment.authorizer->isAsking());
}

bool Session::quickUnlock()
{
    if (quickUnlockExpired()) {
        forgetQuickUnlock();
        return false;
    }
    if (!canQuickUnlock() || isAuthorizing() || !m_environment.authorizer)
        return false;
    // The rules may have changed since the last check: whether anyone would
    // be asked is checked again, without a dialog, before the question.
    m_checkingBeforeAsking = true;
    const uint64_t attempt = ++m_quickUnlockAttempt;
    checkAuthorizationPolicy([this, attempt] {
        if (attempt != m_quickUnlockAttempt || !std::exchange(m_checkingBeforeAsking, false))
            return;
        std::weak_ptr<char> alive = m_alive;
        const bool asked = canQuickUnlock() && !m_asksNobody
                           && m_environment.authorizer->authorize([this, alive](Authorization answer) {
                                  if (alive.lock())
                                      authorized(answer);
                              });
        if (!asked)
            quickUnlockFinished.emit(QuickUnlockResult::Unavailable);
    });
    return true;
}

void Session::cancelQuickUnlock()
{
    m_checkingBeforeAsking = false;
    ++m_quickUnlockAttempt;
    if (m_environment.authorizer)
        m_environment.authorizer->cancel();
}

void Session::authorized(Authorization answer)
{
    switch (answer) {
    case Authorization::Authorized:
        break;
    case Authorization::Denied:
        forgetQuickUnlock();
        quickUnlockFinished.emit(QuickUnlockResult::Denied);
        return;
    case Authorization::Cancelled:
        quickUnlockFinished.emit(QuickUnlockResult::Cancelled);
        return;
    case Authorization::Unavailable:
        quickUnlockFinished.emit(QuickUnlockResult::Unavailable);
        return;
    }

    // The dialog may have stayed up past the end of the key's time.
    std::optional<std::string> parts;
    if (canQuickUnlock())
        parts = m_environment.keptKeys->read();
    auto key = std::make_shared<kdbx::CompositeKey>();
    const bool read = parts && key->setParts(*parts);
    if (parts)
        wipe(*parts);
    if (!read) {
        forgetQuickUnlock();
        quickUnlockFinished.emit(QuickUnlockResult::Unavailable);
        return;
    }
    Credentials credentials;
    credentials.keptKey = std::move(key);
    credentials.hardwareKey = m_keptHardwareKey;
    m_quickUnlocking = unlock(std::move(credentials));
    quickUnlockFinished.emit(m_quickUnlocking ? QuickUnlockResult::Unlocking : QuickUnlockResult::Unavailable);
}

void Session::keepForQuickUnlock()
{
    KeptKeyStore* store = m_environment.keptKeys.get();
    if (!store || !m_quickUnlockEnabled || !m_passwordUnlockedAt || !m_key || !m_key->composite)
        return;
    if (quickUnlockExpired()) {
        forgetQuickUnlock();
        return;
    }
    if (!systemAuthorizationAvailable() || m_asksNobody)
        return;
    std::string parts = m_key->composite->parts();
    const bool kept = store->keep(parts);
    wipe(parts);
    m_keptHardwareKey = kept ? m_key->hardware : std::nullopt;
}

void Session::quickUnlockUnlocked()
{
    // The database holds the key itself while unlocked.
    if (m_environment.keptKeys)
        m_environment.keptKeys->forget();
    m_keptHardwareKey.reset();
    if (!std::exchange(m_quickUnlocking, false))
        m_passwordUnlockedAt = m_environment.elapsed();
    restartQuickUnlockTimer();
}

void Session::quickUnlockResumed()
{
    // The timer did not count the sleep: the key goes now if its time passed.
    if (!m_passwordUnlockedAt)
        return;
    if (quickUnlockExpired())
        forgetQuickUnlock();
    else
        restartQuickUnlockTimer();
}

void Session::forgetKeptKey()
{
    if (m_environment.keptKeys)
        m_environment.keptKeys->forget();
    m_keptHardwareKey.reset();
}

void Session::forgetQuickUnlock()
{
    const bool held = m_environment.keptKeys && m_environment.keptKeys->holdsSecret();
    if (m_environment.keptKeys)
        m_environment.keptKeys->forget();
    cancelQuickUnlock();
    m_keptHardwareKey.reset();
    m_passwordUnlockedAt.reset();
    if (m_quickUnlockTimer)
        m_quickUnlockTimer->stop();
    if (held)
        quickUnlockChanged.emit();
}

bool Session::quickUnlockExpired() const
{
    if (!m_passwordUnlockedAt)
        return true;
    if (!m_quickUnlockLifetime)
        return false;
    return m_environment.elapsed() - *m_passwordUnlockedAt >= *m_quickUnlockLifetime;
}

void Session::restartQuickUnlockTimer()
{
    if (m_quickUnlockTimer)
        m_quickUnlockTimer->stop();
    if (!m_quickUnlockEnabled || !m_passwordUnlockedAt || !m_quickUnlockLifetime)
        return;
    // Made on first use, after the session's other timers.
    if (!m_quickUnlockTimer) {
        m_quickUnlockTimer = m_environment.timers();
        m_quickUnlockTimer->onTimeout = [this] {
            if (quickUnlockExpired())
                forgetQuickUnlock();
            else
                restartQuickUnlockTimer();
        };
    }
    const std::chrono::milliseconds passed = m_environment.elapsed() - *m_passwordUnlockedAt;
    // The loop's timer stands still while the machine sleeps; the elapsed
    // clock does not, and is asked again when it fires.
    m_quickUnlockTimer->start(std::max(std::chrono::milliseconds(0),
                                       std::chrono::duration_cast<std::chrono::milliseconds>(*m_quickUnlockLifetime)
                                           - passed));
}

} // namespace passwords::app
