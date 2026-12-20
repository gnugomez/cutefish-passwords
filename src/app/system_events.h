// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/dbus.h"
#include "base/signal.h"

#include <memory>

// When the desktop session locks and when the machine is about to sleep,
// the moments a password manager should lock with it.
namespace passwords::app {

// Emitted on the loop. A test emits them itself.
class SystemEvents
{
public:
    virtual ~SystemEvents() = default;

    cutefish::base::Signal<> screenLocked;
    cutefish::base::Signal<> aboutToSleep;
};

// From the buses:
// - org.freedesktop.ScreenSaver's ActiveChanged(true) on the session bus,
//   sent by its owner (the compositor) at /ScreenSaver whenever the session
//   stops being active: locking, locked or at the greeter.
// - org.freedesktop.login1.Manager's PrepareForSleep(true) on the system
//   bus, before a suspend or hibernation.
// - org.freedesktop.login1.Session's Lock on the system bus, for this
//   process's own session (found with GetSessionByPID), sent when a lock
//   of the session is requested from outside it.
// Either bus may be null; its events are then not heard.
class BusSystemEvents final : public SystemEvents
{
public:
    BusSystemEvents(cutefish::base::dbus::Connection* sessionBus, cutefish::base::dbus::Connection* systemBus);
    ~BusSystemEvents() override;

    BusSystemEvents(const BusSystemEvents&) = delete;
    BusSystemEvents& operator=(const BusSystemEvents&) = delete;

private:
    cutefish::base::dbus::Connection* m_systemBus;
    cutefish::base::dbus::Match m_screenSaver;
    cutefish::base::dbus::Match m_sleep;
    cutefish::base::dbus::Match m_sessionLock;
    cutefish::base::dbus::PendingCall m_findSession;
};

} // namespace passwords::app
